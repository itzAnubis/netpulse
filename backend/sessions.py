"""Live view of local listeners and the clients connected to them.

Windows-only by design: uses Get-NetTCPConnection through PowerShell so no
extra Python dependency is required. All lookups stay on the local machine.
"""

import json
import subprocess
from datetime import datetime
from typing import Any, Dict, List, Optional

from oui import lookup_vendor
from scanner import read_arp_cache
from utils import normalize_mac

CREATE_NO_WINDOW = 0x08000000

_PS_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$procs = @{}
Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
Get-NetTCPConnection |
    Where-Object { $_.State -in @('Listen', 'Established') } |
    ForEach-Object {
        [pscustomobject]@{
            LocalAddress  = [string]$_.LocalAddress
            LocalPort     = [int]$_.LocalPort
            RemoteAddress = [string]$_.RemoteAddress
            RemotePort    = [int]$_.RemotePort
            State         = [string]$_.State
            ProcessId     = [int]$_.OwningProcess
            ProcessName   = [string]$procs[[int]$_.OwningProcess]
        }
    } |
    ConvertTo-Json -Compress
"""

_LOOPBACKS = {"127.0.0.1", "::1", "[::1]", ""}
_UNSPECIFIED = {"0.0.0.0", "::", "[::]", "*"}


def _run_powershell(script: str, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
    )


def _parse_json_rows(text: str) -> List[Dict[str, Any]]:
    text = (text or "").strip()
    if not text:
        return []
    data = json.loads(text)
    if isinstance(data, dict):
        data = [data]
    return [row for row in data if isinstance(row, dict)]


def get_connections() -> List[Dict[str, Any]]:
    """Returns current TCP listeners and established connections."""
    try:
        result = _run_powershell(_PS_SCRIPT)
        if result.returncode != 0:
            return []
        rows = _parse_json_rows(result.stdout)
    except Exception:
        return []

    connections = []
    for row in rows:
        state = str(row.get("State") or "")
        if state not in ("Listen", "Established"):
            continue
        try:
            local_port = int(row.get("LocalPort") or 0)
            remote_port = int(row.get("RemotePort") or 0)
            pid = int(row.get("ProcessId") or 0)
        except (TypeError, ValueError):
            continue
        connections.append(
            {
                "local_address": str(row.get("LocalAddress") or ""),
                "local_port": local_port,
                "remote_address": str(row.get("RemoteAddress") or ""),
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "process_name": str(row.get("ProcessName") or ""),
            }
        )
    return connections


def _exposure(local_address: str) -> str:
    if local_address in _UNSPECIFIED:
        return "All interfaces"
    if local_address in _LOOPBACKS or local_address.startswith("127."):
        return "Local only"
    return "Interface"


def _client_device(device_index: Optional[Dict[str, Dict[str, Dict[str, str]]]], ip: str, mac: str) -> Dict[str, str]:
    if not device_index:
        return {"device_name": "", "vendor": ""}
    device = device_index.get("by_ip", {}).get(ip) or device_index.get("by_mac", {}).get(mac)
    if not device:
        return {"device_name": "", "vendor": ""}
    name = device.get("custom_name") or device.get("hostname") or ""
    return {"device_name": name, "vendor": device.get("vendor") or ""}


def get_snapshot(device_index: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None) -> Dict[str, Any]:
    """Builds a listener/client snapshot enriched with MAC, vendor, and device name."""
    connections = get_connections()
    listeners = [row for row in connections if row["state"] == "Listen"]
    listener_ports = {row["local_port"] for row in listeners}

    clients = [
        row
        for row in connections
        if row["state"] == "Established"
        and row["remote_address"] not in _LOOPBACKS
        and row["remote_address"] not in _UNSPECIFIED
        and row["local_port"] in listener_ports
    ]

    arp = read_arp_cache()
    vendor_cache: Dict[str, str] = {}
    for row in clients:
        mac = arp.get(row["remote_address"], "")
        mac = normalize_mac(mac) if mac else ""
        if mac:
            if mac not in vendor_cache:
                vendor_cache[mac] = lookup_vendor(mac)
            vendor = vendor_cache[mac]
        else:
            vendor = ""
        device = _client_device(device_index, row["remote_address"], mac)
        row["mac_address"] = mac
        row["vendor"] = vendor or device["vendor"]
        row["device_name"] = device["device_name"]

    for row in listeners:
        row["exposure"] = _exposure(row["local_address"])

    return {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "listeners": sorted(listeners, key=lambda r: (r["local_port"], r["local_address"])),
        "clients": sorted(clients, key=lambda r: (r["local_port"], r["remote_address"])),
    }


def clients_for_storage(snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flattens live clients into rows suitable for db.record_service_clients()."""
    return [
        {
            "local_port": row["local_port"],
            "remote_ip": row["remote_address"],
            "mac_address": row.get("mac_address", ""),
            "process_name": row.get("process_name", ""),
        }
        for row in snapshot.get("clients", [])
    ]
