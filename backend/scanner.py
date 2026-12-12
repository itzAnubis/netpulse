import asyncio
import ctypes
import ipaddress
import re
import socket
import struct
import subprocess
import time
from typing import Any, Dict, List, Set, Tuple
from config import (
    COMMON_ADMIN_PORTS,
    DNS_TIMEOUT_SEC,
    NBTSTAT_TIMEOUT_SEC,
    PING_CONCURRENCY_LIMIT,
    PING_TIMEOUT_MS,
)
from oui import lookup_vendor
from utils import normalize_mac

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


async def _ping_host(ip: str, sem: asyncio.Semaphore) -> None:
    async with sem:
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), str(ip),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
            await asyncio.wait_for(proc.wait(), timeout=(PING_TIMEOUT_MS / 1000.0) + 3.0)
        except Exception:
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass


async def resolve_windows_name(ip: str, sem: asyncio.Semaphore | None = None) -> str:
    async def _resolve() -> str:
        # 1. NetBIOS / nbtstat
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                "nbtstat", "-A", ip,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=_CREATE_NO_WINDOW,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=NBTSTAT_TIMEOUT_SEC)
            text = stdout.decode("latin1", errors="ignore")
            matches = re.findall(r"([A-Za-z0-9_\-\.\$]+)\s+<00>\s+UNIQUE", text, re.IGNORECASE)
            if matches:
                return matches[0].strip()
        except Exception:
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass

        # 2. Reverse DNS / LLMNR
        loop = asyncio.get_running_loop()
        try:
            host, _, _ = await asyncio.wait_for(
                loop.run_in_executor(None, socket.gethostbyaddr, ip),
                timeout=DNS_TIMEOUT_SEC,
            )
            return host
        except Exception:
            return "Unknown / Non-Windows"

    if sem is not None:
        async with sem:
            return await _resolve()
    return await _resolve()


def read_arp_cache() -> Dict[str, str]:
    """
    Parses Windows ARP table. Filters out multicast/broadcast entries
    and preserves real unicast devices (both dynamic and static).
    """
    try:
        output = subprocess.check_output(
            ["arp", "-a"],
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        ).decode("latin1", errors="ignore")
    except Exception:
        return {}

    entries = {}
    pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+(\w+)")
    for match in pattern.finditer(output):
        ip, mac, _ = match.groups()
        norm_mac = normalize_mac(mac)

        # Skip broadcast and multicast MACs
        if norm_mac in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
            continue
        if norm_mac.startswith("01-00-5e") or norm_mac.startswith("33-33-"):
            continue

        # Skip multicast/broadcast IP ranges
        try:
            ip_obj = ipaddress.IPv4Address(ip)
            if ip_obj.is_multicast or ip_obj.is_reserved or ip.endswith(".255"):
                continue
        except Exception:
            continue

        entries[ip] = norm_mac
    return entries


def parse_and_validate_subnets(subnet_strings: List[str]) -> Tuple[List[ipaddress.IPv4Network], List[str]]:
    """
    Validates subnet strings or individual IPs and returns valid networks and error strings.
    """
    valid_nets = []
    errors = []

    for raw in subnet_strings:
        item = raw.strip()
        if not item:
            continue
        try:
            if "/" not in item:
                # Single host IP entered, treat as /32
                net = ipaddress.ip_network(f"{item}/32", strict=False)
            else:
                net = ipaddress.ip_network(item, strict=False)

            if net.num_addresses > 4096:
                errors.append(f"Subnet {item} is too large ({net.num_addresses} IPs). Maximum 4096 allowed per scan.")
                continue

            valid_nets.append(net)
        except Exception as e:
            errors.append(f"Invalid subnet/IP '{item}': {e}")

    return valid_nets, errors


async def scan_multiple_subnets(cidrs: List[str]) -> Tuple[List[Dict[str, str]], List[Tuple[str, str]], List[str]]:
    """
    Performs concurrent pings across target subnets with semaphore throttling.
    Returns:
      - active_records: list of dicts with ip_address, mac_address, hostname, vendor
      - free_records: list of (ip_address, subnet_str) tuples accurately mapped to their subnet
      - all_hosts: list of all scanned host IP strings
    """
    valid_nets, _ = parse_and_validate_subnets(cidrs)
    if not valid_nets:
        return [], [], []

    subnet_map = {}
    all_hosts = []

    for net in valid_nets:
        net_str = str(net)
        if net.num_addresses == 1:
            hosts = [str(net.network_address)]
        else:
            hosts = [str(ip) for ip in net.hosts()]

        for h in hosts:
            all_hosts.append(h)
            subnet_map[h] = net_str

    # Ping sweep throttled by semaphore to prevent socket/process exhaustion
    sem = asyncio.Semaphore(PING_CONCURRENCY_LIMIT)
    await asyncio.gather(*(_ping_host(ip, sem) for ip in all_hosts))

    arp_table = read_arp_cache()
    taken_ips = [ip for ip in all_hosts if ip in arp_table]

    name_sem = asyncio.Semaphore(24)
    names = await asyncio.gather(*(resolve_windows_name(ip, name_sem) for ip in taken_ips))

    active_records = []
    for ip, name in zip(taken_ips, names):
        mac = arp_table[ip]
        active_records.append({
            "ip_address": ip,
            "mac_address": mac,
            "hostname": name,
            "vendor": lookup_vendor(mac),
        })

    free_ips_list = [ip for ip in all_hosts if ip not in arp_table]
    free_records = [(ip, subnet_map[ip]) for ip in free_ips_list]

    return active_records, free_records, all_hosts


# ----------------- ADMIN TOOLBOX HELPERS -----------------

async def check_port(ip: str, port: int, timeout: float = 0.6) -> bool:
    """Tests if a TCP port is open on the target host."""
    try:
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def audit_host_ports(ip: str) -> Dict[int, Tuple[str, bool]]:
    """Quickly probes all common administrative ports concurrently."""
    tasks = [check_port(ip, port) for port in COMMON_ADMIN_PORTS.keys()]
    results = await asyncio.gather(*tasks)
    return {
        port: (COMMON_ADMIN_PORTS[port], isOpen)
        for port, isOpen in zip(COMMON_ADMIN_PORTS.keys(), results)
    }


class _MIB_IPADDRROW(ctypes.Structure):
    """Win32 MIB_IPADDRROW returned by GetIpAddrTable (iphlpapi.dll)."""

    _fields_ = [
        ("dwAddr", ctypes.c_uint32),
        ("dwIndex", ctypes.c_uint32),
        ("dwMask", ctypes.c_uint32),
        ("dwBCastAddr", ctypes.c_uint32),
        ("dwReasmSize", ctypes.c_uint32),
        ("unused1", ctypes.c_ushort),
        ("wType", ctypes.c_ushort),
    ]


_LOCAL_SUBNET_CACHE: Dict[str, Any] = {"ts": 0.0, "rows": []}
_LOCAL_SUBNET_TTL = 60.0


def _ipv4_from_dword(value: int) -> str:
    # Windows stores the address in network byte order inside a little-endian DWORD.
    return socket.inet_ntoa(struct.pack("<L", value & 0xFFFFFFFF))


def get_local_ipv4_subnets(refresh: bool = False) -> List[Tuple[str, int, str]]:
    """Returns (local_ip, prefix_len, directed_broadcast) for every usable local IPv4.

    Read from the Windows IP table so the real netmask is used. Hardcoding /24
    breaks Wake-on-LAN on any LAN wider than a /24 (e.g. a /16 lab network).
    """
    now = time.monotonic()
    if not refresh and _LOCAL_SUBNET_CACHE["rows"] and now - _LOCAL_SUBNET_CACHE["ts"] < _LOCAL_SUBNET_TTL:
        return list(_LOCAL_SUBNET_CACHE["rows"])

    rows: List[Tuple[str, int, str]] = []
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi.dll")
        size = ctypes.c_ulong(0)
        iphlpapi.GetIpAddrTable(None, ctypes.byref(size), False)
        if size.value > 0:
            buf = ctypes.create_string_buffer(size.value)
            if iphlpapi.GetIpAddrTable(buf, ctypes.byref(size), False) == 0:
                count = min(ctypes.c_uint32.from_buffer(buf).value, 64)
                offset = 4
                row_size = ctypes.sizeof(_MIB_IPADDRROW)
                for index in range(count):
                    row = _MIB_IPADDRROW.from_buffer(buf, offset + index * row_size)
                    ip = _ipv4_from_dword(row.dwAddr)
                    mask = _ipv4_from_dword(row.dwMask)
                    if ip.startswith(("127.", "0.", "169.254.")) or mask == "0.0.0.0":
                        continue
                    try:
                        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    except ValueError:
                        continue
                    if net.prefixlen >= 31:
                        continue
                    rows.append((ip, net.prefixlen, str(net.broadcast_address)))
    except Exception:
        rows = []

    if not rows:
        # Fallback: assume /24 for every local address reported by the resolver.
        try:
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                if ip.startswith(("127.", "169.254.", "0.")):
                    continue
                net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
                rows.append((ip, 24, str(net.broadcast_address)))
        except OSError:
            rows = []

    _LOCAL_SUBNET_CACHE.update({"ts": now, "rows": rows})
    return list(rows)


def get_local_ipv4_broadcasts(refresh: bool = False) -> List[str]:
    """Every directed broadcast of this host, plus the limited broadcast fallback."""
    targets: List[str] = ["255.255.255.255"]
    for _ip, _prefix, broadcast in get_local_ipv4_subnets(refresh=refresh):
        if broadcast not in targets:
            targets.append(broadcast)
    return targets


def default_scan_cidrs() -> List[str]:
    """Best-effort scan targets for a fresh install: this host's own LAN(s).

    A distributed tool must never default to public address space; the first
    scan has to stay on the network the machine is actually attached to.
    Oversized LANs are narrowed to a /24 around the local address because the
    scanner refuses networks larger than 4096 addresses.
    """
    cidrs: List[str] = []
    for ip, prefix, _broadcast in get_local_ipv4_subnets():
        try:
            net = ipaddress.IPv4Network(f"{ip}/{prefix}", strict=False)
        except ValueError:
            continue
        if net.num_addresses > 4096:
            net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        text = str(net)
        if text not in cidrs:
            cidrs.append(text)
    return cidrs or ["192.168.1.0/24"]


def build_magic_packet(mac_address: str) -> bytes | None:
    """Returns the 102-byte WoL magic packet for a MAC, or None when it is unusable."""
    clean_mac = re.sub(r"[^0-9A-Fa-f]", "", str(mac_address or ""))
    if len(clean_mac) != 12:
        return None
    try:
        mac_bytes = bytes.fromhex(clean_mac)
    except ValueError:
        return None
    return b"\xff" * 6 + mac_bytes * 16


def send_wake_on_lan(
    mac_address: str,
    broadcast_ip: str = "255.255.255.255",
    port: int = 9,
    *,
    repeats: int = 3,
    source_ip: str | None = None,
    delay: float = 0.05,
) -> bool:
    """Sends a burst of Wake-on-LAN Magic Packets to one broadcast address.

    Returns True when at least one packet left the host. Send failures (firewall,
    unreachable network, bad broadcast) are swallowed and reported as False so the
    API can surface a real error instead of a 500.
    """
    magic_packet = build_magic_packet(mac_address)
    if magic_packet is None:
        return False
    attempts = max(1, min(int(repeats or 1), 10))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if source_ip:
                sock.bind((source_ip, 0))
            for attempt in range(attempts):
                sock.sendto(magic_packet, (broadcast_ip, int(port)))
                if attempt + 1 < attempts:
                    time.sleep(delay)
    except OSError:
        return False
    return True


def run_live_ping(ip: str, count: int = 3) -> Dict[str, Any]:
    """Runs a live ping test against a host and returns output and round-trip stats."""
    try:
        proc = subprocess.run(
            ["ping", "-n", str(count), "-w", "1500", ip],
            capture_output=True,
            encoding="latin1",
            errors="ignore",
            timeout=max(12, count * 3),
            creationflags=_CREATE_NO_WINDOW,
        )
        output = proc.stdout or ""
        has_reply = bool(re.search(r"TTL=\d+", output, re.IGNORECASE))
        is_alive = has_reply or (proc.returncode == 0 and "unreachable" not in output.lower())
        return {"alive": is_alive, "output": output}
    except Exception as e:
        return {"alive": False, "output": f"Ping error: {e}"}
