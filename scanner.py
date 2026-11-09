import asyncio
import ipaddress
import re
import socket
import subprocess
from typing import Dict, List, Tuple
from config import DNS_TIMEOUT_SEC, NBTSTAT_TIMEOUT_SEC, PING_TIMEOUT_MS


async def _ping_host(ip: str) -> None:
    """Pings an individual host to populate the local OS ARP cache table."""
    proc = await asyncio.create_subprocess_exec(
        "ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), str(ip),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.wait()


async def resolve_windows_name(ip: str) -> str:
    """Queries NetBIOS computer name table (UDP 137), falling back to Reverse DNS."""
    # 1. NetBIOS / nbtstat
    try:
        proc = await asyncio.create_subprocess_exec(
            "nbtstat", "-A", ip,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=NBTSTAT_TIMEOUT_SEC)
        text = stdout.decode("latin1", errors="ignore")
        matches = re.findall(r"([A-Za-z0-9_\-\.\$]+)\s+<00>\s+UNIQUE", text, re.IGNORECASE)
        if matches:
            return matches[0].strip()
    except Exception:
        pass

    # 2. Reverse DNS / LLMNR
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=DNS_TIMEOUT_SEC
        )
        return host
    except Exception:
        return "Unknown / Non-Windows"


def read_arp_cache() -> Dict[str, str]:
    """Reads the local Windows ARP table for dynamically discovered MACs."""
    output = subprocess.check_output(["arp", "-a"]).decode("latin1", errors="ignore")
    entries = {}
    pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+(\w+)")
    for match in pattern.finditer(output):
        ip, mac, entry_type = match.groups()
        if entry_type.lower() == "dynamic":
            entries[ip] = mac.lower()
    return entries


async def scan_subnet(cidr: str) -> Tuple[List[Dict[str, str]], List[str], List[str]]:
    """
    Scans a given CIDR subnet.
    Returns:
        (active_devices, free_ips, all_subnet_hosts)
    """
    net = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(ip) for ip in net.hosts()]

    # Trigger concurrent ICMP requests to update ARP cache
    await asyncio.gather(*(_ping_host(ip) for ip in hosts))

    arp_table = read_arp_cache()
    taken_ips = [ip for ip in hosts if ip in arp_table]

    # Resolve hostnames concurrently only for responding IPs
    names = await asyncio.gather(*(resolve_windows_name(ip) for ip in taken_ips))

    active_records = [
        {"ip_address": ip, "mac_address": arp_table[ip], "hostname": name}
        for ip, name in zip(taken_ips, names)
    ]
    free_ips = [ip for ip in hosts if ip not in arp_table]

    return active_records, free_ips, hosts