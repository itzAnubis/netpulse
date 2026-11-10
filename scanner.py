import asyncio
import ipaddress
import re
import socket
import subprocess
from typing import Dict, List, Tuple
from config import DNS_TIMEOUT_SEC, NBTSTAT_TIMEOUT_SEC, PING_TIMEOUT_MS


async def _ping_host(ip: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "ping", "-n", "1", "-w", str(PING_TIMEOUT_MS), str(ip),
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.DEVNULL,
    )
    await proc.wait()


async def resolve_windows_name(ip: str) -> str:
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
            timeout=DNS_TIMEOUT_SEC,
        )
        return host
    except Exception:
        return "Unknown / Non-Windows"


def read_arp_cache() -> Dict[str, str]:
    output = subprocess.check_output(["arp", "-a"]).decode("latin1", errors="ignore")
    entries = {}
    pattern = re.compile(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+(\w+)")
    for match in pattern.finditer(output):
        ip, mac, entry_type = match.groups()
        if entry_type.lower() == "dynamic":
            entries[ip] = mac.lower()
    return entries


async def scan_multiple_subnets(cidrs: List[str]) -> Tuple[List[Dict[str, str]], List[str], List[str]]:
    """
    Accepts a list of CIDR strings (e.g. ['1.55.2.0/24', '192.168.1.0/24']).
    Performs concurrent pings across all subnets and collects ARP & Hostnames.
    """
    all_hosts = []
    for cidr in cidrs:
        cidr_clean = cidr.strip()
        if cidr_clean:
            net = ipaddress.ip_network(cidr_clean, strict=False)
            all_hosts.extend([str(ip) for ip in net.hosts()])

    # Ping sweep across all target subnets concurrently
    await asyncio.gather(*(_ping_host(ip) for ip in all_hosts))

    arp_table = read_arp_cache()
    taken_ips = [ip for ip in all_hosts if ip in arp_table]

    names = await asyncio.gather(*(resolve_windows_name(ip) for ip in taken_ips))

    active_records = [
        {"ip_address": ip, "mac_address": arp_table[ip], "hostname": name}
        for ip, name in zip(taken_ips, names)
    ]
    free_ips = [ip for ip in all_hosts if ip not in arp_table]

    return active_records, free_ips, all_hosts