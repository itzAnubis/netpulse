"""Passive & lightweight active discovery beyond ARP (stdlib only).

- mDNS multicast browse (_services._dns-sd._udp.local on 224.0.0.251:5353)
- SSDP / UPnP M-SEARCH (239.255.255.250:1900)
- Reverse DNS (socket.gethostbyaddr)
- Optional read-only SNMP v2c GET (sysName / sysDescr) when community is set
"""

import socket
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

import db
from utils import normalize_mac

MDNS_ADDR = ("224.0.0.251", 5353)
SSDP_ADDR = ("239.255.255.250", 1900)


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("utf-8") for p in name.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _build_mdns_query(qname: str = "_services._dns-sd._udp.local", qtype: int = 12) -> bytes:
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack(">HH", qtype, 1)
    return header + question


def _read_dns_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_offset = offset
    seen = set()
    while offset < len(data):
        if offset in seen:
            break
        seen.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), (orig_offset if jumped else offset)


def _infer_type_from_services(services: List[str], server_header: str = "") -> str:
    joined = " ".join(services).lower() + " " + server_header.lower()
    if "_ipp" in joined or "_printer" in joined or "printer" in joined:
        return "Printer"
    if "_googlecast" in joined or "_airplay" in joined or "chromecast" in joined or "tv" in joined:
        return "Media / TV"
    if "_smb" in joined or "_afpovertcp" in joined or "synology" in joined or "nas" in joined:
        return "NAS / Storage"
    if "_ssh" in joined or "_sftp" in joined:
        return "Server / Linux"
    if "_http" in joined:
        return "Web / IoT Device"
    if "router" in joined or "gateway" in joined or "igd" in joined:
        return "Router / Gateway"
    return ""


def probe_mdns(timeout: float = 1.5) -> Dict[str, Dict[str, Any]]:
    """Send an mDNS PTR browse and collect responding IPs + service names."""
    results: Dict[str, Dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.35)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        for qname in ("_services._dns-sd._udp.local", "_http._tcp.local", "_ipp._tcp.local", "_googlecast._tcp.local"):
            try:
                sock.sendto(_build_mdns_query(qname, qtype=12), MDNS_ADDR)
            except OSError:
                pass

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, (src_ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break

            if len(data) < 12:
                continue
            qdcount, ancount, nscount, arcount = struct.unpack(">HHHH", data[4:12])
            offset = 12
            for _ in range(qdcount):
                _, offset = _read_dns_name(data, offset)
                offset += 4

            entry = results.setdefault(src_ip, {"services": [], "hostname": ""})
            for _ in range(ancount + nscount + arcount):
                if offset >= len(data):
                    break
                rname, offset = _read_dns_name(data, offset)
                if offset + 10 > len(data):
                    break
                rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
                offset += 10
                rdata_end = offset + rdlen
                if rdata_end > len(data):
                    break
                if rtype == 12:  # PTR
                    ptr_name, _ = _read_dns_name(data, offset)
                    if ptr_name:
                        entry["services"].append(ptr_name)
                elif rtype == 1 and rdlen == 4:  # A record
                    if rname.endswith(".local") and not entry["hostname"]:
                        entry["hostname"] = rname[:-6]
                offset = rdata_end
    finally:
        sock.close()
    return results


def probe_ssdp(timeout: float = 1.5) -> Dict[str, Dict[str, str]]:
    """Send an SSDP M-SEARCH and collect SERVER / ST headers per IP."""
    msg = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 1\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode("ascii")

    results: Dict[str, Dict[str, str]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.settimeout(0.35)
        try:
            sock.sendto(msg, SSDP_ADDR)
        except OSError:
            return results

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                data, (src_ip, _port) = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            text = data.decode("utf-8", errors="replace")
            headers: Dict[str, str] = {}
            for line in text.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().upper()] = v.strip()
            entry = results.setdefault(src_ip, {"server": "", "st": ""})
            if headers.get("SERVER"):
                entry["server"] = headers["SERVER"]
            if headers.get("ST"):
                entry["st"] = headers["ST"]
    finally:
        sock.close()
    return results


def _ber_len(length: int) -> bytes:
    """Encode an ASN.1 BER length (short or long form)."""
    if length < 0x80:
        return bytes([length])
    out = bytearray()
    n = length
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    out.reverse()
    return bytes([0x80 | len(out)]) + bytes(out)


def _snmp_get_sysname(ip: str, community: str, timeout: float = 0.6) -> Optional[str]:
    """Minimal read-only SNMP v2c GET for sysName (1.3.6.1.2.1.1.5.0), stdlib only."""
    if not community:
        return None
    comm_bytes = community.encode("ascii", errors="ignore")
    # OID 1.3.6.1.2.1.1.5.0 -> 2b 06 01 02 01 01 05 00
    oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x05\x00"
    vb_body = oid + b"\x05\x00"
    varbind = b"\x30" + _ber_len(len(vb_body)) + vb_body
    varbind_list = b"\x30" + _ber_len(len(varbind)) + varbind
    req_id = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00"
    pdu_body = req_id + varbind_list
    pdu = b"\xa0" + _ber_len(len(pdu_body)) + pdu_body
    ver = b"\x02\x01\x01"  # SNMPv2c
    comm = b"\x04" + _ber_len(len(comm_bytes)) + comm_bytes
    msg_body = ver + comm + pdu
    packet = b"\x30" + _ber_len(len(msg_body)) + msg_body

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 161))
        resp, _ = sock.recvfrom(2048)
        # Extract printable trailing OctetString if present
        idx = resp.rfind(b"\x04")
        if idx != -1 and idx + 2 <= len(resp):
            ln = resp[idx + 1]
            if idx + 2 + ln <= len(resp):
                val = resp[idx + 2 : idx + 2 + ln].decode("utf-8", errors="replace").strip()
                if val and val != community:
                    return val
    except OSError:
        pass
    finally:
        sock.close()
    return None


def run_passive_discovery() -> Dict[str, Any]:
    """Run mDNS + SSDP + reverse DNS (+ optional SNMP) and persist device_identity rows."""
    devices_df = db.get_all_devices()
    ip_to_mac: Dict[str, str] = {}
    if not devices_df.empty:
        for _, row in devices_df.iterrows():
            ip = str(row.get("current_ip") or "").strip()
            mac = normalize_mac(str(row.get("mac_address") or ""))
            if ip and mac:
                ip_to_mac[ip] = mac

    mdns_hits = probe_mdns(timeout=1.5)
    ssdp_hits = probe_ssdp(timeout=1.5)
    snmp_comm = db.get_setting("snmp_community", "").strip()

    updated = 0
    for ip, mac in ip_to_mac.items():
        sources: List[str] = []
        services: List[str] = []
        pname = ""
        server_hdr = ""

        if ip in mdns_hits:
            sources.append("mDNS")
            services.extend(mdns_hits[ip].get("services", []))
            if mdns_hits[ip].get("hostname"):
                pname = mdns_hits[ip]["hostname"]

        if ip in ssdp_hits:
            sources.append("SSDP")
            server_hdr = ssdp_hits[ip].get("server", "")
            if ssdp_hits[ip].get("st"):
                services.append(ssdp_hits[ip]["st"])

        if not pname:
            try:
                from concurrent.futures import ThreadPoolExecutor

                with ThreadPoolExecutor(max_workers=1) as ex:
                    fut = ex.submit(socket.gethostbyaddr, ip)
                    rdns, _, _ = fut.result(timeout=0.3)
                    if rdns and rdns != ip:
                        pname = rdns
                        sources.append("rDNS")
            except Exception:
                pass

        if snmp_comm:
            sysname = _snmp_get_sysname(ip, snmp_comm)
            if sysname:
                pname = sysname
                sources.append("SNMP")

        dtype = _infer_type_from_services(services, server_hdr)
        if sources or dtype or pname:
            db.upsert_device_identity(
                mac_address=mac,
                presentation_name=pname,
                device_type=dtype,
                services=services[:15],
                source=", ".join(sources),
            )
            updated += 1

    return {
        "mdns_ips": len(mdns_hits),
        "ssdp_ips": len(ssdp_hits),
        "identities_updated": updated,
    }
