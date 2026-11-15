import asyncio
import ipaddress
import math
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import config
import db
import proximity
import scanner
import sessions
from utils import normalize_mac

app = FastAPI(title="NetPulse IP API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup() -> None:
    db.init_db()


def _df_records(df) -> List[Dict[str, Any]]:
    if df is None or df.empty:
        return []
    # Replace NaN/NaT with None for clean JSON serialization
    cleaned = df.where(df.notnull(), None)
    return cleaned.to_dict(orient="records")


def _get_configured_cidrs() -> List[str]:
    raw = db.get_setting("default_cidrs", ",".join(config.DEFAULT_CIDRS))
    tokens = [t.strip() for t in str(raw or "").split(",") if t.strip()]
    return tokens or list(config.DEFAULT_CIDRS)


class ScanRequest(BaseModel):
    cidrs: Optional[List[str]] = None


class PingRequest(BaseModel):
    ip: Optional[str] = None
    count: Optional[int] = None


class PortScanRequest(BaseModel):
    ip: str
    ports: Optional[List[int]] = None


class LatencySweepRequest(BaseModel):
    count: int = 3
    max_hosts: int = 32


class SettingsUpdateRequest(BaseModel):
    ping_count: Optional[int] = None
    prune_days: Optional[int] = None
    wol_port: Optional[int] = None
    notify_new_devices: Optional[str] = None
    auto_reconcile: Optional[str] = None
    default_cidrs: Optional[str] = None
    ui_language: Optional[str] = None


class CredentialsUpdateRequest(BaseModel):
    custom_name: str = ""
    remote_user: str = ""
    remote_password: Optional[str] = None
    notes: str = ""
    tags: Optional[str] = None


@app.get("/api/overview")
def get_overview() -> Dict[str, Any]:
    summary = db.get_inventory_summary()
    subnets = _df_records(db.get_subnet_utilization())
    devices = _df_records(db.get_all_devices())
    latency_rows = _df_records(db.get_latest_latency_snapshot())

    # Vendor distribution from real devices
    vendor_counts: Dict[str, int] = {}
    for d in devices:
        v = (d.get("vendor") or "Generic Device").strip() or "Generic Device"
        vendor_counts[v] = vendor_counts.get(v, 0) + 1

    total_devs = len(devices) or 1
    top_vendors = [
        {
            "name": name,
            "count": count,
            "pct": round((count / total_devs) * 100),
        }
        for name, count in sorted(vendor_counts.items(), key=lambda x: (-x[1], x[0]))[:5]
    ]

    rtts = [
        float(r["rtt_median"])
        for r in latency_rows
        if r.get("rtt_median") is not None and float(r["rtt_median"]) >= 0
    ]
    avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None
    min_rtt = round(min(rtts), 2) if rtts else None
    max_rtt = round(max(rtts), 2) if rtts else None
    high_latency_nodes = [
        {
            "ip": r.get("ip_address", ""),
            "mac": r.get("mac_address", ""),
            "rtt_median": round(float(r["rtt_median"]), 1),
            "jitter": round(float(r.get("jitter") or 0), 1),
        }
        for r in latency_rows
        if r.get("rtt_median") is not None and float(r["rtt_median"]) > 20.0
    ]

    return {
        "summary": summary,
        "subnets": subnets,
        "configured_cidrs": _get_configured_cidrs(),
        "top_vendors": top_vendors,
        "latency_stats": {
            "avg_ms": avg_rtt,
            "min_ms": min_rtt,
            "max_ms": max_rtt,
            "sampled_count": len(rtts),
            "high_latency_nodes": high_latency_nodes,
        },
    }


@app.get("/api/devices")
def get_devices() -> Dict[str, Any]:
    devices = _df_records(db.get_all_devices())
    latency_rows = _df_records(db.get_latest_latency_snapshot())
    lat_by_mac = {normalize_mac(str(r.get("mac_address", ""))): r for r in latency_rows}
    unconfirmed_macs = {
        normalize_mac(str(r.get("mac_address", "")))
        for r in _df_records(db.get_unconfirmed_devices())
    }

    result = []
    for d in devices:
        mac = normalize_mac(str(d.get("mac_address", "")))
        ip = str(d.get("current_ip") or d.get("ip_address") or "").strip()
        lat = lat_by_mac.get(mac, {})
        # Never expose plaintext remote_password in list endpoint
        d_clean = {k: v for k, v in d.items() if k != "remote_password"}
        d_clean["ip_address"] = ip
        d_clean["confirmed"] = 0 if mac in unconfirmed_macs else 1
        d_clean["has_credentials"] = bool(
            (d.get("remote_user") or "").strip() or (d.get("remote_password") or "").strip()
        )
        d_clean["rtt_median"] = (
            round(float(lat["rtt_median"]), 2) if lat.get("rtt_median") is not None else None
        )
        d_clean["jitter"] = (
            round(float(lat["jitter"]), 2) if lat.get("jitter") is not None else None
        )
        d_clean["hops"] = int(lat["hops"]) if lat.get("hops") is not None else None
        result.append(d_clean)

    return {"devices": result, "count": len(result)}


@app.get("/api/devices/{mac}")
def get_device_detail(mac: str) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    device = dict(detail["device"])
    device.pop("remote_password", None)
    return {
        "device": device,
        "ips": _df_records(detail["ip_history"]),
        "events": _df_records(detail["events"]),
        "status_history": _df_records(db.get_status_history(mac, limit=30)),
        "latency_history": _df_records(db.get_latency_history(mac, limit=30)),
    }


@app.post("/api/scan")
async def run_scan(req: ScanRequest = ScanRequest()) -> Dict[str, Any]:
    cidrs = req.cidrs if req.cidrs else _get_configured_cidrs()
    valid_nets, invalid = scanner.parse_and_validate_subnets(cidrs)
    if not valid_nets:
        raise HTTPException(
            status_code=400,
            detail=f"No valid subnets to scan. Invalid entries: {invalid}",
        )

    valid_strs = [str(n) for n in valid_nets]
    active_records, free_records, all_hosts = await scanner.scan_multiple_subnets(valid_strs)

    diff = db.compute_scan_diff(active_records, set(all_hosts))
    db.upsert_devices(active_records, set(all_hosts))
    db.save_free_ips(free_records, valid_strs)
    db.record_device_status_history()

    for mac, ip in diff.get("new_devices", []):
        db.log_event("INFO", "device_new", f"New device {ip}", mac_address=mac, ip_address=ip)
    for mac, ip in diff.get("came_online", []):
        db.log_event("INFO", "device_online", f"Came online at {ip}", mac_address=mac, ip_address=ip)
    for mac, ip in diff.get("went_offline", []):
        db.log_event("INFO", "device_offline", f"Went offline (was {ip})", mac_address=mac, ip_address=ip)
    for mac, old_ip, new_ip in diff.get("ip_changed", []):
        db.log_event("WARNING", "ip_changed", f"IP changed {old_ip} -> {new_ip}", mac_address=mac, ip_address=new_ip)
    for mac, old_name, new_name in diff.get("hostname_changed", []):
        db.log_event("INFO", "hostname_changed", f"Hostname changed {old_name} -> {new_name}", mac_address=mac)

    db.log_event(
        "INFO",
        "scan",
        f"Scanned {', '.join(valid_strs)}: {len(active_records)} online, {len(free_records)} free",
    )

    return {
        "scanned_subnets": valid_strs,
        "invalid_subnets": invalid,
        "online_count": len(active_records),
        "free_count": len(free_records),
        "diff": diff,
    }


@app.post("/api/devices/{mac}/ping")
def ping_device(mac: str, req: PingRequest = PingRequest()) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    ip = req.ip
    if not ip and detail:
        ips_df = detail["ip_history"]
        if not ips_df.empty:
            ip = str(ips_df.iloc[0]["ip_address"])
    if not ip:
        raise HTTPException(status_code=400, detail="No IP address available for device")

    count = req.count or db.get_setting_int("ping_count", 4)
    res = scanner.run_live_ping(ip, count=max(1, min(count, 20)))
    parsed = proximity.parse_ping_output(res.get("output", ""))
    norm_mac = normalize_mac(mac)
    if parsed and norm_mac:
        db.save_latency_samples([{"mac_address": norm_mac, "ip_address": ip, **parsed}])
    return {
        "ip": ip,
        "alive": res.get("alive", False),
        "output": res.get("output", ""),
        "stats": parsed,
    }


@app.post("/api/devices/{mac}/wol")
def wake_device(mac: str) -> Dict[str, Any]:
    port = db.get_setting_int("wol_port", 9)
    ok = scanner.send_wake_on_lan(mac, port=port)
    if not ok:
        raise HTTPException(status_code=400, detail="Invalid MAC address for Wake-on-LAN")
    db.log_event("INFO", "wol", f"Sent Wake-on-LAN packet on UDP/{port}", mac_address=normalize_mac(mac), port=port)
    return {"ok": True, "mac": normalize_mac(mac), "port": port}


@app.post("/api/devices/{mac}/confirm")
def confirm_device(mac: str) -> Dict[str, Any]:
    db.confirm_device(mac)
    db.log_event("INFO", "confirm", "Device confirmed by operator", mac_address=normalize_mac(mac))
    return {"ok": True, "mac": normalize_mac(mac)}


@app.post("/api/devices/{mac}/credentials")
def update_credentials(mac: str, req: CredentialsUpdateRequest) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    existing = detail["device"]
    password = (
        req.remote_password
        if req.remote_password is not None
        else str(existing.get("remote_password") or "")
    )
    db.update_device_credentials(
        mac=mac,
        custom_name=req.custom_name.strip(),
        remote_user=req.remote_user.strip(),
        remote_password=password,
        notes=req.notes.strip(),
        tags=req.tags.strip() if req.tags is not None else None,
    )
    db.log_event(
        "INFO",
        "credentials",
        f"Updated name/credentials for {req.custom_name.strip() or normalize_mac(mac)}",
        mac_address=normalize_mac(mac),
    )
    return {"ok": True, "mac": normalize_mac(mac)}


@app.get("/api/devices/{mac}/rdp")
def download_rdp(mac: str, ip: Optional[str] = Query(default=None)):
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    dev = detail["device"]
    target_ip = (ip or "").strip()
    if not target_ip:
        ips_df = detail["ip_history"]
        if not ips_df.empty:
            target_ip = str(ips_df.iloc[0]["ip_address"] or "").strip()
    if not target_ip:
        raise HTTPException(status_code=400, detail="No IP address available for RDP file")

    username = str(dev.get("remote_user") or "").strip()
    lines = [
        f"full address:s:{target_ip}",
        "prompt for credentials:i:1",
        "administrative session:i:0",
        "screen mode id:i:2",
        "smart sizing:i:1",
    ]
    if username:
        lines.append(f"username:s:{username}")
    rdp_content = "\r\n".join(lines) + "\r\n"

    raw_name = str(dev.get("custom_name") or dev.get("hostname") or target_ip).strip()
    safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in raw_name) or target_ip
    db.log_event("INFO", "rdp", f"Generated .rdp file for {target_ip}", mac_address=normalize_mac(mac), ip_address=target_ip)
    return Response(
        content=rdp_content,
        media_type="application/x-rdp",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.rdp"'},
    )


@app.get("/api/latency")
def get_latency_map() -> Dict[str, Any]:
    devices = _df_records(db.get_all_devices())
    snapshot = _df_records(db.get_latest_latency_snapshot())
    snap_by_mac = {normalize_mac(str(r.get("mac_address", ""))): r for r in snapshot}

    nodes = []
    metrics = []
    subnets = []

    for d in devices:
        mac = normalize_mac(str(d.get("mac_address", "")))
        ip = str(d.get("current_ip") or d.get("ip_address") or "").strip()
        if not ip:
            continue
        s = snap_by_mac.get(mac, {})
        rtt = float(s["rtt_median"]) if s.get("rtt_median") is not None else None
        jitter = float(s["jitter"]) if s.get("jitter") is not None else 0.0
        hops = int(s["hops"]) if s.get("hops") is not None else None

        # Derive subnet /24 label
        try:
            net = ipaddress.ip_network(f"{ip}/24", strict=False)
            subnet_str = str(net)
        except ValueError:
            subnet_str = "unknown"

        is_infra = proximity.is_infrastructure(
            vendor=str(d.get("vendor") or ""),
            hostname=str(d.get("custom_name") or d.get("hostname") or ""),
            tags=str(d.get("tags") or ""),
        )

        nodes.append(
            {
                "mac": mac,
                "ip": ip,
                "name": str(d.get("custom_name") or d.get("hostname") or ip),
                "vendor": str(d.get("vendor") or "Generic Device"),
                "status": str(d.get("status") or "Offline"),
                "tags": str(d.get("tags") or ""),
                "is_infra": is_infra,
                "subnet": subnet_str,
                "rtt_median": round(rtt, 2) if rtt is not None else None,
                "rtt_min": round(float(s["rtt_min"]), 2) if s.get("rtt_min") is not None else None,
                "rtt_max": round(float(s["rtt_max"]), 2) if s.get("rtt_max") is not None else None,
                "jitter": round(jitter, 2) if s.get("jitter") is not None else None,
                "hops": hops,
                "replies": int(s["replies"]) if s.get("replies") is not None else 0,
                "ts": s.get("ts") or d.get("last_seen") or "",
            }
        )
        metrics.append(
            {
                "rtt_median": rtt if rtt is not None else 999.0,
                "jitter": jitter,
                "hops": hops if hops is not None else 1,
            }
        )
        subnets.append(subnet_str)

    # Position nodes radially on a 0..100% canvas based on log(rtt) and angle
    # so the concentric radar rings (<2ms, 2-10ms, 10-45ms, >50ms) match real latency.
    n = len(nodes)
    for idx, node in enumerate(nodes):
        rtt = node["rtt_median"]
        if rtt is None:
            radius_pct = 40.5 + (idx % 3) * 2.5
        elif rtt < 2.0:
            radius_pct = 8.0 + (rtt / 2.0) * 5.0
        elif rtt < 10.0:
            radius_pct = 13.0 + ((rtt - 2.0) / 8.0) * 10.0
        elif rtt <= 45.0:
            radius_pct = 23.0 + ((rtt - 10.0) / 35.0) * 12.0
        else:
            radius_pct = min(46.0, 35.0 + math.log10(max(1.0, rtt - 44.0)) * 6.0)

        angle = (2 * math.pi * idx) / max(n, 1) - math.pi / 2
        node["x_pct"] = round(50.0 + radius_pct * math.cos(angle), 2)
        node["y_pct"] = round(50.0 + radius_pct * math.sin(angle), 2)

    clusters = []
    neighbors_map: Dict[str, List[Dict[str, Any]]] = {}
    if n >= 2:
        try:
            report = proximity.build_proximity_report(metrics, subnets, k=min(3, n - 1))
            labels = report.get("labels", [])
            dist_matrix = report.get("distances")
            knn = report.get("neighbors", [])

            cluster_buckets: Dict[int, List[Dict[str, Any]]] = {}
            for idx, node in enumerate(nodes):
                lbl = int(labels[idx]) if idx < len(labels) else 0
                node["cluster"] = lbl
                cluster_buckets.setdefault(lbl, []).append(node)

                nbrs = []
                if idx < len(knn):
                    for n_idx in knn[idx]:
                        other = nodes[n_idx]
                        d_val = (
                            float(dist_matrix[idx][n_idx])
                            if dist_matrix is not None
                            else 0.0
                        )
                        nbrs.append(
                            {
                                "mac": other["mac"],
                                "name": other["name"],
                                "ip": other["ip"],
                                "rtt_median": other["rtt_median"],
                                "distance": round(d_val, 2),
                            }
                        )
                neighbors_map[node["mac"]] = nbrs

            for lbl, members in sorted(cluster_buckets.items()):
                rtts = [m["rtt_median"] for m in members if m["rtt_median"] is not None]
                clusters.append(
                    {
                        "id": lbl,
                        "count": len(members),
                        "avg_rtt": round(sum(rtts) / len(rtts), 2) if rtts else None,
                    }
                )
        except Exception:
            pass

    return {
        "nodes": nodes,
        "clusters": clusters,
        "neighbors": neighbors_map,
        "sampled_count": len([nd for nd in nodes if nd["rtt_median"] is not None]),
    }


@app.post("/api/latency/sweep")
async def run_latency_sweep(req: LatencySweepRequest = LatencySweepRequest()) -> Dict[str, Any]:
    devices = _df_records(db.get_all_devices())
    targets = [
        {
            "mac_address": normalize_mac(str(d.get("mac_address", ""))),
            "ip_address": str(d.get("current_ip") or d.get("ip_address") or "").strip(),
        }
        for d in devices
        if str(d.get("current_ip") or d.get("ip_address") or "").strip()
        and d.get("status") == "Online"
    ][: req.max_hosts]

    if not targets:
        return {"swept": 0, "saved": 0, "message": "No online devices with IP addresses to sweep."}

    ip_to_mac = {t["ip_address"]: t["mac_address"] for t in targets}
    raw_samples = await asyncio.to_thread(
        proximity.run_latency_sweep, list(ip_to_mac.keys()), count=max(1, min(req.count, 5))
    )
    rows = [
        {"mac_address": ip_to_mac[ip], "ip_address": ip, **metrics}
        for ip, metrics in raw_samples.items()
        if ip in ip_to_mac
    ]
    saved = db.save_latency_samples(rows)
    db.log_event("INFO", "latency_sweep", f"Swept {len(targets)} online hosts ({saved} samples saved)")
    return {"swept": len(targets), "saved": saved}


@app.post("/api/ports/scan")
async def scan_host_ports(req: PortScanRequest) -> Dict[str, Any]:
    ip = req.ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    if req.ports:
        clean_ports = sorted({int(p) for p in req.ports if 1 <= int(p) <= 65535})[:100]
        checks = await asyncio.gather(*(scanner.check_port(ip, p) for p in clean_ports))
        results = [
            {
                "port": p,
                "proto": "TCP",
                "state": "OPEN" if is_open else "CLOSED",
                "service": config.COMMON_ADMIN_PORTS.get(p, "TCP Service"),
            }
            for p, is_open in zip(clean_ports, checks)
        ]
    else:
        audited = await scanner.audit_host_ports(ip)
        results = [
            {
                "port": port,
                "proto": "TCP",
                "state": "OPEN" if is_open else "CLOSED",
                "service": svc_name,
            }
            for port, (svc_name, is_open) in sorted(audited.items())
        ]

    db.log_event(
        "INFO",
        "port_scan",
        f"Port audit on {ip}: {sum(1 for r in results if r['state'] == 'OPEN')}/{len(results)} open",
        ip_address=ip,
    )
    return {"ip": ip, "results": results}


@app.get("/api/sessions")
def get_live_sessions() -> Dict[str, Any]:
    device_index = db.get_device_index()
    snapshot = sessions.get_snapshot(device_index=device_index)
    return snapshot


@app.get("/api/health")
def get_health(subnet: Optional[str] = Query(default=None)) -> Dict[str, Any]:
    subnets = _df_records(db.get_subnet_utilization())
    conflicts = _df_records(db.detect_ip_conflicts())
    events = _df_records(db.get_recent_events(limit=40))
    devices = _df_records(db.get_all_devices())
    free_ips = _df_records(db.get_cached_free_ips())
    latency_rows = _df_records(db.get_latest_latency_snapshot())

    # Pick a /24 subnet for the 254-cell IP Allocation Matrix
    target_subnet = subnet
    if not target_subnet and subnets:
        target_subnet = str(subnets[0]["subnet"])
    if not target_subnet:
        cidrs = _get_configured_cidrs()
        target_subnet = cidrs[0] if cidrs else "192.168.1.0/24"

    lat_by_mac = {normalize_mac(str(r.get("mac_address", ""))): r for r in latency_rows}
    dev_by_ip: Dict[str, Dict[str, Any]] = {}
    for d in devices:
        ip_str = str(d.get("current_ip") or d.get("ip_address") or "").strip()
        if ip_str:
            dev_by_ip[ip_str] = d

    free_set = {str(f.get("ip_address") or "").strip() for f in free_ips}
    conflicts_by_ip = {
        str(c.get("ip_address") or "").strip(): c for c in conflicts if c.get("ip_address")
    }

    matrix = []
    try:
        net = ipaddress.ip_network(target_subnet, strict=False)
        hosts = list(net.hosts())[:254]
    except ValueError:
        net = ipaddress.ip_network("192.168.1.0/24", strict=False)
        hosts = list(net.hosts())[:254]

    for idx, host in enumerate(hosts, start=1):
        ip_str = str(host)
        dev = dev_by_ip.get(ip_str)
        conflict_info = conflicts_by_ip.get(ip_str)
        if conflict_info:
            matrix.append(
                {
                    "octet": idx,
                    "ip": ip_str,
                    "state": "conflict",
                    "conflict": True,
                    "role": f"IP Conflict ({conflict_info.get('mac_count', 2)} MACs)",
                    "hostname": str(conflict_info.get("device_names") or ip_str),
                    "mac": str(conflict_info.get("conflicting_macs") or ""),
                    "vendor": "Multiple MACs claiming IP",
                    "ping": "CONFLICT",
                }
            )
        elif dev:
            mac = normalize_mac(str(dev.get("mac_address", "")))
            lat = lat_by_mac.get(mac, {})
            rtt = lat.get("rtt_median")
            is_online = dev.get("status") == "Online"
            matrix.append(
                {
                    "octet": idx,
                    "ip": ip_str,
                    "state": "online" if is_online else "offline",
                    "conflict": False,
                    "role": "Online Host" if is_online else "Offline Known Host",
                    "hostname": str(dev.get("custom_name") or dev.get("hostname") or ip_str),
                    "mac": mac,
                    "vendor": str(dev.get("vendor") or "Generic Device"),
                    "ping": f"{round(float(rtt), 1)} ms" if rtt is not None else ("Online" if is_online else "Offline"),
                }
            )
        elif ip_str in free_set:
            matrix.append(
                {
                    "octet": idx,
                    "ip": ip_str,
                    "state": "free",
                    "conflict": False,
                    "role": "Available (Absent from ARP)",
                    "hostname": f"Unassigned ({ip_str})",
                    "mac": "None",
                    "vendor": "Vacant",
                    "ping": "No route",
                }
            )
        else:
            matrix.append(
                {
                    "octet": idx,
                    "ip": ip_str,
                    "state": "unknown",
                    "conflict": False,
                    "role": "Not Yet Scanned",
                    "hostname": f"Unscanned ({ip_str})",
                    "mac": "Unknown",
                    "vendor": "Unknown",
                    "ping": "--",
                }
            )

    summary = db.get_inventory_summary()
    total = summary.get("total_devices", 0)
    online = summary.get("online", 0)
    # Simple health score: penalize conflicts and high offline ratio
    score = 100
    if conflicts:
        score -= min(30, len(conflicts) * 10)
    if total > 0:
        offline_ratio = (total - online) / total
        score -= int(offline_ratio * 20)
    score = max(0, min(100, score))

    return {
        "target_subnet": str(net),
        "subnets": subnets,
        "conflicts": conflicts,
        "events": events,
        "matrix": matrix,
        "health_score": score,
        "summary": summary,
    }


@app.get("/api/settings")
def get_settings() -> Dict[str, Any]:
    return {
        "ping_count": db.get_setting_int("ping_count", 4),
        "prune_days": db.get_setting_int("prune_days", 30),
        "wol_port": db.get_setting_int("wol_port", 9),
        "notify_new_devices": db.get_setting("notify_new_devices", "off"),
        "auto_reconcile": db.get_setting("auto_reconcile", "off"),
        "default_cidrs": ", ".join(_get_configured_cidrs()),
        "ui_language": db.get_setting("ui_language", "ar"),
        "db_path": str(config.DB_FILE),
    }


@app.post("/api/settings")
def update_settings(req: SettingsUpdateRequest) -> Dict[str, Any]:
    if req.ping_count is not None:
        db.set_setting("ping_count", max(1, min(req.ping_count, 20)))
    if req.prune_days is not None:
        db.set_setting("prune_days", max(1, min(req.prune_days, 365)))
    if req.wol_port is not None:
        db.set_setting("wol_port", max(1, min(req.wol_port, 65535)))
    if req.notify_new_devices is not None:
        db.set_setting("notify_new_devices", "on" if req.notify_new_devices == "on" else "off")
    if req.auto_reconcile is not None:
        db.set_setting("auto_reconcile", "on" if req.auto_reconcile == "on" else "off")
    if req.ui_language is not None and req.ui_language in ("ar", "en"):
        db.set_setting("ui_language", req.ui_language)
    if req.default_cidrs is not None:
        valid_nets, invalid = scanner.parse_and_validate_subnets(
            [t.strip() for t in req.default_cidrs.split(",") if t.strip()]
        )
        if not valid_nets:
            raise HTTPException(status_code=400, detail=f"Invalid CIDRs: {invalid}")
        db.set_setting("default_cidrs", ",".join(str(n) for n in valid_nets))

    db.log_event("INFO", "settings", "Updated dashboard settings")
    return get_settings()


@app.post("/api/database/backup")
def create_backup() -> Dict[str, Any]:
    path = db.backup_database()
    if not path:
        raise HTTPException(status_code=500, detail="Backup failed")
    return {"ok": True, "path": str(path)}


# Serve built Vue frontend if dist/ exists (single-command production mode)
_DIST_DIR = Path(__file__).resolve().parent / "frontend" / "dist"
if _DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=_DIST_DIR / "assets"), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        candidate = _DIST_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(_DIST_DIR / "index.html")
