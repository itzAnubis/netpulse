import asyncio
import csv
import io
import ipaddress
import json
import logging
import math
import re
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import access_control
import alerts
import auth
import config
import db
import discovery
import exporter
import monitor
import proximity
import quarantine
import remote_actions
import scanner
import sessions
from utils import normalize_mac


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        return json.dumps(payload, ensure_ascii=False)


logger = logging.getLogger("netpulse")
if not logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(_JsonFormatter())
    logger.addHandler(_handler)
    logger.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    monitor.start()
    try:
        yield
    finally:
        monitor.stop()
        db.wal_checkpoint()


app = FastAPI(title="NetPulse IP API", version="2.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _df_records(df) -> List[Dict[str, Any]]:
    if df is None or df.empty:
        return []
    # Replace NaN/NaT with None for clean JSON serialization
    cleaned = df.where(df.notnull(), None)
    return cleaned.to_dict(orient="records")


def _get_configured_cidrs() -> List[str]:
    """Admin-configured scan targets, falling back to this host's own LAN."""
    raw = db.get_setting("default_cidrs", "")
    tokens = [t.strip() for t in str(raw or "").split(",") if t.strip()]
    return tokens or scanner.default_scan_cidrs()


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
    auto_scan_minutes: Optional[int] = None
    auto_latency_minutes: Optional[int] = None
    auto_conflict_minutes: Optional[int] = None
    auto_sessions_seconds: Optional[int] = None
    quarantine_enabled: Optional[str] = None
    quarantine_dry_run: Optional[str] = None
    quarantine_vendor_allowlist: Optional[str] = None
    snmp_community: Optional[str] = None


class AssetUpdateRequest(BaseModel):
    owner: str = ""
    location: str = ""
    asset_tag: str = ""
    warranty_expiry: str = ""
    criticality: str = "normal"


class SnoozeRequest(BaseModel):
    minutes: int = 60


class CredentialsUpdateRequest(BaseModel):
    custom_name: str = ""
    remote_user: str = ""
    remote_password: Optional[str] = None
    notes: str = ""
    tags: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class SetupAdminRequest(BaseModel):
    username: str
    password: str


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str = "viewer"


class UserRoleRequest(BaseModel):
    role: str


class UserDisabledRequest(BaseModel):
    disabled: bool


class UserPasswordRequest(BaseModel):
    password: str


class PolicyCreateRequest(BaseModel):
    mac_address: str = ""
    ip_address: str
    port: Optional[int] = None
    direction: str = "inbound"
    note: str = ""
    apply_now: bool = True


class PolicyToggleRequest(BaseModel):
    enabled: bool


class RestoreRequest(BaseModel):
    filename: str
    confirm: bool = False


class PruneRequest(BaseModel):
    target: str  # "events" or "offline_devices"
    days: int = 30
    confirm: bool = False


class BulkTagRequest(BaseModel):
    macs: List[str]
    tags: str


class BulkDeleteRequest(BaseModel):
    macs: List[str]


class GroupUpsertRequest(BaseModel):
    name: str
    description: str = ""
    color: str = "cyan"
    default_browser: str = "chrome"
    default_url_mode: str = "structured"
    default_protocol: str = "http"
    default_target_ip: str = ""
    default_target_port: Optional[int] = None
    default_path: str = ""
    default_custom_url: str = ""
    default_window_mode: str = "normal"
    default_incognito: bool = False
    default_close_existing: bool = False
    default_boot_delay_sec: int = 10
    default_wake_timeout_sec: int = 120
    remote_user: str = ""
    remote_password: Optional[str] = None
    macs: List[str] = []


class GroupLaunchRequest(BaseModel):
    browser: Optional[str] = None
    url_mode: Optional[str] = None
    protocol: Optional[str] = None
    target_ip: Optional[str] = None
    target_port: Optional[int] = None
    path: Optional[str] = None
    custom_url: Optional[str] = None
    window_mode: Optional[str] = None
    incognito: Optional[bool] = None
    close_existing: Optional[bool] = None
    boot_delay_sec: Optional[int] = None
    wake_timeout_sec: Optional[int] = None
    macs: Optional[List[str]] = None


class GroupWolRequest(BaseModel):
    macs: Optional[List[str]] = None


class DeviceLaunchRequest(BaseModel):
    browser: str = "chrome"
    url_mode: str = "structured"
    protocol: str = "http"
    target_ip: str = ""
    target_port: Optional[int] = None
    path: str = ""
    custom_url: str = ""
    window_mode: str = "normal"
    incognito: bool = False
    close_existing: bool = False
    group_id: Optional[int] = None


def _set_session_cookie(response: Response, token: str, request: Optional[Request] = None) -> None:
    scheme = ""
    if request is not None:
        scheme = request.url.scheme or ""
        forwarded = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if forwarded:
            scheme = forwarded
    response.set_cookie(
        key=auth.SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="strict",
        secure=(scheme == "https"),
        max_age=config.AUTH_SESSION_MAX_HOURS * 3600,
        path="/",
    )


@app.get("/api/auth/status")
def get_auth_status() -> Dict[str, Any]:
    return {"needs_setup": not auth.has_any_users()}


@app.post("/api/auth/setup")
def setup_initial_admin(req: SetupAdminRequest, request: Request, response: Response) -> Dict[str, Any]:
    if auth.has_any_users():
        raise HTTPException(status_code=403, detail="Initial admin setup is already complete")
    ok, res = auth.create_user(req.username, req.password, role="admin")
    if not ok:
        raise HTTPException(status_code=400, detail=res)
    client_ip = request.client.host if request.client else ""
    token = auth.create_session(res, "admin", ip_address=client_ip)
    _set_session_cookie(response, token, request)
    db.log_event("INFO", "auth", f"Initial admin user '{res}' created", ip_address=client_ip)
    return {"username": res, "role": "admin"}


@app.post("/api/auth/login")
def login(req: LoginRequest, request: Request, response: Response) -> Dict[str, Any]:
    client_ip = request.client.host if request.client else ""
    if not auth.check_ip_throttle(client_ip):
        raise HTTPException(status_code=429, detail="Too many login attempts from this IP. Try again later.")
    user, err = auth.authenticate_user(req.username, req.password)
    if not user:
        db.log_event("WARNING", "auth", f"Failed login for '{req.username.strip().lower()}': {err}", ip_address=client_ip)
        raise HTTPException(status_code=401, detail=err)
    token = auth.create_session(user["username"], user["role"], ip_address=client_ip)
    _set_session_cookie(response, token, request)
    db.log_event("INFO", "auth", f"User '{user['username']}' signed in", ip_address=client_ip)
    return user


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> Dict[str, Any]:
    token = request.cookies.get(auth.SESSION_COOKIE_NAME, "")
    if token:
        auth.delete_session(token)
    response.delete_cookie(key=auth.SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def get_me(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, str]:
    return user


@app.get("/api/users")
def list_users(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    return {"users": auth.list_users()}


@app.post("/api/users")
def create_user_endpoint(req: UserCreateRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    ok, res = auth.create_user(req.username, req.password, role=req.role)
    if not ok:
        raise HTTPException(status_code=400, detail=res)
    db.log_event("INFO", "auth", f"Admin '{user['username']}' created user '{res}' ({req.role})")
    return {"ok": True, "username": res}


@app.post("/api/users/{username}/role")
def update_user_role(username: str, req: UserRoleRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if username.strip().lower() == user["username"] and req.role != "admin":
        raise HTTPException(status_code=400, detail="Cannot demote your own active admin account")
    ok, err = auth.set_user_role(username, req.role)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    db.log_event("INFO", "auth", f"Admin '{user['username']}' set role of '{username}' to {req.role}")
    return {"ok": True}


@app.post("/api/users/{username}/disabled")
def update_user_disabled(username: str, req: UserDisabledRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if username.strip().lower() == user["username"] and req.disabled:
        raise HTTPException(status_code=400, detail="Cannot disable your own active account")
    if not auth.set_user_disabled(username, req.disabled):
        raise HTTPException(status_code=404, detail="User not found")
    db.log_event("INFO", "auth", f"Admin '{user['username']}' {'disabled' if req.disabled else 'enabled'} '{username}'")
    return {"ok": True}


@app.post("/api/users/{username}/password")
def reset_password(username: str, req: UserPasswordRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    ok, err = auth.reset_user_password(username, req.password)
    if not ok:
        raise HTTPException(status_code=400, detail=err)
    db.log_event("INFO", "auth", f"Admin '{user['username']}' reset password for '{username}'")
    return {"ok": True}


@app.delete("/api/users/{username}")
def delete_user_endpoint(username: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if username.strip().lower() == user["username"]:
        raise HTTPException(status_code=400, detail="Cannot delete your own active account")
    if not auth.delete_user(username):
        raise HTTPException(status_code=404, detail="User not found")
    db.log_event("INFO", "auth", f"Admin '{user['username']}' deleted user '{username}'")
    return {"ok": True}


@app.get("/api/overview")
def get_overview(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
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

    unconfirmed_df = db.get_unconfirmed_devices()
    unconfirmed_list = _df_records(unconfirmed_df)

    return {
        "summary": summary,
        "subnets": subnets,
        "configured_cidrs": _get_configured_cidrs(),
        "top_vendors": top_vendors,
        "unconfirmed_count": len(unconfirmed_list),
        "unconfirmed_devices": unconfirmed_list[:20],
        "latency_stats": {
            "avg_ms": avg_rtt,
            "min_ms": min_rtt,
            "max_ms": max_rtt,
            "sampled_count": len(rtts),
            "high_latency_nodes": high_latency_nodes,
        },
    }


@app.get("/api/devices")
def get_devices(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    devices = _df_records(db.get_all_devices())
    latency_rows = _df_records(db.get_latest_latency_snapshot())
    lat_by_mac = {normalize_mac(str(r.get("mac_address", ""))): r for r in latency_rows}
    identities = db.get_device_identities()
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
        ident = identities.get(mac, {})
        d_clean["presentation_name"] = ident.get("presentation_name", "")
        d_clean["device_type"] = ident.get("device_type", "")
        d_clean["identity_services"] = ident.get("services", [])
        d_clean["identity_source"] = ident.get("source", "")
        result.append(d_clean)

    return {"devices": result, "count": len(result)}


@app.get("/api/devices/{mac}")
def get_device_detail(mac: str, user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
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
async def run_scan(req: ScanRequest = ScanRequest(), user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    cidrs = req.cidrs if req.cidrs else _get_configured_cidrs()
    valid_nets, invalid = scanner.parse_and_validate_subnets(cidrs)
    if not valid_nets:
        raise HTTPException(
            status_code=400,
            detail=f"No valid subnets to scan. Invalid entries: {invalid}",
        )

    if not monitor.scan_lock.acquire(blocking=False):
        raise HTTPException(status_code=409, detail="A network scan is already in progress")
    try:
        valid_strs = [str(n) for n in valid_nets]
        active_records, free_records, all_hosts = await scanner.scan_multiple_subnets(valid_strs)

        def _persist_scan() -> Dict[str, Any]:
            d = db.compute_scan_diff(active_records, set(all_hosts))
            db.upsert_devices(active_records, set(all_hosts))
            db.save_free_ips(free_records, valid_strs)
            db.record_device_status_history()
            return d

        diff = await asyncio.to_thread(_persist_scan)
    finally:
        monitor.scan_lock.release()

    def _post_scan_side_effects() -> tuple:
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
        a_raised = alerts.evaluate_scan_alerts(diff)
        q_actions = quarantine.evaluate_new_devices(diff.get("new_devices", []))
        notify = bool(diff.get("new_devices") and db.get_setting("notify_new_devices", "off") == "on")
        return a_raised, q_actions, notify

    alerts_raised, quarantine_actions, notify_triggered = await asyncio.to_thread(_post_scan_side_effects)
    if notify_triggered:
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
        except Exception:
            pass

    return {
        "scanned_subnets": valid_strs,
        "invalid_subnets": invalid,
        "online_count": len(active_records),
        "free_count": len(free_records),
        "diff": diff,
        "notify": notify_triggered,
        "alerts_raised": alerts_raised,
        "quarantine_actions": quarantine_actions,
    }


@app.post("/api/devices/{mac}/ping")
def ping_device(mac: str, req: PingRequest = PingRequest(), user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    ip = (req.ip or "").strip()
    if not ip and detail:
        ips_df = detail["ip_history"]
        if not ips_df.empty:
            ip = str(ips_df.iloc[0]["ip_address"]).strip()
    if not ip:
        raise HTTPException(status_code=400, detail="No IP address available for device")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    count = req.count or db.get_setting_int("ping_count", 4)
    res = scanner.run_live_ping(ip, count=max(1, min(count, 20)))
    parsed = proximity.parse_ping_output(res.get("output", ""))
    alive = bool(parsed and parsed.get("replies", 0) > 0) or bool(res.get("alive", False))
    norm_mac = normalize_mac(mac)
    if parsed and norm_mac:
        db.save_latency_samples([{"mac_address": norm_mac, "ip_address": ip, **parsed}])
    return {
        "ip": ip,
        "alive": alive,
        "output": res.get("output", ""),
        "stats": parsed,
    }


def _wol_ports() -> List[int]:
    """UDP ports used for WoL: the configured port plus 7 and 9 unless overridden."""
    raw = str(db.get_setting("wol_ports") or "").strip()
    ports: List[int] = []
    for token in raw.split(","):
        token = token.strip()
        if token.isdigit():
            value = int(token)
            if 1 <= value <= 65535 and value not in ports:
                ports.append(value)
    if ports:
        return ports
    primary = db.get_setting_int("wol_port", 9)
    for candidate in (primary, 7, 9):
        if candidate not in ports:
            ports.append(candidate)
    return ports


@app.post("/api/devices/{mac}/wol")
def wake_device(mac: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    ports = _wol_ports()
    current_ip = db.get_device_current_ip(mac)
    res = remote_actions.send_wol_for_member(
        mac,
        current_ip=current_ip,
        wol_port=ports[0],
        wol_ports=ports,
    )
    if not res["ok"]:
        raise HTTPException(
            status_code=400,
            detail="Invalid MAC address, or no broadcast address could be reached for Wake-on-LAN",
        )
    db.log_event(
        "INFO",
        "wol",
        f"Sent Wake-on-LAN burst to {len(res['broadcasts'])} broadcast target(s) on UDP/{', '.join(str(p) for p in res['ports'])}",
        mac_address=normalize_mac(mac),
        port=ports[0],
    )
    return {
        "ok": True,
        "mac": normalize_mac(mac),
        "port": ports[0],
        "ports": res["ports"],
        "broadcasts": res["broadcasts"],
        "current_ip": current_ip,
    }


@app.get("/api/wol/diagnose")
def wol_diagnose(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    """Shows the host network state WoL packets are actually sent from."""
    subnets = [
        {"ip": ip, "prefix": prefix, "broadcast": broadcast}
        for ip, prefix, broadcast in scanner.get_local_ipv4_subnets(refresh=True)
    ]
    return {
        "wol_port": db.get_setting_int("wol_port", 9),
        "ports": _wol_ports(),
        "broadcasts": scanner.get_local_ipv4_broadcasts(refresh=True),
        "subnets": subnets,
    }


@app.post("/api/devices/{mac}/confirm")
def confirm_device(mac: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    db.confirm_device(mac)
    db.log_event("INFO", "confirm", "Device confirmed by operator", mac_address=normalize_mac(mac))
    return {"ok": True, "mac": normalize_mac(mac)}


@app.post("/api/devices/{mac}/credentials")
def update_credentials(mac: str, req: CredentialsUpdateRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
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


@app.get("/api/devices/{mac}/reveal-password")
def reveal_device_password(mac: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    dev = detail["device"]
    db.log_event(
        "INFO",
        "credentials",
        f"Admin '{user['username']}' revealed stored password",
        mac_address=normalize_mac(mac),
    )
    return {"mac": normalize_mac(mac), "remote_password": str(dev.get("remote_password") or "")}


@app.post("/api/devices/bulk-tag")
def bulk_tag_devices(req: BulkTagRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    updated = db.append_device_tags(req.macs, req.tags)
    db.log_event("INFO", "tags", f"Bulk tagged {updated} device(s) with '{req.tags}'")
    return {"ok": True, "updated": updated}


@app.post("/api/devices/bulk-delete")
def bulk_delete_devices(req: BulkDeleteRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    deleted = db.delete_devices(req.macs)
    db.log_event("WARNING", "delete", f"Admin '{user['username']}' deleted {deleted} device(s)")
    return {"ok": True, "deleted": deleted}


@app.get("/api/devices/{mac}/rdp")
def download_rdp(mac: str, ip: Optional[str] = Query(default=None), user: Dict[str, str] = Depends(auth.require_user)):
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
    try:
        ipaddress.ip_address(target_ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    username = re.sub(r"[\r\n\x00]", "", str(dev.get("remote_user") or "")).strip()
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


# ----------------- PC GROUPS & REMOTE BROWSER ORCHESTRATION -----------------


def _validate_group_payload(req: GroupUpsertRequest) -> None:
    if not req.name or not req.name.strip():
        raise HTTPException(status_code=400, detail="Group name is required")
    if req.default_target_port is not None and not (1 <= int(req.default_target_port) <= 65535):
        raise HTTPException(status_code=400, detail="Port must be between 1 and 65535")


def _filter_group_members(group: Dict[str, Any], macs: Optional[List[str]]) -> List[Dict[str, Any]]:
    members = list(group.get("members") or [])
    if macs is not None:
        wanted = {normalize_mac(m) for m in macs if str(m).strip()}
        members = [m for m in members if normalize_mac(m.get("mac_address", "")) in wanted]
    if not members:
        raise HTTPException(status_code=400, detail="No target PCs selected in this group")
    return members


def _resolve_group_launch_options(group: Dict[str, Any], req: GroupLaunchRequest) -> Dict[str, Any]:
    browser = (req.browser if req.browser is not None else group.get("default_browser") or "chrome").strip().lower()
    if browser not in ("chrome", "edge", "ie"):
        raise HTTPException(status_code=400, detail="Browser must be 'chrome', 'edge', or 'ie'")

    window_mode = (req.window_mode if req.window_mode is not None else group.get("default_window_mode") or "normal").strip().lower()
    if window_mode not in ("normal", "kiosk", "fullscreen", "app"):
        raise HTTPException(status_code=400, detail="Window mode must be normal, kiosk, fullscreen, or app")

    if req.url_mode is not None:
        url_mode = req.url_mode.strip().lower()
    elif req.custom_url is not None and req.target_ip is None:
        url_mode = "custom"
    elif req.target_ip is not None and req.custom_url is None:
        url_mode = "structured"
    else:
        url_mode = str(group.get("default_url_mode") or "structured").strip().lower()

    protocol = req.protocol if req.protocol is not None else str(group.get("default_protocol") or "http")
    target_ip = req.target_ip if req.target_ip is not None else str(group.get("default_target_ip") or "")
    target_port = req.target_port if req.target_port is not None else group.get("default_target_port")
    path = req.path if req.path is not None else str(group.get("default_path") or "")
    custom_url = req.custom_url if req.custom_url is not None else str(group.get("default_custom_url") or "")

    try:
        target_url = remote_actions.build_target_url(
            url_mode=url_mode,
            protocol=protocol,
            target_ip=target_ip,
            target_port=target_port,
            path=path,
            custom_url=custom_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    incognito = bool(req.incognito if req.incognito is not None else group.get("default_incognito", False))
    close_existing = bool(req.close_existing if req.close_existing is not None else group.get("default_close_existing", False))
    boot_delay_sec = max(
        0,
        min(
            int(req.boot_delay_sec if req.boot_delay_sec is not None else group.get("default_boot_delay_sec", 10)),
            120,
        ),
    )
    wake_timeout_sec = max(
        10,
        min(
            int(req.wake_timeout_sec if req.wake_timeout_sec is not None else group.get("default_wake_timeout_sec", 120)),
            600,
        ),
    )

    return {
        "browser": browser,
        "target_url": target_url,
        "window_mode": window_mode,
        "incognito": incognito,
        "close_existing": close_existing,
        "boot_delay_sec": boot_delay_sec,
        "wake_timeout_sec": wake_timeout_sec,
    }


@app.get("/api/groups")
def get_groups_endpoint(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    return {"groups": db.list_device_groups(include_secrets=False)}


@app.get("/api/groups/setup-script")
def get_group_setup_script(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    return {
        "filename": "netpulse_target_setup.bat",
        "script": remote_actions.generate_target_setup_bat(),
    }


class AddUserScriptRequest(BaseModel):
    username: str = "netpulse"
    password: str
    hide_from_login: bool = True


@app.post("/api/groups/add-user-script")
def generate_add_user_script_endpoint(
    req: AddUserScriptRequest,
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    try:
        script = remote_actions.generate_add_user_bat(
            username=req.username,
            password=req.password,
            hide_from_login=req.hide_from_login,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {
        "filename": f"netpulse_add_{req.username.strip() or 'user'}.bat",
        "script": script,
    }


@app.post("/api/groups")
def create_group_endpoint(req: GroupUpsertRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    _validate_group_payload(req)
    group_id = db.create_device_group(
        name=req.name,
        description=req.description,
        color=req.color,
        default_browser=req.default_browser,
        default_url_mode=req.default_url_mode,
        default_protocol=req.default_protocol,
        default_target_ip=req.default_target_ip,
        default_target_port=req.default_target_port,
        default_path=req.default_path,
        default_custom_url=req.default_custom_url,
        default_window_mode=req.default_window_mode,
        default_incognito=req.default_incognito,
        default_close_existing=req.default_close_existing,
        default_boot_delay_sec=req.default_boot_delay_sec,
        default_wake_timeout_sec=req.default_wake_timeout_sec,
        remote_user=req.remote_user,
        remote_password=req.remote_password or "",
        macs=req.macs,
    )
    grp = db.get_device_group(group_id, include_secrets=False)
    db.log_event("INFO", "groups", f"Created PC group '{req.name.strip()}' ({len(req.macs)} PCs)")
    return {"ok": True, "group": grp}


def _update_group_impl(group_id: int, req: GroupUpsertRequest, user: Dict[str, str]) -> Dict[str, Any]:
    _validate_group_payload(req)
    updated = db.update_device_group(
        group_id,
        name=req.name,
        description=req.description,
        color=req.color,
        default_browser=req.default_browser,
        default_url_mode=req.default_url_mode,
        default_protocol=req.default_protocol,
        default_target_ip=req.default_target_ip,
        default_target_port=req.default_target_port,
        default_path=req.default_path,
        default_custom_url=req.default_custom_url,
        default_window_mode=req.default_window_mode,
        default_incognito=req.default_incognito,
        default_close_existing=req.default_close_existing,
        default_boot_delay_sec=req.default_boot_delay_sec,
        default_wake_timeout_sec=req.default_wake_timeout_sec,
        remote_user=req.remote_user,
        remote_password=req.remote_password,
        macs=req.macs,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="PC group not found")
    grp = db.get_device_group(group_id, include_secrets=False)
    db.log_event("INFO", "groups", f"Updated PC group '{req.name.strip()}' (id={group_id})")
    return {"ok": True, "group": grp}


@app.put("/api/groups/{group_id}")
def put_group_endpoint(group_id: int, req: GroupUpsertRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    return _update_group_impl(group_id, req, user)


@app.post("/api/groups/{group_id}")
def post_group_endpoint(group_id: int, req: GroupUpsertRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    return _update_group_impl(group_id, req, user)


@app.delete("/api/groups/{group_id}")
def delete_group_endpoint(group_id: int, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=False)
    if not grp or not db.delete_device_group(group_id):
        raise HTTPException(status_code=404, detail="PC group not found")
    db.log_event("WARNING", "groups", f"Admin '{user['username']}' deleted PC group '{grp['name']}'")
    return {"ok": True}


@app.get("/api/groups/{group_id}/reveal-password")
def reveal_group_password(group_id: int, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=True)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    db.log_event("INFO", "credentials", f"Admin '{user['username']}' revealed password for group '{grp['name']}'")
    return {"group_id": group_id, "remote_password": str(grp.get("remote_password") or "")}


@app.post("/api/groups/{group_id}/wol")
def wake_group_endpoint(
    group_id: int,
    req: GroupWolRequest = GroupWolRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=False)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    members = _filter_group_members(grp, req.macs)
    ports = _wol_ports()
    wol_port = ports[0]
    res = remote_actions.wake_group_members(members, wol_port=wol_port, wol_ports=ports)
    db.log_event(
        "INFO",
        "wol",
        f"Group WoL for '{grp['name']}': sent {res['sent_count']}/{res['total']} packets on UDP/{', '.join(str(p) for p in ports)}",
        port=wol_port,
    )
    return {"group_id": group_id, "group_name": grp["name"], **res}


@app.post("/api/groups/{group_id}/sleep")
async def sleep_group_endpoint(
    group_id: int,
    req: GroupWolRequest = GroupWolRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=True)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    members = _filter_group_members(grp, req.macs)
    res = await remote_actions.sleep_group_members(grp, members)
    db.log_event(
        "INFO" if res["failed"] == 0 else "WARNING",
        "sleep",
        f"Group Sleep for '{grp['name']}': {res['succeeded']}/{res['total']} PCs entering sleep",
    )
    return {"group_id": group_id, "group_name": grp["name"], **res}


@app.post("/api/groups/{group_id}/shutdown")
async def shutdown_group_endpoint(
    group_id: int,
    req: GroupWolRequest = GroupWolRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=True)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    members = _filter_group_members(grp, req.macs)
    res = await remote_actions.shutdown_group_members(grp, members)
    db.log_event(
        "INFO" if res["failed"] == 0 else "WARNING",
        "shutdown",
        f"Group Shutdown for '{grp['name']}': {res['succeeded']}/{res['total']} PCs shutting down",
    )
    return {"group_id": group_id, "group_name": grp["name"], **res}


@app.post("/api/groups/{group_id}/launch-browser")
async def launch_browser_group_endpoint(
    group_id: int,
    req: GroupLaunchRequest = GroupLaunchRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=True)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    members = _filter_group_members(grp, req.macs)
    opts = _resolve_group_launch_options(grp, req)

    res = await remote_actions.launch_browser_on_group(
        grp,
        members,
        browser=opts["browser"],
        url=opts["target_url"],
        window_mode=opts["window_mode"],
        incognito=opts["incognito"],
        close_existing=opts["close_existing"],
    )
    db.log_event(
        "INFO" if res["failed"] == 0 else "WARNING",
        "remote_browser",
        f"Launched {opts['browser']} ({opts['target_url']}) on '{grp['name']}': {res['succeeded']}/{res['total']} succeeded",
    )
    return {"group_id": group_id, "group_name": grp["name"], **res}


@app.post("/api/groups/{group_id}/wake-and-launch")
async def wake_and_launch_group_endpoint(
    group_id: int,
    req: GroupLaunchRequest = GroupLaunchRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    grp = db.get_device_group(group_id, include_secrets=True)
    if not grp:
        raise HTTPException(status_code=404, detail="PC group not found")
    members = _filter_group_members(grp, req.macs)
    opts = _resolve_group_launch_options(grp, req)
    ports = _wol_ports()
    wol_port = ports[0]

    res = await remote_actions.wake_and_launch_group(
        grp,
        members,
        browser=opts["browser"],
        url=opts["target_url"],
        window_mode=opts["window_mode"],
        incognito=opts["incognito"],
        close_existing=opts["close_existing"],
        boot_delay_sec=opts["boot_delay_sec"],
        wake_timeout_sec=opts["wake_timeout_sec"],
        wol_port=wol_port,
        wol_ports=ports,
    )
    db.log_event(
        "INFO" if res["failed"] == 0 else "WARNING",
        "wake_and_launch",
        f"Wake & Launch {opts['browser']} ({opts['target_url']}) on '{grp['name']}': {res['succeeded']}/{res['total']} succeeded",
    )
    return {"group_id": group_id, "group_name": grp["name"], **res}


@app.post("/api/devices/{mac}/launch-browser")
async def launch_browser_device_endpoint(
    mac: str,
    req: DeviceLaunchRequest,
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    dev = dict(detail["device"])
    ips_df = detail["ip_history"]
    ip = str(ips_df.iloc[0]["ip_address"]).strip() if not ips_df.empty else ""
    if not ip:
        raise HTTPException(status_code=400, detail="No IP address available for this device")

    browser = req.browser.strip().lower()
    if browser not in ("chrome", "edge", "ie"):
        raise HTTPException(status_code=400, detail="Browser must be 'chrome', 'edge', or 'ie'")
    window_mode = req.window_mode.strip().lower()
    if window_mode not in ("normal", "kiosk", "fullscreen", "app"):
        raise HTTPException(status_code=400, detail="Window mode must be normal, kiosk, fullscreen, or app")

    try:
        target_url = remote_actions.build_target_url(
            url_mode=req.url_mode,
            protocol=req.protocol,
            target_ip=req.target_ip,
            target_port=req.target_port,
            path=req.path,
            custom_url=req.custom_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    grp = db.get_device_group(req.group_id, include_secrets=True) if req.group_id is not None else None
    member = {
        "mac_address": dev["mac_address"],
        "current_ip": ip,
        "hostname": dev.get("hostname", ""),
        "custom_name": dev.get("custom_name", ""),
        "remote_user": dev.get("remote_user", ""),
        "remote_password": dev.get("remote_password", ""),
    }
    username, password, cred_src = remote_actions.resolve_member_credentials(member, grp)
    if not username or not password:
        raise HTTPException(status_code=400, detail="No device or group Windows credentials configured")

    res = await remote_actions.launch_browser_on_host(
        ip,
        username,
        password,
        browser=browser,
        url=target_url,
        window_mode=window_mode,
        incognito=req.incognito,
        close_existing=req.close_existing,
    )
    db.log_event(
        "INFO" if res.get("ok") else "WARNING",
        "remote_browser",
        f"Single-PC launch {browser} ({target_url}) on {ip}: {res.get('message')}",
        mac_address=normalize_mac(mac),
        ip_address=ip,
    )
    return {
        "ok": bool(res.get("ok")),
        "mac_address": normalize_mac(mac),
        "ip_address": ip,
        "browser": browser,
        "target_url": target_url,
        "credential_source": cred_src,
        "message": str(res.get("message") or ""),
    }


@app.get("/api/latency")
def get_latency_map(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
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

        tag_list = [t.strip() for t in str(d.get("tags") or "").split(",") if t.strip()]
        is_infra = proximity.is_infrastructure(
            vendor=str(d.get("vendor") or ""),
            hostname=str(d.get("custom_name") or d.get("hostname") or ""),
            tags=tag_list,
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
async def run_latency_sweep(req: LatencySweepRequest = LatencySweepRequest(), user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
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
async def scan_host_ports(req: PortScanRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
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

    open_ports = [r["port"] for r in results if r["state"] == "OPEN"]

    def _record_port_scan() -> Dict[str, Any]:
        dev_index = db.get_device_index()
        dev_meta = dev_index.get("by_ip", {}).get(ip, {})
        mac = str(dev_meta.get("mac_address") or "")
        tags = str(dev_meta.get("tags") or "")

        db.save_port_audit(ip, mac, open_ports)
        bl = db.get_port_baseline(ip, open_ports)
        alerts.evaluate_port_alerts(ip, mac, open_ports, bl.get("newly_open", []), tags=tags)

        db.log_event(
            "INFO",
            "port_scan",
            f"Port audit on {ip}: {len(open_ports)}/{len(results)} open",
            mac_address=mac,
            ip_address=ip,
        )
        return bl

    baseline = await asyncio.to_thread(_record_port_scan)
    return {"ip": ip, "results": results, "baseline": baseline}


@app.get("/api/sessions")
def get_live_sessions(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    device_index = db.get_device_index()
    snapshot = sessions.get_snapshot(device_index=device_index)
    return snapshot


@app.get("/api/health")
def get_health(subnet: Optional[str] = Query(default=None), user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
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
def get_settings(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        "ping_count": db.get_setting_int("ping_count", 4),
        "prune_days": db.get_setting_int("prune_days", 30),
        "wol_port": db.get_setting_int("wol_port", 9),
        "notify_new_devices": db.get_setting("notify_new_devices", "off"),
        "auto_reconcile": db.get_setting("auto_reconcile", "off"),
        "default_cidrs": ", ".join(_get_configured_cidrs()),
        "ui_language": db.get_setting("ui_language", "ar"),
        "auto_scan_minutes": db.get_setting_int("auto_scan_minutes", 0),
        "auto_latency_minutes": db.get_setting_int("auto_latency_minutes", 0),
        "auto_conflict_minutes": db.get_setting_int("auto_conflict_minutes", 1),
        "auto_sessions_seconds": db.get_setting_int("auto_sessions_seconds", 30),
        "quarantine_enabled": db.get_setting("quarantine_enabled", "off"),
        "quarantine_dry_run": db.get_setting("quarantine_dry_run", "on"),
        "quarantine_vendor_allowlist": db.get_setting("quarantine_vendor_allowlist", ""),
    }
    if user.get("role") == "admin":
        data["snmp_community"] = db.get_setting("snmp_community", "")
        data["db_path"] = str(config.DB_FILE)
    return data


@app.post("/api/settings")
def update_settings(req: SettingsUpdateRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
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
    if req.auto_scan_minutes is not None:
        db.set_setting("auto_scan_minutes", max(0, min(req.auto_scan_minutes, 1440)))
    if req.auto_latency_minutes is not None:
        db.set_setting("auto_latency_minutes", max(0, min(req.auto_latency_minutes, 1440)))
    if req.auto_conflict_minutes is not None:
        db.set_setting("auto_conflict_minutes", max(0, min(req.auto_conflict_minutes, 60)))
    if req.auto_sessions_seconds is not None:
        db.set_setting("auto_sessions_seconds", max(0, min(req.auto_sessions_seconds, 3600)))
    if req.quarantine_enabled is not None:
        db.set_setting("quarantine_enabled", "on" if req.quarantine_enabled == "on" else "off")
    if req.quarantine_dry_run is not None:
        db.set_setting("quarantine_dry_run", "on" if req.quarantine_dry_run == "on" else "off")
    if req.quarantine_vendor_allowlist is not None:
        db.set_setting("quarantine_vendor_allowlist", req.quarantine_vendor_allowlist.strip())
    if req.snmp_community is not None:
        db.set_setting("snmp_community", req.snmp_community.strip())
    if req.default_cidrs is not None:
        valid_nets, invalid = scanner.parse_and_validate_subnets(
            [t.strip() for t in req.default_cidrs.split(",") if t.strip()]
        )
        if not valid_nets:
            raise HTTPException(status_code=400, detail=f"Invalid CIDRs: {invalid}")
        db.set_setting("default_cidrs", ",".join(str(n) for n in valid_nets))

    db.log_event("INFO", "settings", "Updated dashboard settings")
    return get_settings(user=user)


@app.post("/api/database/backup")
def create_backup(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    path = db.backup_database()
    if not path:
        raise HTTPException(status_code=500, detail="Backup failed")
    db.log_event("INFO", "backup", f"Created database backup {path.name}")
    return {"ok": True, "path": str(path), "filename": path.name}


@app.get("/api/database/backups")
def get_backups(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    items = db.list_backups()
    return {
        "backups": [
            {
                "name": str(b.get("file") or b.get("name") or ""),
                "size_kb": b["size_kb"],
                "modified": b["modified"],
            }
            for b in items
        ]
    }


@app.post("/api/database/restore")
def restore_backup(req: RestoreRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if not req.confirm:
        raise HTTPException(status_code=400, detail="Restore confirmation checkbox is required")
    backup_dir = (config.BASE_DIR / "backups").resolve()
    candidate = (backup_dir / Path(req.filename).name).resolve()
    if candidate.parent != backup_dir or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Backup file not found")
    ok, msg = db.restore_database(candidate)
    if not ok:
        raise HTTPException(status_code=500, detail=msg)
    db.log_event("WARNING", "restore", f"Admin '{user['username']}' restored database from {candidate.name}")
    return {"ok": True, "message": msg}


@app.post("/api/maintenance/prune")
def prune_maintenance(req: PruneRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if not req.confirm:
        raise HTTPException(status_code=400, detail="Confirmation is required")
    days = max(1, min(int(req.days), 3650))
    if req.target == "events":
        removed = db.prune_events(days=days)
        db.log_event("INFO", "prune", f"Pruned {removed} event(s) older than {days} days")
        return {"ok": True, "target": "events", "removed": removed}
    if req.target == "offline_devices":
        removed = db.prune_offline_devices(days=days)
        db.log_event("INFO", "prune", f"Pruned {removed} offline device(s) older than {days} days")
        return {"ok": True, "target": "offline_devices", "removed": removed}
    raise HTTPException(status_code=400, detail="Unknown prune target")


# ----------------- ACCESS CONTROL (WINDOWS FIREWALL) -----------------


@app.get("/api/policies")
def list_policies(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    policies = _df_records(db.list_access_policies())
    return {
        "policies": policies,
        "summary": db.get_policy_summary(),
        "is_windows_admin": access_control.is_windows_admin(),
    }


@app.post("/api/policies")
def create_policy(req: PolicyCreateRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    ok, msg = access_control.validate_policy(req.ip_address, req.port, req.direction)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    policy_id = db.create_access_policy(
        mac_address=req.mac_address,
        ip_address=req.ip_address,
        port=req.port,
        direction=req.direction,
        note=req.note,
    )
    policy = db.get_access_policy(policy_id)
    applied = False
    apply_msg = ""
    if req.apply_now and policy:
        applied, apply_msg = access_control.apply_policy(policy)
        db.set_access_policy_result(
            policy_id,
            access_control.rule_name(policy_id) if applied else "",
            "" if applied else apply_msg,
        )
    db.log_event(
        "WARNING",
        "firewall",
        f"Created policy #{policy_id} blocking {req.ip_address}" + (f":{req.port}" if req.port else ""),
        mac_address=normalize_mac(req.mac_address),
        ip_address=req.ip_address.strip(),
        port=req.port,
    )
    return {"ok": True, "id": policy_id, "applied": applied, "message": apply_msg}


@app.post("/api/policies/{policy_id}/toggle")
def toggle_policy(policy_id: int, req: PolicyToggleRequest, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    policy = db.get_access_policy(policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    db.set_access_policy_enabled(policy_id, req.enabled)
    policy["enabled"] = 1 if req.enabled else 0
    if req.enabled:
        ok, msg = access_control.apply_policy(policy)
        db.set_access_policy_result(policy_id, access_control.rule_name(policy_id) if ok else "", "" if ok else msg)
    else:
        ok, msg = access_control.remove_policy(policy_id)
        db.set_access_policy_result(policy_id, "", "" if ok else msg)
    db.log_event(
        "INFO",
        "firewall",
        f"{'Enabled' if req.enabled else 'Disabled'} policy #{policy_id}",
        ip_address=str(policy.get("ip_address") or ""),
    )
    return {"ok": True, "applied": ok, "message": msg}


@app.delete("/api/policies/{policy_id}")
def delete_policy(policy_id: int, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    policy = db.get_access_policy(policy_id)
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    if access_control.is_windows_admin():
        access_control.remove_policy(policy_id)
    db.delete_access_policy(policy_id)
    db.log_event("WARNING", "firewall", f"Deleted policy #{policy_id}", ip_address=str(policy.get("ip_address") or ""))
    return {"ok": True}


@app.post("/api/policies/reconcile")
def reconcile_policies(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if not access_control.is_windows_admin():
        raise HTTPException(
            status_code=403,
            detail="The dashboard is not running as Administrator. Restart elevated to reconcile firewall rules.",
        )
    all_policies = _df_records(db.list_access_policies())
    managed_rules = access_control.list_managed_rules()
    drift = access_control.classify_policy_drift(all_policies, managed_rules)

    applied_count = 0
    removed_orphans = 0
    errors = []
    for pol in all_policies:
        pid = int(pol["id"])
        state = drift.get(pid)
        if state in ("missing", "applied") and bool(pol.get("enabled")):
            if state == "missing":
                ok, msg = access_control.apply_policy(pol)
                db.set_access_policy_result(
                    pid,
                    access_control.rule_name(pid) if ok else "",
                    "" if ok else msg,
                )
                if ok:
                    applied_count += 1
                else:
                    errors.append({"id": pid, "error": msg})
        elif state == "orphaned":
            ok_rm, msg_rm = access_control.remove_policy(pid)
            if ok_rm:
                removed_orphans += 1
                db.set_access_policy_result(pid, "", "")
            else:
                errors.append({"id": pid, "error": msg_rm})

    db.log_event("INFO", "firewall", f"Reconciled policies: {applied_count} applied, {removed_orphans} orphans removed")
    return {
        "ok": True,
        "applied": applied_count,
        "removed_orphans": removed_orphans,
        "errors": errors,
    }


@app.get("/api/firewall/rules")
def get_firewall_rules(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    is_admin_win = access_control.is_windows_admin()
    policies = _df_records(db.list_access_policies())
    if not is_admin_win:
        return {
            "is_windows_admin": False,
            "managed_rules": [],
            "drift": {int(p["id"]): "unknown" for p in policies},
            "error": "Not running elevated",
        }
    rules = access_control.list_managed_rules()
    drift = access_control.classify_policy_drift(policies, rules)
    return {
        "is_windows_admin": True,
        "managed_rules": rules,
        "drift": drift,
        "error": "",
    }


# ----------------- REPORTS / EXPORT / IMPORT -----------------


@app.get("/api/export/devices.{fmt}")
def export_devices(
    fmt: str,
    include_credentials: bool = Query(default=False),
    user: Dict[str, str] = Depends(auth.require_user),
):
    if include_credentials and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Only admins can export credentials")

    df = db.get_all_devices(include_secrets=include_credentials)
    if not include_credentials and not df.empty and "remote_password" in df.columns:
        df = df.copy()
        df["remote_password"] = df["remote_password"].apply(lambda x: "••••••" if x else "")

    subnet_info = ", ".join(_get_configured_cidrs())
    ts_tag = datetime.now().strftime("%Y%m%d_%H%M%S")

    if fmt == "docx":
        buf = exporter.generate_word_report(df, subnet_info, include_credentials=include_credentials)
        return StreamingResponse(
            buf,
            media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="netpulse_devices_{ts_tag}.docx"'},
        )
    if fmt == "xlsx":
        df_free = db.get_cached_free_ips()
        buf = exporter.generate_excel_report(df, df_free, subnet_info, include_credentials=include_credentials)
        return StreamingResponse(
            buf,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="netpulse_devices_{ts_tag}.xlsx"'},
        )
    if fmt == "csv":
        safe_df = df.copy()
        for col in safe_df.columns:
            safe_df[col] = safe_df[col].apply(exporter.sanitize_spreadsheet_cell)
        csv_bytes = safe_df.to_csv(index=False).encode("utf-8-sig")
        return Response(
            content=csv_bytes,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="netpulse_devices_{ts_tag}.csv"'},
        )
    raise HTTPException(status_code=400, detail="Unsupported export format. Use docx, xlsx, or csv.")


_MAX_CSV_UPLOAD_BYTES = 10 * 1024 * 1024


@app.post("/api/import/devices")
async def import_devices(
    file: UploadFile = File(...),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    raw = await file.read(_MAX_CSV_UPLOAD_BYTES + 1)
    if len(raw) > _MAX_CSV_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="CSV file exceeds maximum allowed size (10 MB)")
    try:
        df = await asyncio.to_thread(pd.read_csv, io.BytesIO(raw))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CSV file: {exc}")
    imported, skipped = await asyncio.to_thread(db.import_devices_from_df, df)
    await asyncio.to_thread(db.log_event, "INFO", "import", f"Imported CSV: {imported} imported, {skipped} skipped")
    return {"ok": True, "imported": imported, "skipped": skipped}


# ----------------- TIER 1 & TIER 2 ROUTES -----------------


@app.get("/api/health/ready")
def health_ready():
    try:
        conn = db.get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("ROLLBACK")
        finally:
            conn.close()
        return {"ready": True}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Database not writable: {exc}")


@app.get("/api/health/live")
def health_live(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    live = monitor.get_live_health()
    live["unread_alerts"] = alerts.unread_count()
    return live


@app.get("/api/alerts")
def get_alerts_endpoint(
    include_acknowledged: bool = Query(default=False),
    user: Dict[str, str] = Depends(auth.require_user),
) -> Dict[str, Any]:
    return {
        "alerts": alerts.list_alerts(include_acknowledged=include_acknowledged),
        "unread_count": alerts.unread_count(),
    }


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert_endpoint(alert_id: int, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    if not alerts.acknowledge_alert(alert_id, user["username"]):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@app.post("/api/alerts/ack-all")
def ack_all_alerts_endpoint(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    count = alerts.acknowledge_all(user["username"])
    return {"ok": True, "acknowledged": count}


@app.post("/api/alerts/{alert_id}/snooze")
def snooze_alert_endpoint(
    alert_id: int,
    req: SnoozeRequest = SnoozeRequest(),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    if not alerts.snooze_alert(alert_id, minutes=req.minutes):
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"ok": True}


@app.get("/api/analytics")
def get_analytics(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    return db.get_analytics_data()


@app.post("/api/discovery/run")
async def run_discovery_endpoint(user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    res = await asyncio.to_thread(discovery.run_passive_discovery)
    db.log_event(
        "INFO",
        "discovery",
        f"Passive discovery: {res['mdns_ips']} mDNS, {res['ssdp_ips']} SSDP, {res['identities_updated']} updated",
    )
    return res


@app.get("/api/discovery/identities")
def list_identities(user: Dict[str, str] = Depends(auth.require_user)) -> Dict[str, Any]:
    return {"identities": db.get_device_identities()}


@app.post("/api/devices/{mac}/approve")
def approve_device_endpoint(mac: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    return quarantine.approve_device(mac)


@app.post("/api/devices/{mac}/quarantine")
def quarantine_device_endpoint(mac: str, user: Dict[str, str] = Depends(auth.require_admin)) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    ips_df = detail["ip_history"]
    ip = str(ips_df.iloc[0]["ip_address"]) if not ips_df.empty else ""
    if not ip:
        raise HTTPException(status_code=400, detail="No IP address available for quarantine")
    return quarantine.quarantine_device(mac, ip)


@app.post("/api/devices/{mac}/asset")
def update_asset_endpoint(
    mac: str,
    req: AssetUpdateRequest,
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    detail = db.get_device_detail(mac)
    if not detail:
        raise HTTPException(status_code=404, detail="Device not found")
    db.update_device_asset(
        mac=mac,
        owner=req.owner,
        location=req.location,
        asset_tag=req.asset_tag,
        warranty_expiry=req.warranty_expiry,
        criticality=req.criticality,
    )
    db.log_event("INFO", "asset", f"Updated asset lifecycle metadata for {normalize_mac(mac)}", mac_address=normalize_mac(mac))
    return {"ok": True}


@app.get("/api/maintenance/prune-preview")
def prune_preview(
    target: str = Query(...),
    days: int = Query(default=30),
    user: Dict[str, str] = Depends(auth.require_admin),
) -> Dict[str, Any]:
    d = max(1, min(int(days), 3650))
    if target == "offline_devices":
        return {"target": target, "days": d, "count": db.count_prune_offline_devices(d)}
    if target == "events":
        return {"target": target, "days": d, "count": db.count_prune_events(d)}
    raise HTTPException(status_code=400, detail="Unknown prune target")


@app.get("/api/stream/events")
async def stream_events(request: Request, user: Dict[str, str] = Depends(auth.require_user)):
    token = request.cookies.get(auth.SESSION_COOKIE_NAME, "")

    def _collect_payload() -> Dict[str, Any]:
        return {
            "unread_alerts": alerts.unread_count(),
            "unconfirmed_count": len(db.get_unconfirmed_devices()),
            "summary": db.get_inventory_summary(),
            "live": monitor.get_live_health(),
        }

    async def event_gen():
        while True:
            if await request.is_disconnected():
                break
            if not await asyncio.to_thread(auth.validate_session, token):
                break
            payload = await asyncio.to_thread(_collect_payload)
            yield f"data: {json.dumps(payload)}\n\n"
            await asyncio.sleep(5)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


# Serve built Vue frontend if dist/ exists (single-command production mode)
_DIST_DIR = (config.BASE_DIR / "frontend" / "dist").resolve()
if _DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=_DIST_DIR / "assets"), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API route not found")
        if full_path:
            try:
                candidate = (_DIST_DIR / full_path).resolve()
            except (OSError, ValueError):
                raise HTTPException(status_code=404, detail="Not found")
            if not candidate.is_relative_to(_DIST_DIR):
                raise HTTPException(status_code=404, detail="Not found")
            if candidate.is_file():
                return FileResponse(candidate)
        return FileResponse(_DIST_DIR / "index.html")
