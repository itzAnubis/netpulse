"""Single background scheduler thread for NetPulse (Tier 1.1).

Strictly opt-in for active scans (`auto_scan_minutes = 0` disables).
Shares `scan_lock` with manual API scan routes so writes never interleave.
Never fires port scans.
"""

import asyncio
import sqlite3
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

import access_control
import alerts
import config
import db
import proximity
import quarantine
import scanner
import sessions
from utils import normalize_mac

scan_lock = threading.Lock()

_stop_event = threading.Event()
_thread: Optional[threading.Thread] = None
_last_loop_tick: float = 0.0


def _now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _record_heartbeat(job_name: str, duration_ms: float, status: str = "ok", message: str = "") -> None:
    try:
        with db.db_conn() as conn:
            conn.execute(
                """
                INSERT INTO monitor_heartbeat (job_name, last_run, duration_ms, status, message)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(job_name) DO UPDATE SET
                    last_run = excluded.last_run,
                    duration_ms = excluded.duration_ms,
                    status = excluded.status,
                    message = excluded.message
                """,
                (job_name, _now_str(), round(duration_ms, 1), status, message[:300]),
            )
    except Exception:
        pass


def _run_inventory_scan() -> None:
    if not scan_lock.acquire(blocking=False):
        return
    t0 = time.monotonic()
    try:
        raw = db.get_setting("default_cidrs", ",".join(config.DEFAULT_CIDRS))
        tokens = [t.strip() for t in str(raw or "").split(",") if t.strip()] or list(config.DEFAULT_CIDRS)
        valid_nets, _ = scanner.parse_and_validate_subnets(tokens)
        if not valid_nets:
            _record_heartbeat("inventory_scan", (time.monotonic() - t0) * 1000, "skipped", "No valid CIDRs")
            return
        valid_strs = [str(n) for n in valid_nets]
        active_records, free_records, all_hosts = asyncio.run(scanner.scan_multiple_subnets(valid_strs))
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
        alerts.evaluate_scan_alerts(diff)
        quarantine.evaluate_new_devices(diff.get("new_devices", []))
        _record_heartbeat(
            "inventory_scan",
            (time.monotonic() - t0) * 1000,
            "ok",
            f"{len(active_records)} online, {len(free_records)} free",
        )
    except Exception as exc:
        _record_heartbeat("inventory_scan", (time.monotonic() - t0) * 1000, "error", str(exc))
    finally:
        scan_lock.release()


def _run_latency_sweep() -> None:
    t0 = time.monotonic()
    try:
        df = db.get_all_devices()
        if df.empty:
            _record_heartbeat("latency_sweep", (time.monotonic() - t0) * 1000, "ok", "No devices")
            return
        targets = []
        for _, d in df.iterrows():
            ip = str(d.get("current_ip") or "").strip()
            mac = normalize_mac(str(d.get("mac_address") or ""))
            if ip and mac and d.get("status") == "Online":
                targets.append((mac, ip))
        targets = targets[:32]
        if not targets:
            _record_heartbeat("latency_sweep", (time.monotonic() - t0) * 1000, "ok", "No online targets")
            return
        ip_to_mac = {ip: mac for mac, ip in targets}
        raw_samples = proximity.run_latency_sweep(list(ip_to_mac.keys()), count=3)
        rows = [
            {"mac_address": ip_to_mac[ip], "ip_address": ip, **metrics}
            for ip, metrics in raw_samples.items()
            if ip in ip_to_mac
        ]
        saved = db.save_latency_samples(rows)
        _record_heartbeat("latency_sweep", (time.monotonic() - t0) * 1000, "ok", f"{saved} samples")
    except Exception as exc:
        _record_heartbeat("latency_sweep", (time.monotonic() - t0) * 1000, "error", str(exc))


def _run_conflict_check() -> None:
    t0 = time.monotonic()
    try:
        conflicts = db.detect_ip_conflicts()
        count = len(conflicts) if not conflicts.empty else 0
        if count > 0:
            for _, row in conflicts.iterrows():
                ip = str(row.get("ip_address") or "")
                macs = str(row.get("conflicting_macs") or "")
                if ip:
                    alerts.raise_alert(
                        dedupe_key=f"ip_conflict:{ip}",
                        severity="critical",
                        category="ip_conflict",
                        title=f"IP conflict on {ip}",
                        message=f"Multiple MACs claiming {ip}: {macs}",
                        ip_address=ip,
                    )
        _record_heartbeat("conflict_check", (time.monotonic() - t0) * 1000, "ok", f"{count} conflict(s)")
    except Exception as exc:
        _record_heartbeat("conflict_check", (time.monotonic() - t0) * 1000, "error", str(exc))


def _run_sessions_sample() -> None:
    t0 = time.monotonic()
    try:
        idx = db.get_device_index()
        snap = sessions.get_snapshot(device_index=idx)
        clients = snap.get("clients", [])
        if clients:
            db.record_service_clients(clients)
        _record_heartbeat(
            "sessions_sample",
            (time.monotonic() - t0) * 1000,
            "ok",
            f"{len(clients)} client(s)",
        )
    except Exception as exc:
        _record_heartbeat("sessions_sample", (time.monotonic() - t0) * 1000, "error", str(exc))


def _run_auto_reconcile() -> None:
    t0 = time.monotonic()
    try:
        if not access_control.is_admin():
            _record_heartbeat("policy_reconcile", (time.monotonic() - t0) * 1000, "skipped", "Not elevated")
            return
        policies = db.get_enabled_access_policies()
        applied = 0
        for p in policies:
            ip = str(p.get("ip_address") or "").strip()
            mac = str(p.get("mac_address") or "").strip()
            if ip and mac:
                ok, _ = access_control.block_device(mac, ip)
                if ok:
                    applied += 1
        _record_heartbeat(
            "policy_reconcile",
            (time.monotonic() - t0) * 1000,
            "ok",
            f"Reconciled {applied}/{len(policies)} policies",
        )
    except Exception as exc:
        _record_heartbeat("policy_reconcile", (time.monotonic() - t0) * 1000, "error", str(exc))


def _scheduler_loop() -> None:
    global _last_loop_tick
    last_run: Dict[str, float] = {
        "inventory_scan": 0.0,
        "latency_sweep": 0.0,
        "conflict_check": 0.0,
        "sessions_sample": 0.0,
        "policy_reconcile": 0.0,
    }
    while not _stop_event.is_set():
        now = time.monotonic()
        _last_loop_tick = now

        scan_min = db.get_setting_int("auto_scan_minutes", 0)
        lat_min = db.get_setting_int("auto_latency_minutes", 0)
        conf_min = db.get_setting_int("auto_conflict_minutes", 1)
        sess_sec = db.get_setting_int("auto_sessions_seconds", 30)
        auto_rec = db.get_setting("auto_reconcile", "off") == "on"

        if scan_min > 0 and (now - last_run["inventory_scan"]) >= scan_min * 60:
            last_run["inventory_scan"] = now
            _run_inventory_scan()

        if lat_min > 0 and (now - last_run["latency_sweep"]) >= lat_min * 60:
            last_run["latency_sweep"] = now
            _run_latency_sweep()

        if conf_min > 0 and (now - last_run["conflict_check"]) >= conf_min * 60:
            last_run["conflict_check"] = now
            _run_conflict_check()

        if sess_sec > 0 and (now - last_run["sessions_sample"]) >= sess_sec:
            last_run["sessions_sample"] = now
            _run_sessions_sample()

        if auto_rec and (now - last_run["policy_reconcile"]) >= 300:
            last_run["policy_reconcile"] = now
            _run_auto_reconcile()

        _stop_event.wait(5.0)


def start() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop_event.clear()
    _thread = threading.Thread(target=_scheduler_loop, name="netpulse-monitor", daemon=True)
    _thread.start()


def stop() -> None:
    _stop_event.set()
    if _thread and _thread.is_alive():
        _thread.join(timeout=3.0)


def get_live_health() -> Dict[str, Any]:
    is_alive = bool(_thread and _thread.is_alive())
    stale = (not is_alive) or (_last_loop_tick > 0 and (time.monotonic() - _last_loop_tick) > 90)
    jobs: Dict[str, Any] = {}
    try:
        with db.db_conn() as conn:
            rows = conn.execute(
                "SELECT job_name, last_run, duration_ms, status, message FROM monitor_heartbeat"
            ).fetchall()
        for name, last_run, dur, st, msg in rows:
            jobs[name] = {
                "last_run": last_run,
                "duration_ms": dur,
                "status": st,
                "message": msg,
            }
    except Exception:
        pass

    return {
        "running": is_alive,
        "stale": stale,
        "auto_scan_minutes": db.get_setting_int("auto_scan_minutes", 0),
        "auto_latency_minutes": db.get_setting_int("auto_latency_minutes", 0),
        "jobs": jobs,
    }
