from contextlib import closing
"""Event-driven alerting with deduplication, acknowledgement, and snoozing.

Offline-only by design: alerts are stored in SQLite (`alerts` table) and
surfaced in the dashboard UI.
"""

import sqlite3
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

import config
import db
from utils import normalize_mac

VALID_SEVERITIES = {"info", "warning", "critical"}


def _now_str(dt: Optional[datetime] = None) -> str:
    return (dt or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")


def raise_alert(
    dedupe_key: str,
    severity: str,
    category: str,
    title: str,
    message: str,
    mac_address: str = "",
    ip_address: str = "",
    dedupe_minutes: int = 60,
) -> Optional[int]:
    sev = severity.lower() if severity.lower() in VALID_SEVERITIES else "info"
    clean_mac = normalize_mac(mac_address) if mac_address else ""
    now_dt = datetime.now()
    now = _now_str(now_dt)
    cutoff = _now_str(now_dt - timedelta(minutes=dedupe_minutes))

    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        # Check if device/key is currently snoozed
        snoozed = conn.execute(
            """
            SELECT id FROM alerts
            WHERE dedupe_key = ? AND snoozed_until != '' AND snoozed_until > ?
            ORDER BY id DESC LIMIT 1
            """,
            (dedupe_key, now),
        ).fetchone()
        if snoozed:
            return None

        # Deduplicate against recent unacknowledged alert
        existing = conn.execute(
            """
            SELECT id FROM alerts
            WHERE dedupe_key = ? AND acknowledged = 0 AND last_seen >= ?
            ORDER BY id DESC LIMIT 1
            """,
            (dedupe_key, cutoff),
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE alerts SET last_seen = ?, message = ?, ip_address = ? WHERE id = ?",
                (now, message, ip_address.strip(), existing[0]),
            )
            conn.commit()
            return int(existing[0])

        cur = conn.execute(
            """
            INSERT INTO alerts (dedupe_key, severity, category, title, message, mac_address, ip_address, created_at, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (dedupe_key, sev, category, title, message, clean_mac, ip_address.strip(), now, now),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_alerts(include_acknowledged: bool = False, limit: int = 100) -> List[Dict[str, Any]]:
    where = "" if include_acknowledged else "WHERE acknowledged = 0"
    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        rows = conn.execute(
            f"""
            SELECT id, dedupe_key, severity, category, title, message,
                   mac_address, ip_address, created_at, last_seen,
                   acknowledged, acknowledged_by, acknowledged_at, snoozed_until
            FROM alerts
            {where}
            ORDER BY acknowledged ASC, id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
    keys = (
        "id", "dedupe_key", "severity", "category", "title", "message",
        "mac_address", "ip_address", "created_at", "last_seen",
        "acknowledged", "acknowledged_by", "acknowledged_at", "snoozed_until",
    )
    return [dict(zip(keys, r)) for r in rows]


def unread_count() -> int:
    now = _now_str()
    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) FROM alerts
            WHERE acknowledged = 0 AND (snoozed_until = '' OR snoozed_until <= ?)
            """,
            (now,),
        ).fetchone()
    return int(row[0]) if row else 0


def acknowledge_alert(alert_id: int, username: str) -> bool:
    now = _now_str()
    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        cur = conn.execute(
            """
            UPDATE alerts
            SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
            WHERE id = ?
            """,
            (username, now, int(alert_id)),
        )
        conn.commit()
        return cur.rowcount > 0


def acknowledge_all(username: str) -> int:
    now = _now_str()
    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        cur = conn.execute(
            """
            UPDATE alerts
            SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
            WHERE acknowledged = 0
            """,
            (username, now),
        )
        conn.commit()
        return cur.rowcount


def snooze_alert(alert_id: int, minutes: int = 60) -> bool:
    until = _now_str(datetime.now() + timedelta(minutes=max(5, minutes)))
    with closing(sqlite3.connect(config.DB_FILE, timeout=10)) as conn:
        cur = conn.execute(
            "UPDATE alerts SET snoozed_until = ?, acknowledged = 1 WHERE id = ?",
            (until, int(alert_id)),
        )
        conn.commit()
        return cur.rowcount > 0


def evaluate_scan_alerts(diff: Dict[str, list]) -> int:
    """Evaluate scan diff and IP conflicts to raise deduplicated alerts."""
    raised = 0
    for mac, ip in diff.get("new_devices", []):
        if raise_alert(
            dedupe_key=f"new_mac:{mac}",
            severity="warning",
            category="new_mac",
            title=f"New device detected ({ip})",
            message=f"MAC {mac} appeared on {ip}",
            mac_address=mac,
            ip_address=ip,
        ):
            raised += 1

    for mac, old_ip, new_ip in diff.get("ip_changed", []):
        if raise_alert(
            dedupe_key=f"ip_change:{mac}:{new_ip}",
            severity="info",
            category="ip_changed",
            title=f"IP changed for {mac}",
            message=f"Moved from {old_ip} to {new_ip}",
            mac_address=mac,
            ip_address=new_ip,
        ):
            raised += 1

    conflicts = db.detect_ip_conflicts()
    if not conflicts.empty:
        for _, row in conflicts.iterrows():
            ip = str(row.get("ip_address") or "")
            macs = str(row.get("conflicting_macs") or "")
            if ip and raise_alert(
                dedupe_key=f"ip_conflict:{ip}",
                severity="critical",
                category="ip_conflict",
                title=f"IP conflict on {ip}",
                message=f"Multiple MACs claiming {ip}: {macs}",
                ip_address=ip,
            ):
                raised += 1

    return raised


def evaluate_port_alerts(
    ip: str,
    mac: str,
    open_ports: List[int],
    newly_open: List[int],
    tags: str = "",
) -> int:
    """Raise hard alerts on dangerous exposed ports or newly opened RDP."""
    raised = 0
    tag_set = {t.strip().lower() for t in (tags or "").split(",") if t.strip()}
    is_server = "server" in tag_set

    if 23 in open_ports:
        if raise_alert(
            dedupe_key=f"port23:{ip}",
            severity="critical",
            category="dangerous_port",
            title=f"Telnet (23) exposed on {ip}",
            message=f"Cleartext Telnet port 23 is open on {ip}",
            mac_address=mac,
            ip_address=ip,
        ):
            raised += 1
    if 21 in open_ports:
        if raise_alert(
            dedupe_key=f"port21:{ip}",
            severity="critical",
            category="dangerous_port",
            title=f"FTP (21) exposed on {ip}",
            message=f"Cleartext FTP port 21 is open on {ip}",
            mac_address=mac,
            ip_address=ip,
        ):
            raised += 1
    if 445 in open_ports and not is_server:
        if raise_alert(
            dedupe_key=f"port445:{ip}",
            severity="warning",
            category="dangerous_port",
            title=f"SMB (445) exposed on non-server {ip}",
            message=f"SMB port 445 is open on {ip} (not tagged 'server')",
            mac_address=mac,
            ip_address=ip,
        ):
            raised += 1
    if 3389 in newly_open:
        if raise_alert(
            dedupe_key=f"port3389_new:{ip}",
            severity="critical",
            category="rdp_newly_open",
            title=f"RDP (3389) newly opened on {ip}",
            message=f"Port 3389 appeared on {ip} compared to its baseline",
            mac_address=mac,
            ip_address=ip,
        ):
            raised += 1
    return raised
