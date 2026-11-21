from contextlib import contextmanager
import gc
import sqlite3
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple
import ipaddress
import pandas as pd
from config import BASE_DIR, DB_FILE
from crypto import decrypt_secret, encrypt_secret, is_encrypted
from oui import load_oui_csv, lookup_vendor
from utils import normalize_mac

# Defaults are seeded into the settings table on first init; users can override
# them from Reports & Maintenance → Dashboard Settings.
DEFAULT_SETTINGS = {
    "ping_count": "4",          # pings per host in the tools/ping drawer
    "prune_days": "30",         # default age for pruning stale offline devices
    "wol_port": "9",            # UDP port for Wake-on-LAN magic packets
    "wol_ports": "",            # optional comma list; empty = wol_port + 7 + 9
    "notify_new_devices": "off",  # beep/toast when unknown devices appear
    "auto_reconcile": "off",    # reconcile firewall policies when an elevated session starts
    "ui_language": "ar",        # dashboard language: "ar" (default) or "en"
    "auto_scan_minutes": "0",   # 0 disables background inventory scan
    "auto_latency_minutes": "0",
    "auto_conflict_minutes": "1",
    "auto_sessions_seconds": "30",
    "quarantine_enabled": "off",
    "quarantine_dry_run": "on",
    "quarantine_vendor_allowlist": "",
    "snmp_community": "",
}


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.execute("PRAGMA busy_timeout=10000")
    return conn


@contextmanager
def db_conn() -> Iterator[sqlite3.Connection]:
    """Context manager that commits on success, rolls back on error, and always closes."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def wal_checkpoint() -> None:
    try:
        conn = get_connection()
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            conn.close()
    except Exception:
        pass


def init_db() -> None:
    """Initializes tables for devices, users, services, policies, and audit events."""
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_status_history (
                mac_address TEXT NOT NULL,
                ts TEXT NOT NULL,
                status TEXT NOT NULL,
                ip_address TEXT DEFAULT '',
                PRIMARY KEY (mac_address, ts)
            )
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_status_history_ts ON device_status_history(ts)"
        )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS latency_samples (
                mac_address TEXT NOT NULL,
                ts TEXT NOT NULL,
                ip_address TEXT DEFAULT '',
                rtt_median REAL,
                rtt_min REAL,
                rtt_max REAL,
                jitter REAL,
                hops INTEGER,
                replies INTEGER DEFAULT 0,
                PRIMARY KEY (mac_address, ts)
            )
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_latency_ts ON latency_samples(ts)"
        )

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac_address TEXT PRIMARY KEY,
                hostname TEXT,
                vendor TEXT DEFAULT '',
                custom_name TEXT DEFAULT '',
                remote_user TEXT DEFAULT '',
                remote_password TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                status TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)

        # Migration: ensure all columns exist
        cursor.execute("PRAGMA table_info(devices)")
        existing_cols = [col[1] for col in cursor.fetchall()]
        for col_name, col_def in [
            ("vendor", "TEXT DEFAULT ''"),
            ("custom_name", "TEXT DEFAULT ''"),
            ("remote_user", "TEXT DEFAULT ''"),
            ("remote_password", "TEXT DEFAULT ''"),
            ("notes", "TEXT DEFAULT ''"),
            ("tags", "TEXT DEFAULT ''"),
            ("confirmed", "INTEGER DEFAULT 0"),
            ("owner", "TEXT DEFAULT ''"),
            ("location", "TEXT DEFAULT ''"),
            ("asset_tag", "TEXT DEFAULT ''"),
            ("warranty_expiry", "TEXT DEFAULT ''"),
            ("criticality", "TEXT DEFAULT 'normal'"),
            ("password_changed_at", "TEXT DEFAULT ''"),
        ]:
            if col_name not in existing_cols:
                cursor.execute(f"ALTER TABLE devices ADD COLUMN {col_name} {col_def}")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_ips (
                mac_address TEXT,
                ip_address TEXT,
                last_seen TEXT,
                PRIMARY KEY (mac_address, ip_address),
                FOREIGN KEY (mac_address) REFERENCES devices (mac_address) ON DELETE CASCADE
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS free_ips (
                ip_address TEXT,
                subnet TEXT,
                last_checked TEXT,
                PRIMARY KEY (ip_address, subnet)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS oui_cache (
                mac_prefix TEXT PRIMARY KEY,
                vendor TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS oui_meta (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)

        # Offline local accounts (PBKDF2 hashes only, never plaintext passwords).
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                iterations INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'viewer',
                disabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                username TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                last_failure TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                ip_address TEXT DEFAULT ''
            )
        """)

        # Aggregated history of clients seen talking to local listening services.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS service_clients (
                local_port INTEGER NOT NULL,
                remote_ip TEXT NOT NULL,
                mac_address TEXT DEFAULT '',
                process_name TEXT DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                PRIMARY KEY (local_port, remote_ip)
            )
        """)

        # Desired firewall state, reconciled against real Windows rules.
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS access_policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac_address TEXT DEFAULT '',
                ip_address TEXT NOT NULL,
                port INTEGER,
                direction TEXT NOT NULL DEFAULT 'inbound',
                enabled INTEGER NOT NULL DEFAULT 1,
                rule_name TEXT DEFAULT '',
                note TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_error TEXT DEFAULT ''
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                level TEXT NOT NULL,
                category TEXT NOT NULL,
                message TEXT NOT NULL,
                mac_address TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                port INTEGER
            )
        """)

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_device_ips_ip ON device_ips(ip_address)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_service_clients_port ON service_clients(local_port)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_mac ON events(mac_address)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS monitor_heartbeat (
                job_name TEXT PRIMARY KEY,
                last_run TEXT,
                duration_ms REAL DEFAULT 0,
                status TEXT DEFAULT 'ok',
                message TEXT DEFAULT ''
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                dedupe_key TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                mac_address TEXT DEFAULT '',
                ip_address TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                acknowledged_by TEXT DEFAULT '',
                acknowledged_at TEXT DEFAULT '',
                snoozed_until TEXT DEFAULT ''
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS port_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                mac_address TEXT DEFAULT '',
                ts TEXT NOT NULL,
                open_ports_json TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_port_audits_ip ON port_audits(ip_address)")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_identity (
                mac_address TEXT PRIMARY KEY,
                presentation_name TEXT DEFAULT '',
                device_type TEXT DEFAULT '',
                services_json TEXT DEFAULT '[]',
                source TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            )
        """)

        # Persistent dashboard settings (key/value strings).
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        for key, value in DEFAULT_SETTINGS.items():
            cursor.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value))

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                description TEXT DEFAULT '',
                color TEXT DEFAULT 'cyan',
                default_browser TEXT DEFAULT 'chrome',
                default_url_mode TEXT DEFAULT 'structured',
                default_protocol TEXT DEFAULT 'http',
                default_target_ip TEXT DEFAULT '',
                default_target_port INTEGER,
                default_path TEXT DEFAULT '',
                default_custom_url TEXT DEFAULT '',
                default_window_mode TEXT DEFAULT 'normal',
                default_incognito INTEGER NOT NULL DEFAULT 0,
                default_close_existing INTEGER NOT NULL DEFAULT 0,
                default_boot_delay_sec INTEGER NOT NULL DEFAULT 10,
                default_wake_timeout_sec INTEGER NOT NULL DEFAULT 120,
                remote_user TEXT DEFAULT '',
                remote_password TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS device_group_members (
                group_id INTEGER NOT NULL,
                mac_address TEXT NOT NULL,
                added_at TEXT NOT NULL,
                PRIMARY KEY (group_id, mac_address),
                FOREIGN KEY (group_id) REFERENCES device_groups (id) ON DELETE CASCADE
            )
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_group_members_mac ON device_group_members(mac_address)"
        )

    # Load the bundled IEEE OUI database once (no internet access).
    load_oui_csv()

    with db_conn() as conn:
        cursor = conn.cursor()
        # Auto-populate vendor for existing devices if missing
        cursor.execute(
            "SELECT mac_address FROM devices "
            "WHERE vendor IS NULL OR vendor = '' OR vendor = 'Generic Device'"
        )
        missing_vendor_macs = [r[0] for r in cursor.fetchall()]
        for mac in missing_vendor_macs:
            v = lookup_vendor(mac)
            cursor.execute("UPDATE devices SET vendor = ? WHERE mac_address = ?", (v, mac))

        # Transparent DPAPI migration for any plaintext remote_password values
        cursor.execute(
            "SELECT mac_address, remote_password FROM devices "
            "WHERE remote_password IS NOT NULL AND remote_password != ''"
        )
        for mac_row, pw_row in cursor.fetchall():
            if pw_row and not is_encrypted(pw_row):
                cursor.execute(
                    "UPDATE devices SET remote_password = ? WHERE mac_address = ?",
                    (encrypt_secret(pw_row), mac_row),
                )

        cursor.execute(
            "SELECT id, remote_password FROM device_groups "
            "WHERE remote_password IS NOT NULL AND remote_password != ''"
        )
        for gid_row, gpw_row in cursor.fetchall():
            if gpw_row and not is_encrypted(gpw_row):
                cursor.execute(
                    "UPDATE device_groups SET remote_password = ? WHERE id = ?",
                    (encrypt_secret(gpw_row), gid_row),
                )

        conn.commit()


def upsert_devices(active_records: List[Dict[str, str]], scanned_subnet_hosts: Set[str]) -> None:
    """
    Updates or inserts active devices, registers their current IP,
    and sets status to Offline for previously known devices in the scanned subnets that did not respond.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    active_macs = set()

    with db_conn() as conn:
        cursor = conn.cursor()

        for dev in active_records:
            mac = normalize_mac(dev["mac_address"])
            ip = dev["ip_address"].strip()
            name = dev.get("hostname", "Unknown / Non-Windows")
            vendor = dev.get("vendor") or lookup_vendor(mac)
            active_macs.add(mac)

            cursor.execute("SELECT hostname, vendor FROM devices WHERE mac_address = ?", (mac,))
            row = cursor.fetchone()

            if row:
                saved_hostname, saved_vendor = row[0], row[1]
                final_hostname = name if name != "Unknown / Non-Windows" else (saved_hostname or name)
                final_vendor = vendor if vendor and vendor != "Unknown" else (saved_vendor or vendor)
                cursor.execute("""
                    UPDATE devices 
                    SET hostname = ?, vendor = ?, status = 'Online', last_seen = ?
                    WHERE mac_address = ?
                """, (final_hostname, final_vendor, now_str, mac))
            else:
                cursor.execute("""
                    INSERT INTO devices (mac_address, hostname, vendor, custom_name, remote_user, remote_password, notes, status, first_seen, last_seen)
                    VALUES (?, ?, ?, '', '', '', '', 'Online', ?, ?)
                """, (mac, name, vendor, now_str, now_str))

            cursor.execute("""
                INSERT INTO device_ips (mac_address, ip_address, last_seen)
                VALUES (?, ?, ?)
                ON CONFLICT(mac_address, ip_address) DO UPDATE SET last_seen = excluded.last_seen
            """, (mac, ip, now_str))

        # Check offline status: find devices whose latest IP was in the scanned subnet but were not active now
        cursor.execute("""
            SELECT d.mac_address, latest_ip.ip_address
            FROM devices d
            JOIN (
                SELECT di.mac_address, di.ip_address
                FROM device_ips di
                INNER JOIN (
                    SELECT mac_address, MAX(last_seen) AS max_seen
                    FROM device_ips
                    GROUP BY mac_address
                ) m ON di.mac_address = m.mac_address AND di.last_seen = m.max_seen
                GROUP BY di.mac_address
            ) latest_ip ON d.mac_address = latest_ip.mac_address
            WHERE d.status = 'Online'
        """)
        online_entries = cursor.fetchall()
        for mac, ip in online_entries:
            if ip in scanned_subnet_hosts and mac not in active_macs:
                cursor.execute("UPDATE devices SET status = 'Offline' WHERE mac_address = ?", (mac,))

        conn.commit()


def compute_scan_diff(active_records: List[Dict[str, str]], scanned_subnet_hosts: Set[str]) -> Dict[str, list]:
    """
    Compares scan results against the stored inventory BEFORE upsert_devices()
    overwrites it. Returns lists of tuples:
      - new_devices:      [(mac, ip)] never seen before
      - came_online:      [(mac, ip)] previously Offline, now responding
      - went_offline:     [(mac, ip)] previously Online, missing from this scan
                          (only counted when their IP was inside the scanned subnets)
      - ip_changed:       [(mac, old_ip, new_ip)]
      - hostname_changed: [(mac, old_name, new_name)]
    """
    scanned = set(scanned_subnet_hosts or [])
    with db_conn() as conn:
        rows = conn.execute(
            """
            SELECT d.mac_address, COALESCE(d.hostname, ''), d.status,
                   COALESCE((
                       SELECT di.ip_address FROM device_ips di
                       WHERE di.mac_address = d.mac_address
                       ORDER BY di.last_seen DESC LIMIT 1
                   ), '')
            FROM devices d
            """
        ).fetchall()

    prior = {
        mac: {"hostname": hostname, "status": status, "ip": ip}
        for mac, hostname, status, ip in rows
    }

    diff: Dict[str, list] = {
        "new_devices": [],
        "came_online": [],
        "went_offline": [],
        "ip_changed": [],
        "hostname_changed": [],
    }

    seen = set()
    for dev in active_records:
        mac = normalize_mac(dev["mac_address"])
        ip = str(dev.get("ip_address", "")).strip()
        name = str(dev.get("hostname", "") or "")
        seen.add(mac)

        p = prior.get(mac)
        if p is None:
            diff["new_devices"].append((mac, ip))
            continue
        if p["status"] == "Offline":
            diff["came_online"].append((mac, ip))
        if p["ip"] and p["ip"] != ip:
            diff["ip_changed"].append((mac, p["ip"], ip))
        if name and name != "Unknown / Non-Windows" and p["hostname"] != name:
            diff["hostname_changed"].append((mac, p["hostname"], name))

    for mac, p in prior.items():
        if mac not in seen and p["status"] == "Online" and p["ip"] in scanned:
            diff["went_offline"].append((mac, p["ip"]))

    return diff


def record_device_status_history(retention_days: int = 90) -> None:
    """
    Snapshots every device's current status/IP into device_status_history and
    prunes rows older than the retention window. Called once per scan.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cutoff = (datetime.now() - timedelta(days=retention_days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT d.mac_address, d.status,
                   COALESCE((
                       SELECT di.ip_address FROM device_ips di
                       WHERE di.mac_address = d.mac_address
                       ORDER BY di.last_seen DESC LIMIT 1
                   ), '')
            FROM devices d
            """
        )
        rows = cursor.fetchall()
        cursor.executemany(
            "INSERT OR REPLACE INTO device_status_history (mac_address, ts, status, ip_address) "
            "VALUES (?, ?, ?, ?)",
            [(mac, now_str, status, ip) for mac, status, ip in rows],
        )
        cursor.execute("DELETE FROM device_status_history WHERE ts < ?", (cutoff,))
        conn.commit()


def get_status_history(mac: str, limit: int = 30) -> pd.DataFrame:
    """Most recent status snapshots for one device, newest first."""
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        return pd.read_sql_query(
            "SELECT ts, status, ip_address FROM device_status_history "
            "WHERE mac_address = ? ORDER BY ts DESC LIMIT ?",
            conn,
            params=(clean_mac, int(limit)),
        )


# ----------------- BACKUP / RESTORE -----------------


def backup_database(backup_dir: Optional[Path] = None) -> Optional[Path]:
    """
    Creates a consistent, compacted copy of the live database via VACUUM INTO.
    Never touches the live file. Returns the backup path, or None on failure.
    """
    target_dir = Path(backup_dir) if backup_dir else BASE_DIR / "backups"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / f"devices_cache_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
        with db_conn() as conn:
            conn.execute("VACUUM INTO ?", (str(target),))
        return target
    except Exception:
        return None


def list_backups(backup_dir: Optional[Path] = None) -> List[Dict[str, object]]:
    """Backups in the folder, newest first (name, size in KB, modified time)."""
    target_dir = Path(backup_dir) if backup_dir else BASE_DIR / "backups"
    if not target_dir.exists():
        return []
    backups = []
    for path in sorted(target_dir.glob("devices_cache_*.db"), reverse=True):
        stat = path.stat()
        backups.append(
            {
                "file": path.name,
                "size_kb": round(stat.st_size / 1024),
                "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            }
        )
    return backups


def restore_database(backup_path: Path) -> Tuple[bool, str]:
    """
    Replaces the live database with the chosen backup. The current file (and its
    WAL sidecars) is renamed aside first, not deleted, so the operation is
    reversible by hand. Returns (ok, message).
    """
    backup_path = Path(backup_path)
    if not backup_path.exists():
        return False, "Backup file not found."
    try:
        # Encourage lingering connections (e.g. other Streamlit reruns) to release
        # the WAL files before the swap. Note: sqlite3's context manager commits
        # but does NOT close, so the checkpoint connection is closed explicitly.
        try:
            checkpoint_conn = sqlite3.connect(DB_FILE, timeout=10)
            try:
                checkpoint_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            finally:
                checkpoint_conn.close()
        except Exception:
            pass
        gc.collect()

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        live = Path(DB_FILE)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(live) + suffix)
            if sidecar.exists():
                try:
                    sidecar.rename(Path(str(live) + suffix + f".{stamp}.bak"))
                except OSError:
                    pass  # A locked sidecar is regenerated by SQLite after the swap.
        if live.exists():
            live.rename(live.with_name(live.name + f".{stamp}.bak"))
        shutil.copy2(backup_path, live)
        return True, f"Restored from {backup_path.name}."
    except Exception as exc:
        return False, str(exc)


def prune_events(days: int = 90) -> int:
    """Deletes audit events older than the given number of days."""
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
        deleted = cursor.rowcount
        conn.commit()
        return deleted


# ----------------- DEVICE IMPORT -----------------


_IMPORTABLE_FIELDS = (
    "hostname", "vendor", "custom_name", "remote_user", "remote_password", "notes", "tags",
)


def import_devices_from_df(df: pd.DataFrame) -> Tuple[int, int]:
    """
    Imports devices from a CSV-derived DataFrame (export format accepted:
    mac_address is required; unknown columns are ignored). Existing MACs are
    replaced wholesale, so the CSV is authoritative for the imported rows.
    Returns (imported, skipped).
    """
    if df is None or df.empty:
        return 0, 0
    if "mac_address" not in df.columns:
        return 0, len(df)

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    imported = 0
    skipped = 0
    with db_conn() as conn:
        cursor = conn.cursor()
        def _clean_cell(val: Any) -> str:
            if val is None:
                return ""
            try:
                if pd.isna(val):
                    return ""
            except Exception:
                pass
            return str(val).strip()

        for _, row in df.iterrows():
            mac = normalize_mac(_clean_cell(row.get("mac_address", ""))).strip()
            parts = mac.split("-")
            valid_mac = (
                len(parts) == 6
                and all(len(part) == 2 and all(c in "0123456789abcdef" for c in part) for part in parts)
            )
            if not valid_mac:
                skipped += 1
                continue
            values = {
                field: _clean_cell(row.get(field, "")) for field in _IMPORTABLE_FIELDS
            }
            raw_pw = values["remote_password"]
            # Preserve existing stored password if CSV has blank or redacted placeholder
            is_redacted_pw = not raw_pw or set(raw_pw) <= {"•", "*"}
            if is_redacted_pw:
                existing_pw_row = cursor.execute(
                    "SELECT remote_password FROM devices WHERE mac_address = ?", (mac,)
                ).fetchone()
                stored_pw = str(existing_pw_row[0] or "") if existing_pw_row else ""
            else:
                stored_pw = encrypt_secret(raw_pw)

            status = _clean_cell(row.get("status", "")) or "Offline"
            if status not in ("Online", "Offline"):
                status = "Offline"
            first_seen = _clean_cell(row.get("first_seen", "")) or now_str
            last_seen = _clean_cell(row.get("last_seen", "")) or first_seen
            cursor.execute(
                """
                INSERT INTO devices
                    (mac_address, hostname, vendor, custom_name, remote_user,
                     remote_password, notes, tags, status, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(mac_address) DO UPDATE SET
                    hostname = excluded.hostname,
                    vendor = excluded.vendor,
                    custom_name = excluded.custom_name,
                    remote_user = excluded.remote_user,
                    remote_password = excluded.remote_password,
                    notes = excluded.notes,
                    tags = excluded.tags,
                    status = excluded.status,
                    first_seen = excluded.first_seen,
                    last_seen = excluded.last_seen
                """,
                (
                    mac, values["hostname"], values["vendor"], values["custom_name"],
                    values["remote_user"], stored_pw, values["notes"],
                    values["tags"], status, first_seen, last_seen,
                ),
            )
            imported += 1
        conn.commit()
    return imported, skipped


def confirm_device(mac: str) -> None:
    """Marks a device as human-confirmed (no longer 'unrecognized')."""
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        conn.execute("UPDATE devices SET confirmed = 1 WHERE mac_address = ?", (clean_mac,))
        conn.commit()


# ----------------- LATENCY SAMPLES (proximity map) -----------------


def save_latency_samples(rows: List[Dict[str, object]]) -> int:
    """Stores one snapshot of latency profiles keyed by (mac, timestamp)."""
    clean_rows = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for row in rows:
        mac = normalize_mac(str(row.get("mac_address", "")))
        if not mac:
            continue
        clean_rows.append(
            (
                mac,
                ts,
                str(row.get("ip_address", "")),
                row.get("rtt_median"),
                row.get("rtt_min"),
                row.get("rtt_max"),
                row.get("jitter"),
                row.get("hops"),
                row.get("replies", 0),
            )
        )
    if not clean_rows:
        return 0
    with db_conn() as conn:
        conn.executemany(
            "INSERT OR REPLACE INTO latency_samples "
            "(mac_address, ts, ip_address, rtt_median, rtt_min, rtt_max, jitter, hops, replies) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            clean_rows,
        )
        conn.commit()
    return len(clean_rows)


def get_latest_latency_snapshot() -> pd.DataFrame:
    """Most recent latency sample per device (mac, ip, metrics, sample time)."""
    with db_conn() as conn:
        return pd.read_sql_query(
            """
            SELECT l.mac_address, l.ip_address, l.ts, l.rtt_median, l.rtt_min,
                   l.rtt_max, l.jitter, l.hops, l.replies
            FROM latency_samples l
            JOIN (
                SELECT mac_address, MAX(ts) AS max_ts
                FROM latency_samples GROUP BY mac_address
            ) latest ON l.mac_address = latest.mac_address AND l.ts = latest.max_ts
            ORDER BY l.ip_address ASC
            """,
            conn,
        )


def get_latency_history(mac: str, limit: int = 30) -> pd.DataFrame:
    """Recent latency samples for one device, newest first."""
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        return pd.read_sql_query(
            "SELECT ts, rtt_median, jitter, hops FROM latency_samples "
            "WHERE mac_address = ? ORDER BY ts DESC LIMIT ?",
            conn,
            params=(clean_mac, int(limit)),
        )


def get_unconfirmed_devices() -> pd.DataFrame:
    """Devices never confirmed by a human and lacking a custom display name."""
    with db_conn() as conn:
        query = """
            SELECT d.mac_address,
                   COALESCE(latest_ip.ip_address, '') AS current_ip,
                   COALESCE(NULLIF(d.hostname, 'Unknown / Non-Windows'), '') AS hostname,
                   COALESCE(d.vendor, '') AS vendor,
                   d.status,
                   d.first_seen
            FROM devices d
            LEFT JOIN (
                SELECT mac_address, ip_address
                FROM device_ips
                WHERE (mac_address, last_seen) IN (
                    SELECT mac_address, MAX(last_seen) FROM device_ips GROUP BY mac_address
                )
                GROUP BY mac_address
            ) latest_ip ON d.mac_address = latest_ip.mac_address
            WHERE COALESCE(d.confirmed, 0) = 0
              AND COALESCE(d.custom_name, '') = ''
            ORDER BY d.first_seen DESC
        """
        return pd.read_sql_query(query, conn)


def save_free_ips(free_records: List[Tuple[str, str]], target_subnets: List[str]) -> None:
    """
    Saves unassigned free IPs mapped cleanly to their specific individual subnet.
    Deletes previous cached free IPs for the scanned subnets to prevent duplication.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with db_conn() as conn:
        cursor = conn.cursor()
        for sub in target_subnets:
            clean_sub = sub.strip()
            if clean_sub:
                cursor.execute("DELETE FROM free_ips WHERE subnet = ?", (clean_sub,))

        for ip, subnet in free_records:
            cursor.execute("""
                INSERT INTO free_ips (ip_address, subnet, last_checked)
                VALUES (?, ?, ?)
                ON CONFLICT(ip_address, subnet) DO UPDATE SET last_checked = excluded.last_checked
            """, (ip, subnet, now_str))

        conn.commit()


def get_cached_free_ips(subnet_filter: Optional[str] = None) -> pd.DataFrame:
    with db_conn() as conn:
        if subnet_filter and subnet_filter != "All Subnets":
            df = pd.read_sql_query(
                "SELECT ip_address, subnet, last_checked FROM free_ips WHERE subnet = ? ORDER BY ip_address ASC",
                conn,
                params=(subnet_filter,),
            )
        else:
            df = pd.read_sql_query(
                "SELECT ip_address, subnet, last_checked FROM free_ips ORDER BY subnet ASC, ip_address ASC",
                conn,
            )

    if not df.empty:
        # Sort naturally by IP integer value
        try:
            df["_ip_int"] = df["ip_address"].apply(lambda x: int(ipaddress.IPv4Address(x)))
            df = df.sort_values(by=["subnet", "_ip_int"]).drop(columns=["_ip_int"]).reset_index(drop=True)
        except Exception:
            pass
    return df


def update_device_credentials(
    mac: str,
    custom_name: str,
    remote_user: str,
    remote_password: str,
    notes: str,
    tags: Optional[str] = None,
) -> None:
    clean_mac = normalize_mac(mac)
    enc_password = encrypt_secret(remote_password) if remote_password else ""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        row = conn.execute(
            "SELECT remote_password FROM devices WHERE mac_address = ?", (clean_mac,)
        ).fetchone()
        old_plain = decrypt_secret(row[0] or "") if row else ""
        pw_changed = remote_password != old_plain and bool(remote_password)

        if tags is None:
            if pw_changed:
                conn.execute("""
                    UPDATE devices
                    SET custom_name = ?, remote_user = ?, remote_password = ?, notes = ?, password_changed_at = ?
                    WHERE mac_address = ?
                """, (custom_name, remote_user, enc_password, notes, now_str, clean_mac))
            else:
                conn.execute("""
                    UPDATE devices
                    SET custom_name = ?, remote_user = ?, remote_password = ?, notes = ?
                    WHERE mac_address = ?
                """, (custom_name, remote_user, enc_password, notes, clean_mac))
        else:
            if pw_changed:
                conn.execute("""
                    UPDATE devices
                    SET custom_name = ?, remote_user = ?, remote_password = ?, notes = ?, tags = ?, password_changed_at = ?
                    WHERE mac_address = ?
                """, (custom_name, remote_user, enc_password, notes, tags, now_str, clean_mac))
            else:
                conn.execute("""
                    UPDATE devices
                    SET custom_name = ?, remote_user = ?, remote_password = ?, notes = ?, tags = ?
                    WHERE mac_address = ?
                """, (custom_name, remote_user, enc_password, notes, tags, clean_mac))
        conn.commit()


# ----------------- SETTINGS -----------------


def get_setting(key: str, default: Optional[str] = None) -> str:
    """Returns a stored setting as a string, falling back to the default."""
    fallback = DEFAULT_SETTINGS.get(key, "") if default is None else str(default)
    with db_conn() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row and row[0] is not None and str(row[0]).strip() != "":
        return str(row[0])
    return fallback


def get_setting_int(key: str, default: int) -> int:
    """Returns a stored setting as an int when parseable, else the default."""
    try:
        return int(str(get_setting(key, str(default))).strip())
    except (TypeError, ValueError):
        return default


def set_setting(key: str, value: object) -> None:
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, str(value)),
        )
        conn.commit()


# ----------------- DEVICE DETAILS / TAGS -----------------


def get_device_current_ip(mac: str) -> str:
    """Latest known IPv4 address for a device ("" when it was never seen with one)."""
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        row = conn.execute(
            "SELECT ip_address FROM device_ips WHERE mac_address = ? "
            "ORDER BY last_seen DESC LIMIT 1",
            (clean_mac,),
        ).fetchone()
    return str(row[0]) if row and row[0] else ""


def get_device_detail(mac: str) -> Optional[Dict[str, object]]:
    """
    Returns everything known about one device: its row, IP history, and the
    50 most recent audit events mentioning its MAC. None if the MAC is unknown.
    """
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT mac_address, hostname, vendor, custom_name, remote_user,
                   remote_password, notes, COALESCE(tags, ''), status,
                   first_seen, last_seen, COALESCE(confirmed, 0),
                   COALESCE(owner, ''), COALESCE(location, ''), COALESCE(asset_tag, ''),
                   COALESCE(warranty_expiry, ''), COALESCE(criticality, 'normal'),
                   COALESCE(password_changed_at, '')
            FROM devices WHERE mac_address = ?
            """,
            (clean_mac,),
        ).fetchone()
        if row is None:
            return None
        keys = (
            "mac_address", "hostname", "vendor", "custom_name", "remote_user",
            "remote_password", "notes", "tags", "status", "first_seen",
            "last_seen", "confirmed", "owner", "location", "asset_tag",
            "warranty_expiry", "criticality", "password_changed_at",
        )
        device = dict(zip(keys, row))
        device["remote_password"] = decrypt_secret(device.get("remote_password") or "")

        ip_history = pd.read_sql_query(
            "SELECT ip_address, last_seen FROM device_ips "
            "WHERE mac_address = ? ORDER BY last_seen DESC",
            conn,
            params=(clean_mac,),
        )
        events = pd.read_sql_query(
            "SELECT ts, level, category, message, ip_address, port FROM events "
            "WHERE mac_address = ? ORDER BY id DESC LIMIT 50",
            conn,
            params=(clean_mac,),
        )

    return {"device": device, "ip_history": ip_history, "events": events}


def update_device_tags(mac: str, tags: str) -> None:
    """Replaces the tag list of a single device (comma/space separated)."""
    clean_mac = normalize_mac(mac)
    with db_conn() as conn:
        conn.execute("UPDATE devices SET tags = ? WHERE mac_address = ?", (tags, clean_mac))
        conn.commit()


def append_device_tags(mac_list: List[str], tags: str) -> int:
    """Appends tags to every device in the list, deduplicating existing ones."""
    clean_macs = [normalize_mac(m) for m in mac_list if str(m).strip()]
    if not clean_macs or not tags.strip():
        return 0
    new_tags = [t.strip().lower() for t in tags.replace(",", " ").split() if t.strip()]
    updated = 0
    with db_conn() as conn:
        cursor = conn.cursor()
        for mac in clean_macs:
            row = cursor.execute(
                "SELECT COALESCE(tags, '') FROM devices WHERE mac_address = ?", (mac,)
            ).fetchone()
            if row is None:
                continue
            existing = [t.strip().lower() for t in str(row[0]).split(",") if t.strip()]
            merged = existing + [t for t in new_tags if t not in existing]
            cursor.execute(
                "UPDATE devices SET tags = ? WHERE mac_address = ?", (", ".join(merged), mac)
            )
            updated += 1
        conn.commit()
    return updated


def delete_devices(mac_list: List[str]) -> int:
    """Deletes devices and cascades to remove their IP and group membership records."""
    if not mac_list:
        return 0
    clean_macs = [normalize_mac(m) for m in mac_list]
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA foreign_keys = ON")
        placeholders = ",".join("?" for _ in clean_macs)
        cursor.execute(f"DELETE FROM device_group_members WHERE mac_address IN ({placeholders})", clean_macs)
        cursor.execute(f"DELETE FROM device_ips WHERE mac_address IN ({placeholders})", clean_macs)
        cursor.execute(f"DELETE FROM devices WHERE mac_address IN ({placeholders})", clean_macs)
        deleted = cursor.rowcount
        conn.commit()
        return deleted


def prune_offline_devices(days: int = 30) -> int:
    """Deletes devices that have been offline for more than X days."""
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT mac_address FROM devices WHERE status = 'Offline' AND last_seen < ?", (cutoff,))
        macs_to_delete = [r[0] for r in cursor.fetchall()]
        if macs_to_delete:
            return delete_devices(macs_to_delete)
        return 0


def detect_ip_conflicts() -> pd.DataFrame:
    """Detects if multiple Online MAC addresses currently hold the same latest IP address."""
    with db_conn() as conn:
        query = """
            SELECT
                latest_ip.ip_address,
                GROUP_CONCAT(DISTINCT d.mac_address) AS conflicting_macs,
                GROUP_CONCAT(DISTINCT COALESCE(NULLIF(d.custom_name,''), d.hostname)) AS device_names,
                COUNT(DISTINCT latest_ip.mac_address) AS mac_count
            FROM (
                SELECT di.mac_address, di.ip_address
                FROM device_ips di
                INNER JOIN (
                    SELECT mac_address, MAX(last_seen) AS max_seen
                    FROM device_ips
                    GROUP BY mac_address
                ) m ON di.mac_address = m.mac_address AND di.last_seen = m.max_seen
                GROUP BY di.mac_address
            ) latest_ip
            JOIN devices d ON d.mac_address = latest_ip.mac_address
            WHERE d.status = 'Online'
            GROUP BY latest_ip.ip_address
            HAVING mac_count > 1
        """
        return pd.read_sql_query(query, conn)


def get_all_devices(include_secrets: bool = False) -> pd.DataFrame:
    with db_conn() as conn:
        query = """
            SELECT 
                d.mac_address,
                COALESCE(latest_ip.ip_address, '') AS current_ip,
                GROUP_CONCAT(di.ip_address, ', ') AS ip_addresses,
                COUNT(di.ip_address) AS ip_count,
                d.hostname,
                d.vendor,
                d.custom_name,
                d.remote_user,
                d.remote_password,
                d.notes,
                d.tags,
                COALESCE(d.owner, '') AS owner,
                COALESCE(d.location, '') AS location,
                COALESCE(d.asset_tag, '') AS asset_tag,
                COALESCE(d.warranty_expiry, '') AS warranty_expiry,
                COALESCE(d.criticality, 'normal') AS criticality,
                COALESCE(d.password_changed_at, '') AS password_changed_at,
                d.status,
                d.first_seen,
                d.last_seen
            FROM devices d
            LEFT JOIN (
                SELECT mac_address, ip_address
                FROM device_ips
                WHERE (mac_address, last_seen) IN (
                    SELECT mac_address, MAX(last_seen) FROM device_ips GROUP BY mac_address
                )
                GROUP BY mac_address
            ) latest_ip ON d.mac_address = latest_ip.mac_address
            LEFT JOIN device_ips di ON d.mac_address = di.mac_address
            GROUP BY d.mac_address
            ORDER BY d.status ASC, d.last_seen DESC
        """
        df = pd.read_sql_query(query, conn)

    if not df.empty:
        if include_secrets and "remote_password" in df.columns:
            df["remote_password"] = df["remote_password"].apply(
                lambda x: decrypt_secret(x) if isinstance(x, str) and x else ""
            )
        # Sort naturally by current IP when available
        try:
            df["_ip_int"] = df["current_ip"].apply(
                lambda x: int(ipaddress.IPv4Address(x)) if x and x != "" else 9999999999
            )
            df = df.sort_values(
                by=["status", "_ip_int", "last_seen"],
                ascending=[True, True, False]
            ).drop(columns=["_ip_int"]).reset_index(drop=True)
        except Exception:
            pass

    return df

# ----------------- USERS / SERVICES / ACCESS CONTROL -----------------


def get_device_index() -> Dict[str, Dict[str, Dict[str, str]]]:
    """Returns device lookups keyed by current IP and by MAC address."""
    with db_conn() as conn:
        query = """
            SELECT d.mac_address,
                   COALESCE((
                       SELECT di.ip_address FROM device_ips di
                       WHERE di.mac_address = d.mac_address
                       ORDER BY di.last_seen DESC LIMIT 1
                   ), '') AS current_ip,
                   COALESCE(d.hostname, '') AS hostname,
                   COALESCE(d.custom_name, '') AS custom_name,
                   COALESCE(d.vendor, '') AS vendor,
                   COALESCE(d.tags, '') AS tags,
                   d.status
            FROM devices d
        """
        rows = conn.execute(query).fetchall()

    by_ip: Dict[str, Dict[str, str]] = {}
    by_mac: Dict[str, Dict[str, str]] = {}
    for mac, ip, hostname, custom_name, vendor, tags, status in rows:
        device = {
            "mac_address": mac,
            "current_ip": ip,
            "hostname": hostname,
            "custom_name": custom_name,
            "vendor": vendor,
            "tags": tags,
            "status": status,
        }
        by_mac[mac] = device
        if ip:
            by_ip[ip] = device
    return {"by_ip": by_ip, "by_mac": by_mac}


def record_service_clients(rows: List[Dict[str, object]]) -> None:
    """Upserts observed local-service clients, preserving their first-seen time."""
    if not rows:
        return
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        cursor = conn.cursor()
        for row in rows:
            cursor.execute(
                """
                INSERT INTO service_clients
                    (local_port, remote_ip, mac_address, process_name, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(local_port, remote_ip) DO UPDATE SET
                    mac_address = CASE
                        WHEN excluded.mac_address <> '' THEN excluded.mac_address
                        ELSE service_clients.mac_address END,
                    process_name = CASE
                        WHEN excluded.process_name <> '' THEN excluded.process_name
                        ELSE service_clients.process_name END,
                    last_seen = excluded.last_seen
                """,
                (
                    int(row.get("local_port", 0)),
                    str(row.get("remote_ip", "")),
                    str(row.get("mac_address", "")),
                    str(row.get("process_name", "")),
                    now_str,
                    now_str,
                ),
            )
        conn.commit()


def get_known_service_clients(local_port: Optional[int] = None) -> pd.DataFrame:
    with db_conn() as conn:
        query = """
            SELECT sc.local_port,
                   sc.remote_ip,
                   sc.mac_address,
                   sc.process_name,
                   COALESCE(NULLIF(d.custom_name, ''), d.hostname, '') AS device_name,
                   COALESCE(d.vendor, '') AS vendor,
                   sc.first_seen,
                   sc.last_seen
            FROM service_clients sc
            LEFT JOIN devices d ON d.mac_address = sc.mac_address
        """
        params: Tuple[object, ...] = ()
        if local_port is not None:
            query += " WHERE sc.local_port = ?"
            params = (int(local_port),)
        query += " ORDER BY sc.last_seen DESC, sc.local_port ASC"
        return pd.read_sql_query(query, conn, params=params)


def log_event(
    level: str,
    category: str,
    message: str,
    mac_address: str = "",
    ip_address: str = "",
    port: Optional[int] = None,
) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO events (ts, level, category, message, mac_address, ip_address, port)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (now_str, level, category, message, mac_address, ip_address, port),
        )
        conn.commit()


def get_recent_events(limit: int = 100) -> pd.DataFrame:
    with db_conn() as conn:
        return pd.read_sql_query(
            "SELECT ts, level, category, message, mac_address, ip_address, port "
            "FROM events ORDER BY id DESC LIMIT ?",
            conn,
            params=(int(limit),),
        )


# ----------------- DASHBOARD AGGREGATES (read-only) -----------------

_SUBNET_UTILIZATION_COLUMNS = ["subnet", "used", "free", "total", "pct_used", "last_checked"]


def _clean_subnet_tokens(raw_subnet: object) -> List[str]:
    """Splits legacy comma-joined subnet values (e.g. 'a/24, b/24') into clean tokens."""
    return [part.strip() for part in str(raw_subnet or "").split(",") if part.strip()]


def _subnet_network(token: str):
    """Parses a subnet token; a bare host IP is treated as /32, like the scanner does."""
    try:
        return ipaddress.ip_network(token if "/" in token else f"{token}/32", strict=False)
    except ValueError:
        return None


def get_subnet_utilization() -> pd.DataFrame:
    """Per-subnet used/free address counts derived from free_ips and device_ips.

    Older scans stored combined subnet labels such as '1.55.2.0/24, 192.168.1.0/24'.
    Those rows are split and deduplicated on (subnet, ip) so they do not double count.
    """
    with db_conn() as conn:
        free_rows = conn.execute(
            "SELECT ip_address, subnet, last_checked FROM free_ips"
        ).fetchall()
        used_rows = conn.execute(
            "SELECT DISTINCT ip_address FROM device_ips WHERE COALESCE(ip_address, '') <> ''"
        ).fetchall()

    free_by_subnet: Dict[str, Set[str]] = {}
    checked_by_subnet: Dict[str, str] = {}
    for ip_address, raw_subnet, last_checked in free_rows:
        ip_text = str(ip_address or "").strip()
        if not ip_text:
            continue
        checked_text = str(last_checked or "")
        for token in _clean_subnet_tokens(raw_subnet):
            network = _subnet_network(token)
            if network is not None:
                try:
                    if ipaddress.ip_address(ip_text) not in network:
                        # Legacy combined labels can list IPs from another subnet.
                        continue
                except ValueError:
                    continue
            free_by_subnet.setdefault(token, set()).add(ip_text)
            if checked_text > checked_by_subnet.get(token, ""):
                checked_by_subnet[token] = checked_text

    used_ips = [str(row[0]).strip() for row in used_rows if str(row[0] or "").strip()]

    records = []
    for token, free_set in free_by_subnet.items():
        network = _subnet_network(token)
        used_count = 0
        if network is not None:
            for ip_text in used_ips:
                if ip_text in free_set:
                    continue
                try:
                    address = ipaddress.ip_address(ip_text)
                except ValueError:
                    continue
                if address in network:
                    used_count += 1
        free_count = len(free_set)
        total = free_count + used_count
        records.append(
            {
                "subnet": token,
                "used": used_count,
                "free": free_count,
                "total": total,
                "pct_used": round((used_count / total) * 100, 1) if total else 0.0,
                "last_checked": checked_by_subnet.get(token, ""),
            }
        )

    def _sort_key(record: Dict[str, object]):
        network = _subnet_network(str(record["subnet"]))
        if network is None:
            return (1, 0, str(record["subnet"]))
        return (0, int(network.network_address), int(network.prefixlen))

    if not records:
        return pd.DataFrame(columns=_SUBNET_UTILIZATION_COLUMNS)
    return pd.DataFrame(
        sorted(records, key=_sort_key), columns=_SUBNET_UTILIZATION_COLUMNS
    )


def get_inventory_summary(now: Optional[datetime] = None) -> Dict[str, object]:
    """Single-pass inventory counters used by the overview dashboard."""
    reference = now or datetime.now()
    cutoff_24h = (reference - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    cutoff_7d = (reference - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    cutoff_30d = (reference - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")

    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*),
                SUM(CASE WHEN status = 'Online' THEN 1 ELSE 0 END),
                SUM(CASE WHEN status = 'Offline' THEN 1 ELSE 0 END),
                SUM(CASE WHEN TRIM(COALESCE(remote_user, '')) <> ''
                          OR TRIM(COALESCE(remote_password, '')) <> '' THEN 1 ELSE 0 END),
                SUM(CASE WHEN TRIM(COALESCE(vendor, '')) IN ('', 'Unknown', 'Generic Device')
                         THEN 1 ELSE 0 END),
                SUM(CASE WHEN TRIM(COALESCE(hostname, '')) IN
                              ('', 'Unknown', 'Unknown / Non-Windows') THEN 1 ELSE 0 END),
                SUM(CASE WHEN COALESCE(first_seen, '') >= ? THEN 1 ELSE 0 END),
                SUM(CASE WHEN COALESCE(first_seen, '') >= ? THEN 1 ELSE 0 END),
                COUNT(DISTINCT CASE
                    WHEN TRIM(COALESCE(vendor, '')) NOT IN ('', 'Unknown', 'Generic Device')
                    THEN TRIM(vendor) END)
            FROM devices
            """,
            (cutoff_24h, cutoff_7d),
        ).fetchone()
        stale_offline = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE status = 'Offline' AND COALESCE(last_seen, '') < ?",
            (cutoff_30d,),
        ).fetchone()[0]
        last_scan = conn.execute(
            """
            SELECT MAX(ts) FROM (
                SELECT MAX(last_checked) AS ts FROM free_ips
                UNION ALL
                SELECT MAX(last_seen) AS ts FROM device_ips
            )
            """
        ).fetchone()[0]

    total = int(row[0] or 0)
    with_credentials = int(row[3] or 0)
    return {
        "total_devices": total,
        "online": int(row[1] or 0),
        "offline": int(row[2] or 0),
        "with_credentials": with_credentials,
        "missing_credentials": max(total - with_credentials, 0),
        "missing_vendor": int(row[4] or 0),
        "missing_hostname": int(row[5] or 0),
        "new_24h": int(row[6] or 0),
        "new_7d": int(row[7] or 0),
        "vendor_count": int(row[8] or 0),
        "stale_offline_30d": int(stale_offline or 0),
        "last_scan": str(last_scan or ""),
    }


def get_recent_discoveries(days: int = 7, now: Optional[datetime] = None) -> pd.DataFrame:
    """Devices first seen within the given window, with their latest known IP."""
    reference = now or datetime.now()
    cutoff = (reference - timedelta(days=max(int(days), 0))).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        return pd.read_sql_query(
            """
            SELECT
                d.mac_address,
                COALESCE(latest_ip.ip_address, '') AS ip_address,
                COALESCE(d.hostname, '') AS hostname,
                COALESCE(d.vendor, '') AS vendor,
                COALESCE(d.custom_name, '') AS custom_name,
                d.status,
                d.first_seen,
                d.last_seen
            FROM devices d
            LEFT JOIN (
                SELECT mac_address, ip_address
                FROM device_ips
                WHERE (mac_address, last_seen) IN (
                    SELECT mac_address, MAX(last_seen) FROM device_ips GROUP BY mac_address
                )
                GROUP BY mac_address
            ) latest_ip ON d.mac_address = latest_ip.mac_address
            WHERE COALESCE(d.first_seen, '') >= ?
            ORDER BY d.first_seen DESC, d.mac_address ASC
            """,
            conn,
            params=(cutoff,),
        )


def get_policy_summary() -> Dict[str, int]:
    """Counts firewall policies by desired/applied/failed state."""
    with db_conn() as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*),
                SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN enabled = 1
                          AND TRIM(COALESCE(rule_name, '')) <> ''
                          AND TRIM(COALESCE(last_error, '')) = '' THEN 1 ELSE 0 END),
                SUM(CASE WHEN TRIM(COALESCE(last_error, '')) <> '' THEN 1 ELSE 0 END)
            FROM access_policies
            """
        ).fetchone()

    total = int(row[0] or 0)
    enabled = int(row[1] or 0)
    applied = int(row[2] or 0)
    failed = int(row[3] or 0)
    return {
        "total": total,
        "enabled": enabled,
        "applied": applied,
        "failed": failed,
        "disabled": max(total - enabled, 0),
    }


def get_service_activity(limit: int = 10) -> pd.DataFrame:
    """Most frequently seen local service ports/processes in the persisted history."""
    with db_conn() as conn:
        return pd.read_sql_query(
            """
            SELECT
                local_port,
                process_name,
                COUNT(*) AS client_count,
                MAX(last_seen) AS last_seen
            FROM service_clients
            GROUP BY local_port, process_name
            ORDER BY client_count DESC, last_seen DESC, local_port ASC
            LIMIT ?
            """,
            conn,
            params=(int(limit),),
        )


def get_login_attempts() -> pd.DataFrame:
    """Failed-login counters and lockout windows for the admin dashboard section."""
    with db_conn() as conn:
        return pd.read_sql_query(
            """
            SELECT username, failures, locked_until, last_failure
            FROM login_attempts
            ORDER BY failures DESC, username ASC
            """,
            conn,
        )


def create_access_policy(
    mac_address: str,
    ip_address: str,
    port: Optional[int],
    direction: str = "inbound",
    note: str = "",
) -> int:
    """Creates (or returns) a desired access policy. Actual firewall state is applied separately."""
    clean_mac = normalize_mac(mac_address) if mac_address else ""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id FROM access_policies
            WHERE ip_address = ?
              AND IFNULL(port, -1) = IFNULL(?, -1)
              AND direction = ?
              AND mac_address = ?
            """,
            (ip_address, port, direction, clean_mac),
        )
        row = cursor.fetchone()
        if row:
            return int(row[0])

        cursor.execute(
            """
            INSERT INTO access_policies
                (mac_address, ip_address, port, direction, enabled, note, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (clean_mac, ip_address, port, direction, note, now_str, now_str),
        )
        conn.commit()
        return int(cursor.lastrowid)


def list_access_policies() -> pd.DataFrame:
    with db_conn() as conn:
        return pd.read_sql_query(
            """
            SELECT id, mac_address, ip_address, port, direction, enabled,
                   rule_name, note, created_at, updated_at, last_error
            FROM access_policies
            ORDER BY id DESC
            """,
            conn,
        )


def get_access_policy(policy_id: int) -> Optional[Dict[str, object]]:
    with db_conn() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM access_policies WHERE id = ?", (int(policy_id),)).fetchone()
        return dict(row) if row else None


def get_enabled_access_policies() -> List[Dict[str, object]]:
    with db_conn() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM access_policies WHERE enabled = 1 ORDER BY id ASC"
        ).fetchall()
        return [dict(row) for row in rows]


def set_access_policy_enabled(policy_id: int, enabled: bool) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            "UPDATE access_policies SET enabled = ?, updated_at = ? WHERE id = ?",
            (1 if enabled else 0, now_str, int(policy_id)),
        )
        conn.commit()


def update_access_policy_ip(policy_id: int, ip_address: str) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            "UPDATE access_policies SET ip_address = ?, updated_at = ? WHERE id = ?",
            (ip_address, now_str, int(policy_id)),
        )
        conn.commit()


def set_access_policy_result(policy_id: int, rule_name: str, last_error: str = "") -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            "UPDATE access_policies SET rule_name = ?, last_error = ?, updated_at = ? WHERE id = ?",
            (rule_name, last_error, now_str, int(policy_id)),
        )
        conn.commit()


def delete_access_policy(policy_id: int) -> None:
    with db_conn() as conn:
        conn.execute("DELETE FROM access_policies WHERE id = ?", (int(policy_id),))
        conn.commit()


# ----------------- ASSET LIFECYCLE / PRUNE PREVIEW / PORT BASELINE / IDENTITY / ANALYTICS -----------------


def update_device_asset(
    mac: str,
    owner: str = "",
    location: str = "",
    asset_tag: str = "",
    warranty_expiry: str = "",
    criticality: str = "normal",
) -> None:
    clean_mac = normalize_mac(mac)
    crit = criticality if criticality in ("low", "normal", "high", "critical") else "normal"
    with db_conn() as conn:
        conn.execute(
            """
            UPDATE devices
            SET owner = ?, location = ?, asset_tag = ?, warranty_expiry = ?, criticality = ?
            WHERE mac_address = ?
            """,
            (owner.strip(), location.strip(), asset_tag.strip(), warranty_expiry.strip(), crit, clean_mac),
        )
        conn.commit()


def count_prune_offline_devices(days: int = 30) -> int:
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM devices WHERE status = 'Offline' AND last_seen < ?",
            (cutoff,),
        ).fetchone()
    return int(row[0]) if row else 0


def count_prune_events(days: int = 90) -> int:
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        row = conn.execute("SELECT COUNT(*) FROM events WHERE ts < ?", (cutoff,)).fetchone()
    return int(row[0]) if row else 0


def save_port_audit(ip_address: str, mac_address: str, open_ports: List[int]) -> None:
    import json
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_mac = normalize_mac(mac_address) if mac_address else ""
    with db_conn() as conn:
        conn.execute(
            "INSERT INTO port_audits (ip_address, mac_address, ts, open_ports_json) VALUES (?, ?, ?, ?)",
            (ip_address.strip(), clean_mac, now_str, json.dumps(sorted(set(int(p) for p in open_ports)))),
        )
        conn.commit()


def get_port_baseline(ip_address: str, open_ports: List[int]) -> Dict[str, object]:
    import json
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT open_ports_json FROM port_audits WHERE ip_address = ? ORDER BY id DESC LIMIT 30",
            (ip_address.strip(),),
        ).fetchall()
    if len(rows) < 2:
        return {"audits_count": len(rows), "baseline_ports": [], "newly_open": [], "now_closed": []}

    counts: Dict[int, int] = {}
    for (raw,) in rows:
        try:
            ports = json.loads(raw)
        except Exception:
            ports = []
        for p in set(ports):
            counts[int(p)] = counts.get(int(p), 0) + 1

    threshold = 0.8 * len(rows)
    baseline = sorted(p for p, c in counts.items() if c >= threshold)
    current_set = set(int(p) for p in open_ports)
    baseline_set = set(baseline)
    return {
        "audits_count": len(rows),
        "baseline_ports": baseline,
        "newly_open": sorted(current_set - baseline_set),
        "now_closed": sorted(baseline_set - current_set),
    }


def upsert_device_identity(
    mac_address: str,
    presentation_name: str,
    device_type: str,
    services: List[str],
    source: str,
) -> None:
    import json
    clean_mac = normalize_mac(mac_address)
    if not clean_mac:
        return
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db_conn() as conn:
        conn.execute(
            """
            INSERT INTO device_identity (mac_address, presentation_name, device_type, services_json, source, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac_address) DO UPDATE SET
                presentation_name = CASE WHEN excluded.presentation_name != '' THEN excluded.presentation_name ELSE device_identity.presentation_name END,
                device_type = CASE WHEN excluded.device_type != '' THEN excluded.device_type ELSE device_identity.device_type END,
                services_json = excluded.services_json,
                source = excluded.source,
                updated_at = excluded.updated_at
            """,
            (clean_mac, presentation_name.strip(), device_type.strip(), json.dumps(sorted(set(services))), source, now_str),
        )
        conn.commit()


def get_device_identities() -> Dict[str, Dict[str, object]]:
    import json
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT mac_address, presentation_name, device_type, services_json, source, updated_at FROM device_identity"
        ).fetchall()
    out: Dict[str, Dict[str, object]] = {}
    for mac, pname, dtype, svc_raw, src, upd in rows:
        try:
            svcs = json.loads(svc_raw or "[]")
        except Exception:
            svcs = []
        out[mac] = {
            "presentation_name": pname,
            "device_type": dtype,
            "services": svcs,
            "source": src,
            "updated_at": upd,
        }
    return out


def get_analytics_data() -> Dict[str, object]:
    """Compute fleet heartbeat timeline, new vs returning, IP churn, flapping, and MTTConfirm."""
    with db_conn() as conn:
        # 1. Fleet heartbeat timeline (last 48 snapshots)
        hb_rows = conn.execute(
            """
            SELECT ts,
                   SUM(CASE WHEN status = 'Online' THEN 1 ELSE 0 END) AS online_cnt,
                   SUM(CASE WHEN status != 'Online' THEN 1 ELSE 0 END) AS offline_cnt
            FROM device_status_history
            GROUP BY ts
            ORDER BY ts DESC
            LIMIT 48
            """
        ).fetchall()
        timeline = [
            {"ts": r[0], "online": int(r[1] or 0), "offline": int(r[2] or 0)}
            for r in reversed(hb_rows)
        ]

        # 2. New devices per day (last 14 days)
        new_rows = conn.execute(
            """
            SELECT substr(first_seen, 1, 10) AS day, COUNT(*)
            FROM devices
            GROUP BY day
            ORDER BY day DESC
            LIMIT 14
            """
        ).fetchall()
        daily_new = [{"day": r[0], "count": int(r[1])} for r in reversed(new_rows)]

        # 3. IP churn per MAC (MACs with >1 IP seen)
        churn_rows = conn.execute(
            """
            SELECT d.mac_address, COALESCE(NULLIF(d.custom_name,''), NULLIF(d.hostname,''), d.mac_address) AS name,
                   COUNT(di.ip_address) AS ip_count,
                   GROUP_CONCAT(di.ip_address, ', ') AS ips
            FROM devices d
            JOIN device_ips di ON di.mac_address = d.mac_address
            GROUP BY d.mac_address
            HAVING ip_count > 1
            ORDER BY ip_count DESC
            LIMIT 20
            """
        ).fetchall()
        ip_churn = [
            {"mac_address": r[0], "name": r[1], "ip_count": int(r[2]), "ips": r[3]}
            for r in churn_rows
        ]

        # 4. Flapping detector (>= 3 offline transitions in last 24h)
        cutoff_24h = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        hist_rows = conn.execute(
            """
            SELECT mac_address, ts, status
            FROM device_status_history
            WHERE ts >= ?
            ORDER BY mac_address, ts ASC
            """,
            (cutoff_24h,),
        ).fetchall()

        transitions: Dict[str, int] = {}
        prev_status: Dict[str, str] = {}
        for mac, _ts, st in hist_rows:
            if mac in prev_status and prev_status[mac] == "Online" and st != "Online":
                transitions[mac] = transitions.get(mac, 0) + 1
            prev_status[mac] = st

        flapping = [
            {"mac_address": mac, "offline_transitions": cnt}
            for mac, cnt in sorted(transitions.items(), key=lambda x: -x[1])
            if cnt >= 3
        ]

        # 5. Confirmed ratio
        conf_row = conn.execute(
            "SELECT COUNT(*), SUM(CASE WHEN COALESCE(confirmed,0) = 1 OR custom_name != '' THEN 1 ELSE 0 END) FROM devices"
        ).fetchone()
        total_devs = int(conf_row[0] or 0) if conf_row else 0
        confirmed_devs = int(conf_row[1] or 0) if conf_row else 0

    return {
        "timeline": timeline,
        "daily_new": daily_new,
        "ip_churn": ip_churn,
        "flapping": flapping,
        "total_devices": total_devs,
        "confirmed_devices": confirmed_devs,
    }


# ----------------- PC GROUPS -----------------


_GROUP_COLORS = {"cyan", "blue", "emerald", "amber", "rose", "violet"}
_GROUP_BROWSERS = {"chrome", "edge", "ie"}
_GROUP_URL_MODES = {"structured", "custom"}
_GROUP_PROTOCOLS = {"http", "https"}
_GROUP_WINDOW_MODES = {"normal", "kiosk", "fullscreen", "app"}


def _clean_mac_list(macs: Optional[List[str]]) -> List[str]:
    if not macs:
        return []
    seen: Set[str] = set()
    cleaned: List[str] = []
    for raw in macs:
        norm = normalize_mac(str(raw or ""))
        if norm and norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    return cleaned


def _normalize_group_settings(
    *,
    color: str = "cyan",
    default_browser: str = "chrome",
    default_url_mode: str = "structured",
    default_protocol: str = "http",
    default_target_port: Optional[int] = None,
    default_window_mode: str = "normal",
    default_boot_delay_sec: int = 10,
    default_wake_timeout_sec: int = 120,
) -> Dict[str, Any]:
    clean_color = str(color or "cyan").strip().lower()
    if clean_color not in _GROUP_COLORS:
        clean_color = "cyan"

    clean_browser = str(default_browser or "chrome").strip().lower()
    if clean_browser not in _GROUP_BROWSERS:
        clean_browser = "chrome"

    clean_url_mode = str(default_url_mode or "structured").strip().lower()
    if clean_url_mode not in _GROUP_URL_MODES:
        clean_url_mode = "structured"

    clean_proto = str(default_protocol or "http").strip().lower()
    if clean_proto not in _GROUP_PROTOCOLS:
        clean_proto = "http"

    clean_port: Optional[int] = None
    if default_target_port is not None and str(default_target_port).strip() != "":
        port_val = int(default_target_port)
        if 1 <= port_val <= 65535:
            clean_port = port_val

    clean_win = str(default_window_mode or "normal").strip().lower()
    if clean_win not in _GROUP_WINDOW_MODES:
        clean_win = "normal"

    boot_delay = max(0, min(int(default_boot_delay_sec if default_boot_delay_sec is not None else 10), 120))
    wake_timeout = max(10, min(int(default_wake_timeout_sec if default_wake_timeout_sec is not None else 120), 600))

    return {
        "color": clean_color,
        "default_browser": clean_browser,
        "default_url_mode": clean_url_mode,
        "default_protocol": clean_proto,
        "default_target_port": clean_port,
        "default_window_mode": clean_win,
        "default_boot_delay_sec": boot_delay,
        "default_wake_timeout_sec": wake_timeout,
    }


def create_device_group(
    name: str,
    description: str = "",
    color: str = "cyan",
    default_browser: str = "chrome",
    default_url_mode: str = "structured",
    default_protocol: str = "http",
    default_target_ip: str = "",
    default_target_port: Optional[int] = None,
    default_path: str = "",
    default_custom_url: str = "",
    default_window_mode: str = "normal",
    default_incognito: bool = False,
    default_close_existing: bool = False,
    default_boot_delay_sec: int = 10,
    default_wake_timeout_sec: int = 120,
    remote_user: str = "",
    remote_password: str = "",
    macs: Optional[List[str]] = None,
) -> int:
    """Creates a PC group with DPAPI-encrypted shared fallback credentials and members."""
    norm = _normalize_group_settings(
        color=color,
        default_browser=default_browser,
        default_url_mode=default_url_mode,
        default_protocol=default_protocol,
        default_target_port=default_target_port,
        default_window_mode=default_window_mode,
        default_boot_delay_sec=default_boot_delay_sec,
        default_wake_timeout_sec=default_wake_timeout_sec,
    )
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    enc_pw = encrypt_secret(remote_password) if remote_password else ""
    clean_macs = _clean_mac_list(macs)

    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO device_groups (
                name, description, color,
                default_browser, default_url_mode, default_protocol,
                default_target_ip, default_target_port, default_path, default_custom_url,
                default_window_mode, default_incognito, default_close_existing,
                default_boot_delay_sec, default_wake_timeout_sec,
                remote_user, remote_password, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                name.strip(),
                (description or "").strip(),
                norm["color"],
                norm["default_browser"],
                norm["default_url_mode"],
                norm["default_protocol"],
                (default_target_ip or "").strip(),
                norm["default_target_port"],
                (default_path or "").strip(),
                (default_custom_url or "").strip(),
                norm["default_window_mode"],
                1 if default_incognito else 0,
                1 if default_close_existing else 0,
                norm["default_boot_delay_sec"],
                norm["default_wake_timeout_sec"],
                (remote_user or "").strip(),
                enc_pw,
                now_str,
                now_str,
            ),
        )
        group_id = int(cursor.lastrowid)
        if clean_macs:
            cursor.executemany(
                "INSERT OR IGNORE INTO device_group_members (group_id, mac_address, added_at) VALUES (?, ?, ?)",
                [(group_id, mac, now_str) for mac in clean_macs],
            )
        conn.commit()
        return group_id


def update_device_group(
    group_id: int,
    *,
    name: str,
    description: str = "",
    color: str = "cyan",
    default_browser: str = "chrome",
    default_url_mode: str = "structured",
    default_protocol: str = "http",
    default_target_ip: str = "",
    default_target_port: Optional[int] = None,
    default_path: str = "",
    default_custom_url: str = "",
    default_window_mode: str = "normal",
    default_incognito: bool = False,
    default_close_existing: bool = False,
    default_boot_delay_sec: int = 10,
    default_wake_timeout_sec: int = 120,
    remote_user: str = "",
    remote_password: Optional[str] = None,
    macs: Optional[List[str]] = None,
) -> bool:
    """Updates an existing PC group. Preserves encrypted password when remote_password is None."""
    norm = _normalize_group_settings(
        color=color,
        default_browser=default_browser,
        default_url_mode=default_url_mode,
        default_protocol=default_protocol,
        default_target_port=default_target_port,
        default_window_mode=default_window_mode,
        default_boot_delay_sec=default_boot_delay_sec,
        default_wake_timeout_sec=default_wake_timeout_sec,
    )
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with db_conn() as conn:
        cursor = conn.cursor()
        row = cursor.execute(
            "SELECT remote_password FROM device_groups WHERE id = ?", (int(group_id),)
        ).fetchone()
        if row is None:
            return False

        if remote_password is None:
            enc_pw = row[0] or ""
        elif remote_password == "":
            enc_pw = ""
        else:
            enc_pw = encrypt_secret(remote_password)

        cursor.execute(
            """
            UPDATE device_groups SET
                name = ?, description = ?, color = ?,
                default_browser = ?, default_url_mode = ?, default_protocol = ?,
                default_target_ip = ?, default_target_port = ?, default_path = ?, default_custom_url = ?,
                default_window_mode = ?, default_incognito = ?, default_close_existing = ?,
                default_boot_delay_sec = ?, default_wake_timeout_sec = ?,
                remote_user = ?, remote_password = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                name.strip(),
                (description or "").strip(),
                norm["color"],
                norm["default_browser"],
                norm["default_url_mode"],
                norm["default_protocol"],
                (default_target_ip or "").strip(),
                norm["default_target_port"],
                (default_path or "").strip(),
                (default_custom_url or "").strip(),
                norm["default_window_mode"],
                1 if default_incognito else 0,
                1 if default_close_existing else 0,
                norm["default_boot_delay_sec"],
                norm["default_wake_timeout_sec"],
                (remote_user or "").strip(),
                enc_pw,
                now_str,
                int(group_id),
            ),
        )

        if macs is not None:
            clean_macs = _clean_mac_list(macs)
            cursor.execute("DELETE FROM device_group_members WHERE group_id = ?", (int(group_id),))
            if clean_macs:
                cursor.executemany(
                    "INSERT OR IGNORE INTO device_group_members (group_id, mac_address, added_at) VALUES (?, ?, ?)",
                    [(int(group_id), mac, now_str) for mac in clean_macs],
                )
        conn.commit()
        return True


def delete_device_group(group_id: int) -> bool:
    """Deletes a PC group and its memberships."""
    with db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA foreign_keys = ON")
        cursor.execute("DELETE FROM device_group_members WHERE group_id = ?", (int(group_id),))
        cursor.execute("DELETE FROM device_groups WHERE id = ?", (int(group_id),))
        deleted = cursor.rowcount
        conn.commit()
        return deleted > 0


def list_device_groups(include_secrets: bool = False) -> List[Dict[str, Any]]:
    """Lists all PC groups along with member device metadata and live status."""
    with db_conn() as conn:
        conn.row_factory = sqlite3.Row
        group_rows = conn.execute(
            "SELECT * FROM device_groups ORDER BY LOWER(name) ASC, id ASC"
        ).fetchall()
        member_rows = conn.execute(
            """
            SELECT m.group_id, m.mac_address, m.added_at,
                   COALESCE(latest_ip.ip_address, '') AS current_ip,
                   COALESCE(d.hostname, '') AS hostname,
                   COALESCE(d.custom_name, '') AS custom_name,
                   COALESCE(d.vendor, '') AS vendor,
                   COALESCE(d.status, 'Offline') AS status,
                   COALESCE(d.remote_user, '') AS remote_user,
                   COALESCE(d.remote_password, '') AS remote_password
            FROM device_group_members m
            LEFT JOIN devices d ON d.mac_address = m.mac_address
            LEFT JOIN (
                SELECT mac_address, ip_address
                FROM device_ips
                WHERE (mac_address, last_seen) IN (
                    SELECT mac_address, MAX(last_seen) FROM device_ips GROUP BY mac_address
                )
                GROUP BY mac_address
            ) latest_ip ON m.mac_address = latest_ip.mac_address
            ORDER BY COALESCE(NULLIF(d.custom_name, ''), d.hostname, m.mac_address) ASC
            """
        ).fetchall()

    members_by_group: Dict[int, List[Dict[str, Any]]] = {}
    for mr in member_rows:
        gid = int(mr["group_id"])
        dev_user = str(mr["remote_user"] or "")
        dev_pw_raw = str(mr["remote_password"] or "")
        member_obj: Dict[str, Any] = {
            "mac_address": str(mr["mac_address"]),
            "current_ip": str(mr["current_ip"] or ""),
            "hostname": str(mr["hostname"] or ""),
            "custom_name": str(mr["custom_name"] or ""),
            "vendor": str(mr["vendor"] or ""),
            "status": str(mr["status"] or "Offline"),
            "has_device_credentials": bool(dev_user.strip() or dev_pw_raw.strip()),
            "remote_user": dev_user,
        }
        if include_secrets:
            member_obj["remote_password"] = decrypt_secret(dev_pw_raw) if dev_pw_raw else ""
        members_by_group.setdefault(gid, []).append(member_obj)

    groups: List[Dict[str, Any]] = []
    for gr in group_rows:
        gid = int(gr["id"])
        members = members_by_group.get(gid, [])
        grp_user = str(gr["remote_user"] or "")
        grp_pw_raw = str(gr["remote_password"] or "")
        online_count = sum(1 for m in members if m["status"] == "Online")
        grp_obj: Dict[str, Any] = {
            "id": gid,
            "name": str(gr["name"]),
            "description": str(gr["description"] or ""),
            "color": str(gr["color"] or "cyan"),
            "default_browser": str(gr["default_browser"] or "chrome"),
            "default_url_mode": str(gr["default_url_mode"] or "structured"),
            "default_protocol": str(gr["default_protocol"] or "http"),
            "default_target_ip": str(gr["default_target_ip"] or ""),
            "default_target_port": int(gr["default_target_port"]) if gr["default_target_port"] is not None else None,
            "default_path": str(gr["default_path"] or ""),
            "default_custom_url": str(gr["default_custom_url"] or ""),
            "default_window_mode": str(gr["default_window_mode"] or "normal"),
            "default_incognito": bool(gr["default_incognito"]),
            "default_close_existing": bool(gr["default_close_existing"]),
            "default_boot_delay_sec": int(gr["default_boot_delay_sec"] if gr["default_boot_delay_sec"] is not None else 10),
            "default_wake_timeout_sec": int(gr["default_wake_timeout_sec"] if gr["default_wake_timeout_sec"] is not None else 120),
            "remote_user": grp_user,
            "has_credentials": bool(grp_user.strip() or grp_pw_raw.strip()),
            "created_at": str(gr["created_at"]),
            "updated_at": str(gr["updated_at"]),
            "members": members,
            "member_macs": [m["mac_address"] for m in members],
            "online_count": online_count,
            "total_count": len(members),
        }
        if include_secrets:
            grp_obj["remote_password"] = decrypt_secret(grp_pw_raw) if grp_pw_raw else ""
        groups.append(grp_obj)
    return groups


def get_device_group(group_id: int, include_secrets: bool = False) -> Optional[Dict[str, Any]]:
    """Returns a single PC group by id, or None if not found."""
    for g in list_device_groups(include_secrets=include_secrets):
        if g["id"] == int(group_id):
            return g
    return None
