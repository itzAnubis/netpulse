import sqlite3
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Set, Tuple
import ipaddress
import pandas as pd
from config import DB_FILE
from oui import lookup_vendor


def normalize_mac(mac: str) -> str:
    """Normalizes MAC address to lowercase dash-separated format (e.g. 00-11-22-33-44-55)."""
    clean = "".join(c for c in mac if c.isalnum()).lower()
    if len(clean) == 12:
        return "-".join(clean[i : i + 2] for i in range(0, 12, 2))
    return mac.strip().lower().replace(":", "-")


def init_db() -> None:
    """Initializes tables for devices, multi-IPs, cached free IPs, and OUI cache."""
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()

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

        # Auto-populate vendor for existing devices if missing
        cursor.execute("SELECT mac_address FROM devices WHERE vendor IS NULL OR vendor = ''")
        missing_vendor_macs = [r[0] for r in cursor.fetchall()]
        for mac in missing_vendor_macs:
            v = lookup_vendor(mac)
            cursor.execute("UPDATE devices SET vendor = ? WHERE mac_address = ?", (v, mac))

        conn.commit()


def upsert_devices(active_records: List[Dict[str, str]], scanned_subnet_hosts: Set[str]) -> None:
    """
    Updates or inserts active devices, registers their current IP,
    and sets status to Offline for previously known devices in the scanned subnets that did not respond.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    active_macs = set()

    with sqlite3.connect(DB_FILE) as conn:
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
            SELECT d.mac_address, di.ip_address
            FROM devices d
            JOIN device_ips di ON d.mac_address = di.mac_address
            WHERE d.status = 'Online'
        """)
        online_entries = cursor.fetchall()
        for mac, ip in online_entries:
            if ip in scanned_subnet_hosts and mac not in active_macs:
                cursor.execute("UPDATE devices SET status = 'Offline' WHERE mac_address = ?", (mac,))

        conn.commit()


def save_free_ips(free_records: List[Tuple[str, str]], target_subnets: List[str]) -> None:
    """
    Saves unassigned free IPs mapped cleanly to their specific individual subnet.
    Deletes previous cached free IPs for the scanned subnets to prevent duplication.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(DB_FILE) as conn:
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
    with sqlite3.connect(DB_FILE) as conn:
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


def update_device_credentials(mac: str, custom_name: str, remote_user: str, remote_password: str, notes: str) -> None:
    clean_mac = normalize_mac(mac)
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            UPDATE devices 
            SET custom_name = ?, remote_user = ?, remote_password = ?, notes = ?
            WHERE mac_address = ?
        """, (custom_name, remote_user, remote_password, notes, clean_mac))
        conn.commit()


def delete_devices(mac_list: List[str]) -> int:
    """Deletes devices and cascades to remove their IP records."""
    if not mac_list:
        return 0
    clean_macs = [normalize_mac(m) for m in mac_list]
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA foreign_keys = ON")
        placeholders = ",".join("?" for _ in clean_macs)
        cursor.execute(f"DELETE FROM device_ips WHERE mac_address IN ({placeholders})", clean_macs)
        cursor.execute(f"DELETE FROM devices WHERE mac_address IN ({placeholders})", clean_macs)
        deleted = cursor.rowcount
        conn.commit()
        return deleted


def prune_offline_devices(days: int = 30) -> int:
    """Deletes devices that have been offline for more than X days."""
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT mac_address FROM devices WHERE status = 'Offline' AND last_seen < ?", (cutoff,))
        macs_to_delete = [r[0] for r in cursor.fetchall()]
        if macs_to_delete:
            return delete_devices(macs_to_delete)
        return 0


def detect_ip_conflicts() -> pd.DataFrame:
    """Detects if multiple MAC addresses are claiming the same IP address."""
    with sqlite3.connect(DB_FILE) as conn:
        query = """
            SELECT 
                di.ip_address,
                GROUP_CONCAT(DISTINCT d.mac_address) AS conflicting_macs,
                GROUP_CONCAT(DISTINCT COALESCE(NULLIF(d.custom_name,''), d.hostname)) AS device_names,
                COUNT(DISTINCT di.mac_address) AS mac_count
            FROM device_ips di
            JOIN devices d ON d.mac_address = di.mac_address
            WHERE d.status = 'Online'
            GROUP BY di.ip_address
            HAVING mac_count > 1
        """
        return pd.read_sql_query(query, conn)


def get_all_devices() -> pd.DataFrame:
    with sqlite3.connect(DB_FILE) as conn:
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
