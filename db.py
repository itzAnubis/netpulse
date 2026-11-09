import sqlite3
from datetime import datetime
from typing import Dict, List, Set, Tuple
import pandas as pd
from config import DB_FILE


def init_db() -> None:
    """Creates the devices table if it does not already exist."""
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac_address TEXT PRIMARY KEY,
                last_ip TEXT NOT NULL,
                hostname TEXT,
                status TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)
        conn.commit()


def upsert_devices(active_records: List[Dict[str, str]], current_subnet_hosts: Set[str]) -> None:
    """
    Inserts newly discovered devices, updates online states,
    preserves existing hostnames, and marks missing subnet devices as Offline.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    active_macs = set()

    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()

        for dev in active_records:
            mac = dev["mac_address"]
            ip = dev["ip_address"]
            name = dev["hostname"]
            active_macs.add(mac)

            cursor.execute("SELECT hostname FROM devices WHERE mac_address = ?", (mac,))
            row = cursor.fetchone()

            if row:
                saved_hostname = row[0]
                # Keep previously saved hostname if the current attempt failed
                final_hostname = name if name != "Unknown / Non-Windows" else (saved_hostname or name)
                cursor.execute("""
                    UPDATE devices 
                    SET last_ip = ?, hostname = ?, status = 'Online', last_seen = ?
                    WHERE mac_address = ?
                """, (ip, final_hostname, now_str, mac))
            else:
                cursor.execute("""
                    INSERT INTO devices (mac_address, last_ip, hostname, status, first_seen, last_seen)
                    VALUES (?, ?, ?, 'Online', ?, ?)
                """, (mac, ip, name, now_str, now_str))

        # Mark devices in this subnet that did not respond as Offline
        cursor.execute("SELECT mac_address, last_ip FROM devices")
        for mac, last_ip in cursor.fetchall():
            if last_ip in current_subnet_hosts and mac not in active_macs:
                cursor.execute("UPDATE devices SET status = 'Offline' WHERE mac_address = ?", (mac,))

        conn.commit()


def get_all_devices() -> pd.DataFrame:
    """Fetches all devices sorted by state and most recent activity."""
    with sqlite3.connect(DB_FILE) as conn:
        return pd.read_sql_query(
            "SELECT * FROM devices ORDER BY status ASC, last_seen DESC", conn
        )