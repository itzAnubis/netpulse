import sqlite3
from datetime import datetime
from typing import Dict, List, Set
import pandas as pd
from config import DB_FILE


def init_db() -> None:
    """Creates the tables for devices and multi-IP tracking."""
    with sqlite3.connect(DB_FILE) as conn:
        # Main device profile indexed by MAC
        conn.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac_address TEXT PRIMARY KEY,
                hostname TEXT,
                status TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)
        # Junction table for multiple IPs per MAC
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_ips (
                mac_address TEXT,
                ip_address TEXT,
                last_seen TEXT,
                PRIMARY KEY (mac_address, ip_address),
                FOREIGN KEY (mac_address) REFERENCES devices (mac_address) ON DELETE CASCADE
            )
        """)
        conn.commit()


def upsert_devices(active_records: List[Dict[str, str]], scanned_subnet_hosts: Set[str]) -> None:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    active_macs = set()

    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()

        for dev in active_records:
            mac = dev["mac_address"]
            ip = dev["ip_address"]
            name = dev["hostname"]
            active_macs.add(mac)

            # 1. Update main device entry
            cursor.execute("SELECT hostname FROM devices WHERE mac_address = ?", (mac,))
            row = cursor.fetchone()

            if row:
                saved_hostname = row[0]
                final_hostname = name if name != "Unknown / Non-Windows" else (saved_hostname or name)
                cursor.execute("""
                    UPDATE devices 
                    SET hostname = ?, status = 'Online', last_seen = ?
                    WHERE mac_address = ?
                """, (final_hostname, now_str, mac))
            else:
                cursor.execute("""
                    INSERT INTO devices (mac_address, hostname, status, first_seen, last_seen)
                    VALUES (?, ?, 'Online', ?, ?)
                """, (mac, name, now_str, now_str))

            # 2. Record / Update the IP address for this MAC
            cursor.execute("""
                INSERT INTO device_ips (mac_address, ip_address, last_seen)
                VALUES (?, ?, ?)
                ON CONFLICT(mac_address, ip_address) DO UPDATE SET last_seen = excluded.last_seen
            """, (mac, ip, now_str))

        # 3. Mark devices whose active IPs in this scanned subnet disappeared as Offline
        # (Only if none of their IPs responded in this scan)
        cursor.execute("""
            SELECT DISTINCT d.mac_address, di.ip_address 
            FROM devices d
            JOIN device_ips di ON d.mac_address = di.mac_address
        """)
        all_entries = cursor.fetchall()

        for mac, ip in all_entries:
            if ip in scanned_subnet_hosts and mac not in active_macs:
                cursor.execute("UPDATE devices SET status = 'Offline' WHERE mac_address = ?", (mac,))

        conn.commit()


def get_all_devices() -> pd.DataFrame:
    """Fetches all devices with their associated IPs grouped together."""
    with sqlite3.connect(DB_FILE) as conn:
        query = """
            SELECT 
                d.mac_address,
                GROUP_CONCAT(di.ip_address, ', ') AS ip_addresses,
                COUNT(di.ip_address) AS ip_count,
                d.hostname,
                d.status,
                d.first_seen,
                d.last_seen
            FROM devices d
            LEFT JOIN device_ips di ON d.mac_address = di.mac_address
            GROUP BY d.mac_address
            ORDER BY d.status ASC, d.last_seen DESC
        """
        return pd.read_sql_query(query, conn)