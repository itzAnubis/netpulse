"""Seed a throwaway SQLite database with realistic demo data.

Used for UI review and README screenshots; never point this at a real
inventory. The generated MAC/IP pairs are fictional and follow the real
vendor OUIs so the dashboard renders believable vendors.

Usage:
    python scripts/seed_demo_data.py [db_path]

Default target: ./demo.db (gitignored). Then run:
    python -m uvicorn api:app --host 127.0.0.1 --port 8010
"""

import sqlite3
import sys
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))

# (hostname, vendor, custom_name, status, ip, mac, tags, confirmed)
DEVICES = [
    ("RT-AX58U", "ASUSTek COMPUTER INC.", "Router - Core Gateway", "Online", "172.16.20.2", "2c-56-dc-0a-11-02", "infra,core", 1),
    ("SW-CORE-24", "Cisco Systems", "Core Switch", "Online", "172.16.20.3", "00-1a-a1-3c-22-10", "infra,core", 1),
    ("SRV-DC01", "Dell Inc.", "Domain Controller", "Online", "172.16.20.5", "00-1c-42-8d-01-05", "infra,server", 1),
    ("SRV-FILE01", "Dell Inc.", "File Server", "Online", "172.16.20.6", "00-1c-42-8d-01-06", "infra,server", 1),
    ("NAS-DS920", "Synology", "Synology NAS - Backups", "Online", "172.16.20.8", "00-11-32-aa-08-10", "infra,storage", 1),
    ("LAB-PC-01", "Dell Inc.", "Lab A PC 01", "Online", "172.16.20.10", "00-1c-42-91-10-01", "lab", 1),
    ("LAB-PC-02", "Dell Inc.", "Lab A PC 02", "Online", "172.16.20.11", "00-1c-42-91-10-02", "lab", 1),
    ("LAB-PC-03", "HP Inc.", "Lab A PC 03", "Online", "172.16.20.12", "3c-d9-2b-71-10-03", "lab", 1),
    ("LAB-PC-04", "HP Inc.", "Lab A PC 04", "Offline", "172.16.20.13", "3c-d9-2b-71-10-04", "lab", 1),
    ("LAB-PC-05", "Lenovo", "Lab A PC 05", "Online", "172.16.20.14", "54-e1-ad-4c-10-05", "lab", 1),
    ("LAB-PC-06", "Lenovo", "Lab A PC 06", "Online", "172.16.20.15", "54-e1-ad-4c-10-06", "lab", 1),
    ("EXAM-PC-01", "Dell Inc.", "Exam Room B PC 01", "Online", "172.16.20.16", "00-1c-42-91-20-01", "exam", 1),
    ("EXAM-PC-02", "Dell Inc.", "Exam Room B PC 02", "Online", "172.16.20.17", "00-1c-42-91-20-02", "exam", 1),
    ("EXAM-PC-03", "HP Inc.", "Exam Room B PC 03", "Offline", "172.16.20.18", "3c-d9-2b-71-20-03", "exam", 1),
    ("RECEPTION-PC", "HP Inc.", "Reception PC", "Online", "172.16.20.20", "3c-d9-2b-71-30-01", "office", 1),
    ("OFFICE-PC-01", "Lenovo", "Office PC 01", "Online", "172.16.20.21", "54-e1-ad-4c-30-01", "office", 1),
    ("OFFICE-PC-02", "Lenovo", "Office PC 02", "Offline", "172.16.20.22", "54-e1-ad-4c-30-02", "office", 1),
    ("PRINTER-HP-M428", "HP Inc.", "Finance Printer", "Online", "172.16.20.24", "44-d2-44-51-40-01", "printer,office", 1),
    ("EPSON-L3150", "Seiko Epson", "Reception Printer", "Online", "172.16.20.25", "2c-9e-fc-62-40-02", "printer,office", 1),
    ("CAM-ENTRANCE-01", "Hikvision", "Entrance Camera", "Online", "172.16.20.26", "44-19-b6-73-50-01", "infra,cctv", 1),
    ("CAM-CORRIDOR-02", "Hikvision", "Corridor Camera", "Online", "172.16.20.27", "44-19-b6-73-50-02", "infra,cctv", 1),
    ("AP-LOBBY", "Ubiquiti Networks", "Lobby Access Point", "Online", "172.16.20.30", "24-5a-4c-84-60-01", "infra,wifi", 1),
    ("AP-LAB", "Ubiquiti Networks", "Lab Access Point", "Online", "172.16.20.31", "24-5a-4c-84-60-02", "infra,wifi", 1),
    ("ADMIN-LAPTOP", "Lenovo", "Admin Laptop", "Online", "172.16.20.40", "54-e1-ad-4c-70-01", "office", 1),
    ("Galaxy-A54", "Samsung Electronics", "", "Online", "172.16.20.41", "8c-77-12-95-80-01", "", 0),
    ("android-a4c1", "Xiaomi Communications", "", "Online", "172.16.20.42", "64-b4-73-a6-90-01", "", 0),
    ("OLD-THINKPAD", "Lenovo", "Spare ThinkPad", "Offline", "172.16.20.50", "54-e1-ad-4c-99-01", "spare", 1),
    ("TEST-PC", "Intel Corporate", "", "Offline", "172.16.20.60", "94-c6-91-b7-a0-01", "", 1),
]

IDENTITIES = {
    "172.16.20.2": ("RT-AX58U", "Router", '["http-admin", "dns"]', "ssdp"),
    "172.16.20.8": ("Synology DS920+", "NAS", '["smb", "http-admin", "afp"]', "mdns"),
    "172.16.20.24": ("HP LaserJet M428", "Printer", '["ipp", "raw-9100"]', "mdns"),
    "172.16.20.25": ("EPSON L3150 Series", "Printer", '["ipp", "raw-9100"]', "ssdp"),
    "172.16.20.26": ("HIKVISION IP Camera", "Camera", '["rtsp", "http-admin"]', "ssdp"),
    "172.16.20.30": ("UniFi AP", "Access Point", '["http-admin", "snmp"]', "snmp"),
    "172.16.20.5": ("SRV-DC01", "Windows Server", '["smb", "dns", "kerberos"]', "rdns"),
    "172.16.20.40": ("ADMIN-LAPTOP", "Workstation", '["smb", "rdp"]', "rdns"),
}

GROUPS = [
    {
        "name": "Lab A - Windows 10",
        "description": "Six workstations used for exam sessions",
        "members": ["172.16.20.10", "172.16.20.11", "172.16.20.12",
                     "172.16.20.13", "172.16.20.14", "172.16.20.15"],
    },
    {
        "name": "Exam Room B",
        "description": "Three PCs in the secondary exam room",
        "members": ["172.16.20.16", "172.16.20.17", "172.16.20.18"],
    },
]


def main() -> None:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "demo.db").resolve()
    if target.exists():
        target.unlink()
    import config
    import db

    config.DB_FILE = str(target)
    db.DB_FILE = config.DB_FILE
    db.init_db()

    now = datetime.now()
    stamp = lambda dt: dt.strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
    ip_to_mac = {ip: mac for (*_, ip, mac, _t, _c) in DEVICES}

    conn = sqlite3.connect(str(target))
    conn.executescript("DELETE FROM devices; DELETE FROM device_ips; DELETE FROM latency_samples;")

    for hostname, vendor, custom_name, status, ip, mac, tags, confirmed in DEVICES:
        seen = now - (timedelta(minutes=2) if status == "Online" else timedelta(hours=6))
        # Newcomers show up in the "new in 24h / 7d" KPI like a real scan would.
        if confirmed == 0:
            first_seen = now - timedelta(hours=3 if "b4-73" in mac else 1)
        elif mac.lower() == "54-e1-ad-4c-70-01":
            first_seen = now - timedelta(days=4)
        else:
            first_seen = now - timedelta(days=21)
        conn.execute(
            "INSERT INTO devices (mac_address, hostname, vendor, custom_name, remote_user,"
            " remote_password, notes, status, first_seen, last_seen, tags, confirmed)"
            " VALUES (?, ?, ?, ?, '', '', '', ?, ?, ?, ?, ?)",
            (mac.lower(), hostname, vendor, custom_name, status,
             stamp(first_seen), stamp(seen), tags, confirmed),
        )
        conn.execute(
            "INSERT INTO device_ips (mac_address, ip_address, last_seen) VALUES (?, ?, ?)",
            (mac.lower(), ip, stamp(seen)),
        )

    # Latency samples for everything that is currently online.
    wired = {"172.16.20.2", "172.16.20.3", "172.16.20.5", "172.16.20.6", "172.16.20.8"}
    wifi = {"172.16.20.41", "172.16.20.42", "172.16.20.40"}
    for hostname, vendor, custom_name, status, ip, mac, tags, confirmed in DEVICES:
        if status != "Online":
            continue
        base = 0.4 if ip in wired else (7.0 if ip in wifi else 2.0)
        rtt = round(base + (hash(ip) % 9) * 0.12, 2)
        conn.execute(
            "INSERT INTO latency_samples (mac_address, ts, ip_address, rtt_median, rtt_min,"
            " rtt_max, jitter, hops, replies) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 4)",
            (mac.lower(), stamp(now - timedelta(seconds=45)), ip, rtt,
             round(rtt * 0.8, 2), round(rtt * 1.35, 2), round(rtt * 0.1 + 0.05, 2),
             1 if ip in wired else 3),
        )

    for ip, (pname, dtype, services, source) in IDENTITIES.items():
        conn.execute(
            "INSERT OR REPLACE INTO device_identity (mac_address, presentation_name,"
            " device_type, services_json, source, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (ip_to_mac[ip].lower(), pname, dtype, services, source, stamp(now)),
        )

    # Demo credentials encrypted with this Windows user's DPAPI, exactly like
    # the dashboard stores them. They only decrypt on the machine that seeded.
    try:
        from crypto import encrypt_secret

        demo_password = encrypt_secret("NetPulse-Lab-2026!")
        if demo_password:
            conn.execute(
                "UPDATE devices SET remote_user = 'netpulse', remote_password = ?,"
                " password_changed_at = ? WHERE mac_address IN (?, ?, ?, ?, ?, ?)",
                (demo_password, stamp(now),
                 "00-1c-42-91-10-01", "00-1c-42-91-10-02", "3c-d9-2b-71-10-03",
                 "54-e1-ad-4c-10-05", "54-e1-ad-4c-10-06", "54-e1-ad-4c-70-01"),
            )
    except Exception:
        pass

    # Cached free-address table so the utilization widgets have real numbers.
    used_ips = {ip for (*_, ip, _m, _t, _c) in DEVICES}
    subnet = "172.16.20.0/24"
    for host in range(1, 255):
        ip = f"172.16.20.{host}"
        if ip in used_ips:
            continue
        conn.execute(
            "INSERT OR REPLACE INTO free_ips (ip_address, subnet, last_checked) VALUES (?, ?, ?)",
            (ip, subnet, stamp(now - timedelta(minutes=2))),
        )

    for idx, group in enumerate(GROUPS, start=1):
        cur = conn.execute(
            "INSERT INTO device_groups (name, description, color, default_browser,"
            " default_url_mode, default_protocol, default_target_ip, default_target_port,"
            " default_path, created_at, updated_at) VALUES (?, ?, 'cyan', 'chrome',"
            " 'structured', 'http', '172.16.20.5', 8080, '/exam', ?, ?)",
            (group["name"], group["description"], stamp(now - timedelta(days=9)), stamp(now)),
        )
        for ip in group["members"]:
            conn.execute(
                "INSERT INTO device_group_members (group_id, mac_address, added_at) VALUES (?, ?, ?)",
                (cur.lastrowid, ip_to_mac[ip].lower(), stamp(now - timedelta(days=9))),
            )

    alerts = [
        ("quarantine:64-b4-73-a6-90-01", "critical", "quarantine",
         "Rogue device detected (Dry-Run)", "Unconfirmed MAC on 172.16.20.42 flagged for quarantine (dry-run).",
         "64-b4-73-a6-90-01", "172.16.20.42", 25),
        ("device_new:8c-77-12-95-80-01", "warning", "device_new",
         "New device joined the network", "Samsung Electronics device appeared at 172.16.20.41.",
         "8c-77-12-95-80-01", "172.16.20.41", 70),
        ("port_drift:172.16.20.6", "warning", "port_drift",
         "Port baseline drift on SRV-FILE01", "TCP 445 and 3389 are open but missing from the stored baseline.",
         "00-1c-42-8d-01-06", "172.16.20.6", 150),
        ("backup:auto", "info", "backup",
         "Database backup completed", "VACUUM INTO backup written to backups/ (1.2 MB).",
         "", "", 320),
    ]
    for key, severity, category, title, message, mac, ip, minutes_ago in alerts:
        ts = stamp(now - timedelta(minutes=minutes_ago))
        conn.execute(
            "INSERT INTO alerts (dedupe_key, severity, category, title, message, mac_address,"
            " ip_address, created_at, last_seen, acknowledged) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (key, severity, category, title, message, mac, ip, ts, ts),
        )

    events = [
        (2, "INFO", "scan", "Inventory scan finished: 20 online, 8 offline (28 hosts)"),
        (4, "INFO", "device_online", "LAB-PC-06 came online at 172.16.20.15"),
        (6, "WARNING", "quarantine", "[DRY-RUN] Would quarantine 64-b4-73-a6-90-01 (172.16.20.42)"),
        (7, "INFO", "auth", "User 'admin' signed in"),
        (9, "INFO", "port_scan", "Port audit on 172.16.20.6: 4 open of 12 probed"),
        (12, "INFO", "device_new", "New device 172.16.20.41"),
        (15, "WARNING", "device_offline", "OFFICE-PC-02 went offline"),
        (22, "INFO", "scan", "Latency sweep finished: 20 hosts, median RTT 2.1 ms"),
        (35, "INFO", "backup", "Database backup completed"),
        (48, "INFO", "auth", "User 'viewer' signed in"),
        (60, "INFO", "scan", "Inventory scan finished: 19 online, 9 offline (28 hosts)"),
        (95, "WARNING", "device_offline", "EXAM-PC-03 went offline"),
    ]
    for minutes_ago, level, category, message in events:
        conn.execute(
            "INSERT INTO events (ts, level, category, message) VALUES (?, ?, ?, ?)",
            (stamp(now - timedelta(minutes=minutes_ago)), level, category, message),
        )

    conn.execute(
        "INSERT INTO access_policies (mac_address, ip_address, port, direction, enabled,"
        " rule_name, note, created_at, updated_at) VALUES (?, ?, NULL, 'inbound', 1, ?, ?, ?, ?)",
        ("64-b4-73-a6-90-01", "172.16.20.42", "NetInv-1", "Rogue device quarantine (dry-run)",
         stamp(now - timedelta(minutes=25)), stamp(now - timedelta(minutes=25))),
    )
    conn.execute(
        "INSERT INTO access_policies (mac_address, ip_address, port, direction, enabled,"
        " rule_name, note, created_at, updated_at) VALUES (?, ?, ?, 'inbound', 0, ?, ?, ?, ?)",
        ("8c-77-12-95-80-01", "172.16.20.41", 445, "NetInv-2", "Guest phone - block SMB (disabled)",
         stamp(now - timedelta(hours=3)), stamp(now - timedelta(hours=3))),
    )

    base = stamp(now - timedelta(days=2))
    for key, value in {
        "ui_language": "en",
        "default_cidrs": "172.16.20.0/24",
        "auto_scan_minutes": "0",
        "auto_latency_minutes": "0",
        "auto_conflict_minutes": "0",
        "notify_new_devices": "on",
        "quarantine_dry_run": "on",
        "wol_port": "9",
    }.items():
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )

    # First-run bypass is intentional: credentials are created by the UI.
    conn.execute("DELETE FROM users")
    conn.commit()
    conn.close()

    print(f"Seeded {len(DEVICES)} devices into {target}")
    print("Start the dashboard against this database:")
    print(f'    set NETPULSE_DB={target}')
    print("    python -m uvicorn api:app --host 127.0.0.1 --port 8010")
    print("Then open http://127.0.0.1:8010/login and create the admin account.")


if __name__ == "__main__":
    main()
