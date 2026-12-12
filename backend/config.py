import os
from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
# NETPULSE_DB lets a portable launcher or a demo run point at another SQLite
# file without touching the real inventory (see scripts/seed_demo_data.py).
DB_FILE = Path(os.environ.get("NETPULSE_DB") or (BASE_DIR / "devices_cache.db")).resolve()
OUI_FILE = BASE_DIR / "data" / "oui.csv.gz"

# Scanner Settings
# Empty on purpose: a fresh install autodetects the machine's own LAN(s)
# (scanner.default_scan_cidrs) and never defaults to public address space.
DEFAULT_CIDRS: list[str] = []
PING_TIMEOUT_MS = 150
PING_CONCURRENCY_LIMIT = 60
NBTSTAT_TIMEOUT_SEC = 1.0
DNS_TIMEOUT_SEC = 0.8

# Local authentication (offline only)
AUTH_SESSION_TIMEOUT_MINUTES = 30
AUTH_SESSION_MAX_HOURS = 12
AUTH_MAX_FAILURES = 5
AUTH_LOCKOUT_MINUTES = 15
AUTH_MIN_PASSWORD_LENGTH = 10

# Live local service/client monitor
SESSION_REFRESH_SECONDS = 5
SERVICE_CLIENT_PERSIST_SECONDS = 30

# Windows Firewall access control
FIREWALL_RULE_GROUP = "NetInv"

# Admin Tools & Diagnostic Ports
COMMON_ADMIN_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB / File Share",
    3389: "RDP (Remote Desktop)",
    8080: "HTTP-Alt / Web Admin",
    8443: "HTTPS-Alt",
    9100: "RAW JetDirect (Printer)",
}
