from pathlib import Path

# Base Paths
BASE_DIR = Path(__file__).resolve().parent
DB_FILE = BASE_DIR / "devices_cache.db"

# Scanner Settings
DEFAULT_CIDR = "1.55.2.0/24"
PING_TIMEOUT_MS = 120
NBTSTAT_TIMEOUT_SEC = 1.2
DNS_TIMEOUT_SEC = 0.8