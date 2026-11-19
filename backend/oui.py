import csv
import gzip
import re
import sqlite3
from config import DB_FILE, OUI_FILE

# Comprehensive local offline dictionary for common enterprise and network hardware
OFFLINE_OUI = {
    # Dell Workstations & Servers
    "001422": "Dell Inc.",
    "0023AE": "Dell Inc.",
    "180373": "Dell Inc.",
    "1866DA": "Dell Inc.",
    "3417EB": "Dell Inc.",
    "484D7E": "Dell Inc.",
    "54BF64": "Dell Inc.",
    "6C3C8C": "Dell Inc.",
    "7427EA": "Dell Inc.",
    "74867A": "Dell Inc.",
    "7845C4": "Dell Inc.",
    "8CDCD4": "Dell Inc.",
    "901B0E": "Dell Inc.",
    "90B11C": "Dell Inc.",
    "989096": "Dell Inc.",
    "A08CFD": "Dell Inc.",
    "A0D3C1": "Dell Inc.",
    "B82A72": "Dell Inc.",
    "D067E5": "Dell Inc.",
    "D4BED9": "Dell Inc.",
    "DC4A3E": "Dell Inc.",
    "E41F13": "Dell Inc.",
    "E8CF83": "Dell Inc.",
    "EC086B": "Dell Inc.",
    "F8DB88": "Dell Inc.",
    "D481D7": "Dell Inc.",
    "001E4F": "Dell Inc.",
    "002170": "Dell Inc.",
    "002219": "Dell Inc.",
    "0024E8": "Dell Inc.",
    "0026B9": "Dell Inc.",

    # HP / Hewlett Packard Computers & Printers
    "001871": "HP Inc.",
    "001E0B": "HP Inc.",
    "00215A": "HP Inc.",
    "0025B3": "HP Inc.",
    "18C501": "HP Inc. / Gongjin",
    "2C4138": "HP Inc.",
    "2C44FD": "HP Inc.",
    "308D99": "HP Inc.",
    "3CD92B": "HP Inc.",
    "3C5282": "HP Inc.",
    "5065F3": "HP Inc.",
    "643150": "HP Inc.",
    "705A0F": "HP Inc.",
    "9457A5": "HP Inc.",
    "9CB654": "HP Inc.",
    "98EECB": "HP Inc.",
    "B499BA": "HP Inc.",
    "C4346B": "HP Inc.",
    "D8D385": "HP Inc.",
    "FC9FFD": "HP Inc.",

    # Lenovo & ThinkPad
    "001F16": "Lenovo",
    "0021CC": "Lenovo",
    "005907": "Lenovo",
    "482AE3": "Lenovo",
    "54EE75": "Lenovo",
    "70723C": "Lenovo",
    "8CE748": "Lenovo",
    "E86A64": "Lenovo",
    "F0D5BF": "Lenovo",

    # Cisco Switches & Routers
    "00000C": "Cisco Systems",
    "000142": "Cisco Systems",
    "000143": "Cisco Systems",
    "001BD4": "Cisco Systems",
    "002497": "Cisco Systems",
    "00260B": "Cisco Systems",
    "1CE85D": "Cisco Systems",
    "708105": "Cisco Systems",
    "F8A5C5": "Cisco Systems",
    "C47295": "Cisco Systems",
    "E4AA5D": "Cisco Systems",

    # Ubiquiti Networks (UniFi APs, Switches, Gateways)
    "002722": "Ubiquiti Networks",
    "24A43C": "Ubiquiti Networks",
    "68D79A": "Ubiquiti Networks",
    "7483C2": "Ubiquiti Networks",
    "802AA8": "Ubiquiti Networks",
    "B4FBE4": "Ubiquiti Networks",
    "DC9FDB": "Ubiquiti Networks",
    "E063DA": "Ubiquiti Networks",
    "F09FC2": "Ubiquiti Networks",

    # Ricoh Printers & Copiers
    "000074": "Ricoh Company Ltd.",
    "001A64": "Ricoh Company Ltd.",
    "001E0A": "Ricoh Company Ltd.",
    "002673": "Ricoh Company Ltd.",

    # Canon / Xerox / Brother (Office Printers)
    "000085": "Canon Inc.",
    "001E8F": "Canon Inc.",
    "0000AA": "Xerox Corporation",
    "0000F0": "Samsung Electronics",
    "001BA9": "Brother Industries",
    "008077": "Brother Industries",
    "30055C": "Brother Industries",

    # Realtek & Intel NICs
    "00E04C": "Realtek Semiconductor",
    "525400": "QEMU / Virtual NIC",
    "001B21": "Intel Corporate",
    "001E67": "Intel Corporate",
    "00216A": "Intel Corporate",
    "0026C6": "Intel Corporate",
    "3CFDFE": "Intel Corporate",
    "8086F2": "Intel Corporate",
    "A0369F": "Intel Corporate",
    "ECF4BB": "Intel Corporate",

    # Apple (Mac, iPhone, iPad)
    "000393": "Apple Inc.",
    "000A95": "Apple Inc.",
    "0010FA": "Apple Inc.",
    "001CB3": "Apple Inc.",
    "F01898": "Apple Inc.",
    "ACBC32": "Apple Inc.",
    "F45C89": "Apple Inc.",
    "BC926B": "Apple Inc.",
    "A483E7": "Apple Inc.",

    # TP-Link / D-Link / Netgear
    "50C7BF": "TP-Link Technologies",
    "704F57": "TP-Link Technologies",
    "E848B8": "TP-Link Technologies",
    "54AF97": "TP-Link Technologies",
    "C006C3": "TP-Link Technologies",
    "003192": "TP-Link Technologies",
    "00055D": "D-Link Systems",
    "000D88": "D-Link Systems",
    "00095B": "Netgear Inc.",
    "00146C": "Netgear Inc.",
    "00184D": "Netgear Inc.",

    # MikroTik (Routers & Switches)
    "488F5A": "MikroTik",
    "64D154": "MikroTik",
    "789A18": "MikroTik",
    "B869F4": "MikroTik",
    "CC2DE0": "MikroTik",
    "D4CA6D": "MikroTik",
    "E48D8C": "MikroTik",

    # Synology & QNAP (NAS Storage)
    "001132": "Synology Inc.",
    "9009D0": "Synology Inc.",
    "00089B": "QNAP Systems",
    "245EBE": "QNAP Systems",

    # CCTV Cameras & DVRs (Hikvision, Dahua, Axis)
    "38AF29": "Hikvision Digital Tech",
    "4419B6": "Hikvision Digital Tech",
    "A41437": "Hikvision Digital Tech",
    "BC5451": "Hikvision Digital Tech",
    "48EA63": "Dahua Technology",
    "3C15FB": "Dahua Technology",
    "00408C": "Axis Communications",

    # Virtualization & Cloud
    "000569": "VMware Inc.",
    "000C29": "VMware Inc.",
    "005056": "VMware Inc.",
    "080027": "Oracle VirtualBox",
    "00155D": "Microsoft Hyper-V",

    # MSI & Asus Motherboards
    "D43D7E": "Micro-Star INT'L (MSI)",
    "04D4C4": "ASUSTeK Computer",
    "107B44": "ASUSTeK Computer",
    "2C4D54": "ASUSTeK Computer",
}


def load_oui_csv() -> int:
    """
    Loads the bundled IEEE OUI CSV (gzip) into the local oui_cache table.
    Runs entirely offline; returns the number of prefixes inserted.
    """
    if not OUI_FILE.exists():
        return 0

    try:
        stat = OUI_FILE.stat()
        fingerprint = f"{stat.st_size}:{int(stat.st_mtime)}"
        from contextlib import closing
        with closing(sqlite3.connect(DB_FILE, timeout=10)) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "CREATE TABLE IF NOT EXISTS oui_meta (key TEXT PRIMARY KEY, value TEXT)"
            )
            cursor.execute("SELECT COUNT(*) FROM oui_cache")
            existing = cursor.fetchone()[0]
            cursor.execute("SELECT value FROM oui_meta WHERE key = 'source_fingerprint'")
            row = cursor.fetchone()
            if existing >= 1000 and row and row[0] == fingerprint:
                return 0

            if existing:
                # Old/partial cache (e.g. from a previous online lookup or older CSV).
                cursor.execute("DELETE FROM oui_cache")

            inserted = 0
            with gzip.open(OUI_FILE, "rt", encoding="utf-8-sig", errors="ignore", newline="") as handle:
                reader = csv.DictReader(handle)
                for row in reader:
                    prefix = (row.get("Assignment") or "").strip().upper()
                    vendor = (row.get("Organization Name") or "").strip()
                    if len(prefix) != 6 or not vendor:
                        continue
                    if not all(c in "0123456789ABCDEF" for c in prefix):
                        continue
                    cursor.execute(
                        "INSERT OR IGNORE INTO oui_cache (mac_prefix, vendor) VALUES (?, ?)",
                        (prefix, vendor),
                    )
                    inserted += 1
            cursor.execute(
                "INSERT INTO oui_meta (key, value) VALUES ('source_fingerprint', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (fingerprint,),
            )
            conn.commit()
            return inserted
    except Exception:
        return 0


def _get_clean_prefix(mac: str) -> str:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac).upper()
    return cleaned[:6] if len(cleaned) >= 6 else ""


def is_locally_administered(mac: str) -> bool:
    """Checks if the second least significant bit of the first octet is 1 (private/randomized MAC)."""
    prefix = _get_clean_prefix(mac)
    if len(prefix) >= 2:
        try:
            first_byte = int(prefix[:2], 16)
            return bool(first_byte & 2)
        except Exception:
            return False
    return False


from functools import lru_cache


@lru_cache(maxsize=4096)
def _lookup_oui_cache(prefix: str, db_path: str) -> str:
    from contextlib import closing

    try:
        with closing(sqlite3.connect(db_path, timeout=10)) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT vendor FROM oui_cache WHERE mac_prefix = ?", (prefix,))
            row = cursor.fetchone()
            if row and row[0]:
                return str(row[0])
    except Exception:
        pass
    return ""


def lookup_vendor(mac: str) -> str:
    prefix = _get_clean_prefix(mac)
    if not prefix:
        return "Unknown"

    if is_locally_administered(mac):
        return "Private / Random MAC"

    # 1. Instant check from local offline enterprise dictionary
    if prefix in OFFLINE_OUI:
        return OFFLINE_OUI[prefix]

    # 2. Check the bundled/offline SQLite OUI cache (memoized per DB path)
    cached = _lookup_oui_cache(prefix, str(DB_FILE))
    if cached:
        return cached

    return "Generic Device"
