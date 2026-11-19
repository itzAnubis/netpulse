"""Small shared helpers used across the app."""


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to lowercase dash-separated form."""
    clean = "".join(c for c in str(mac) if c.isalnum()).lower()
    if len(clean) == 12:
        return "-".join(clean[i : i + 2] for i in range(0, 12, 2))
    return str(mac).strip().lower().replace(":", "-")
