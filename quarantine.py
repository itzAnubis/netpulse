"""Rogue-device quarantine policy engine (Tier 2.2).

Defaults to dry-run mode (`quarantine_dry_run = 'on'`) so a first run cannot
lock out legitimate devices. Enforces a hard allowlist for the dashboard host
and local gateway addresses.
"""

import socket
from typing import Any, Dict, List, Optional, Set, Tuple

import access_control
import alerts
import db
from utils import normalize_mac


def get_protected_ips() -> Set[str]:
    """Return local host IPs and common gateway IPs that must never be quarantined."""
    protected: Set[str] = {"127.0.0.1", "0.0.0.0"}
    try:
        hostname = socket.gethostname()
        _, _, ips = socket.gethostbyname_ex(hostname)
        for ip in ips:
            protected.add(ip)
            parts = ip.split(".")
            if len(parts) == 4:
                protected.add(f"{parts[0]}.{parts[1]}.{parts[2]}.1")
    except OSError:
        pass
    return protected


def _parse_allowlist(raw: str) -> List[str]:
    return [t.strip().lower() for t in (raw or "").split(",") if t.strip()]


def _set_device_tag_state(mac: str, add_tag: str = "", remove_tags: Tuple[str, ...] = ()) -> None:
    detail = db.get_device_detail(mac)
    if not detail:
        return
    dev = detail["device"]
    existing = [
        t.strip() for t in str(dev.get("tags") or "").split(",") if t.strip()
    ]
    cleaned = [t for t in existing if t.lower() not in {r.lower() for r in remove_tags}]
    if add_tag and add_tag.lower() not in {t.lower() for t in cleaned}:
        cleaned.append(add_tag)
    db.update_device_tags(mac, ", ".join(cleaned))


def quarantine_device(mac: str, ip: str, dry_run: Optional[bool] = None) -> Dict[str, Any]:
    clean_mac = normalize_mac(mac)
    target_ip = (ip or "").strip()
    if target_ip in get_protected_ips():
        return {"ok": False, "skipped": True, "reason": "Protected host/gateway IP"}

    if dry_run is None:
        dry_run = db.get_setting("quarantine_dry_run", "on") == "on"

    if dry_run:
        _set_device_tag_state(clean_mac, add_tag="quarantined-dryrun")
        db.log_event(
            "WARNING",
            "quarantine",
            f"[DRY-RUN] Would quarantine {clean_mac} ({target_ip})",
            mac_address=clean_mac,
            ip_address=target_ip,
        )
        alerts.raise_alert(
            dedupe_key=f"quarantine:{clean_mac}",
            severity="critical",
            category="quarantine",
            title=f"Rogue device detected (Dry-Run): {target_ip}",
            message=f"Unconfirmed MAC {clean_mac} on {target_ip} flagged for quarantine (dry-run).",
            mac_address=clean_mac,
            ip_address=target_ip,
        )
        return {"ok": True, "dry_run": True, "mac": clean_mac, "ip": target_ip}

    ok, msg = access_control.validate_policy(target_ip, None, "inbound")
    if not ok:
        return {"ok": False, "reason": msg}

    pid = db.create_access_policy(
        mac_address=clean_mac,
        ip_address=target_ip,
        port=None,
        direction="inbound",
        note="Auto-quarantine (rogue device)",
    )
    pol = db.get_access_policy(pid)
    applied = False
    apply_msg = ""
    if pol:
        applied, apply_msg = access_control.apply_policy(pol)
        db.set_access_policy_result(
            pid,
            access_control.rule_name(pid) if applied else "",
            "" if applied else apply_msg,
        )

    _set_device_tag_state(clean_mac, add_tag="quarantined", remove_tags=("quarantined-dryrun",))
    db.log_event(
        "WARNING",
        "quarantine",
        f"Quarantined {clean_mac} ({target_ip}), policy #{pid}, applied={applied}",
        mac_address=clean_mac,
        ip_address=target_ip,
    )
    alerts.raise_alert(
        dedupe_key=f"quarantine:{clean_mac}",
        severity="critical",
        category="quarantine",
        title=f"Rogue device quarantined: {target_ip}",
        message=f"Blocked {clean_mac} ({target_ip}) via policy #{pid}.",
        mac_address=clean_mac,
        ip_address=target_ip,
    )
    return {"ok": True, "dry_run": False, "policy_id": pid, "applied": applied, "message": apply_msg}


def evaluate_new_devices(new_devices: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
    if db.get_setting("quarantine_enabled", "off") != "on":
        return []
    if not new_devices:
        return []

    protected = get_protected_ips()
    vendor_allow = _parse_allowlist(db.get_setting("quarantine_vendor_allowlist", ""))
    dry_run = db.get_setting("quarantine_dry_run", "on") == "on"

    actions: List[Dict[str, Any]] = []
    for mac, ip in new_devices:
        clean_mac = normalize_mac(mac)
        if not clean_mac or not ip or ip in protected:
            continue
        detail = db.get_device_detail(clean_mac)
        if not detail:
            continue
        dev = detail["device"]
        if int(dev.get("confirmed") or 0) == 1:
            continue
        tags = {t.strip().lower() for t in str(dev.get("tags") or "").split(",") if t.strip()}
        if "trusted" in tags or "gateway" in tags:
            continue
        vendor = str(dev.get("vendor") or "").lower()
        if any(allow in vendor for allow in vendor_allow):
            continue

        actions.append(quarantine_device(clean_mac, ip, dry_run=dry_run))
    return actions


def approve_device(mac: str) -> Dict[str, Any]:
    clean_mac = normalize_mac(mac)
    db.confirm_device(clean_mac)
    _set_device_tag_state(
        clean_mac,
        add_tag="trusted",
        remove_tags=("quarantined", "quarantined-dryrun"),
    )

    # Remove any quarantine firewall policies for this MAC
    policies = db.list_access_policies()
    removed_policies = 0
    if not policies.empty:
        for _, pol in policies.iterrows():
            if normalize_mac(str(pol.get("mac_address") or "")) == clean_mac and "quarantine" in str(pol.get("note") or "").lower():
                pid = int(pol["id"])
                if access_control.is_windows_admin():
                    access_control.remove_policy(pid)
                db.delete_access_policy(pid)
                removed_policies += 1

    db.log_event(
        "INFO",
        "quarantine",
        f"Approved and trusted {clean_mac} (removed {removed_policies} quarantine policies)",
        mac_address=clean_mac,
    )
    return {"ok": True, "mac": clean_mac, "removed_policies": removed_policies}
