"""Windows Firewall based access control.

Policies are stored in SQLite by db.py; this module only builds and executes
the PowerShell firewall commands. No network access is used.
"""

import ctypes
import ipaddress
import math
import subprocess
from typing import Any, Dict, List, Optional, Tuple

from config import FIREWALL_RULE_GROUP

CREATE_NO_WINDOW = 0x08000000
VALID_DIRECTIONS = {"inbound"}


def is_windows_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def rule_name(policy_id: int) -> str:
    return f"NetInv-{int(policy_id)}"


def _clean_port(port: Any) -> Optional[int]:
    if port is None:
        return None
    try:
        if isinstance(port, float) and math.isnan(port):
            return None
    except (TypeError, ValueError):
        pass
    return int(port)


def validate_policy(ip_address: str, port: Optional[int], direction: str = "inbound") -> Tuple[bool, str]:
    try:
        ip = ipaddress.ip_address(str(ip_address).strip())
    except ValueError:
        return False, "Invalid IP address."
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False, "Loopback, unspecified, and multicast addresses cannot be blocked."
    if direction not in VALID_DIRECTIONS:
        return False, "Only inbound policies are supported."
    port = _clean_port(port)
    if port is not None:
        if not 1 <= port <= 65535:
            return False, "Port must be between 1 and 65535."
    return True, ""


def build_new_rule_command(policy: Dict[str, Any]) -> str:
    policy_id = int(policy["id"])
    ip_address = str(policy["ip_address"]).strip()
    port = _clean_port(policy.get("port"))
    name = rule_name(policy_id)
    common = (
        f"-DisplayName '{name}' -Group '{FIREWALL_RULE_GROUP}' "
        f"-Direction Inbound -Action Block -RemoteAddress '{ip_address}' -Profile Any -Enabled True"
    )
    if port is None:
        return (
            f"Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | "
            f"Remove-NetFirewallRule; New-NetFirewallRule {common} -Protocol Any"
        )
    return (
        f"Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | "
        f"Remove-NetFirewallRule; New-NetFirewallRule {common} -Protocol TCP -LocalPort {int(port)}"
    )


def build_remove_rule_command(policy_id: int) -> str:
    name = rule_name(policy_id)
    return (
        f"Get-NetFirewallRule -DisplayName '{name}' -ErrorAction SilentlyContinue | "
        f"Remove-NetFirewallRule"
    )


def _run_powershell(command: str, timeout: int = 25) -> Tuple[bool, str]:
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except Exception as exc:
        return False, str(exc)
    output = (result.stdout or "") + (result.stderr or "")
    return result.returncode == 0, output.strip()


def apply_policy(policy: Dict[str, Any]) -> Tuple[bool, str]:
    ok, message = validate_policy(
        str(policy.get("ip_address", "")), policy.get("port"), str(policy.get("direction", "inbound"))
    )
    if not ok:
        return False, message
    if not is_windows_admin():
        return False, "The dashboard is not running as Administrator. Restart it elevated to apply firewall rules."
    return _run_powershell(build_new_rule_command(policy))


def remove_policy(policy_id: int) -> Tuple[bool, str]:
    if not is_windows_admin():
        return False, "The dashboard is not running as Administrator. Restart it elevated to change firewall rules."
    return _run_powershell(build_remove_rule_command(policy_id))


def list_managed_rules() -> List[str]:
    ok, output = _run_powershell(
        f"Get-NetFirewallRule -Group '{FIREWALL_RULE_GROUP}' -ErrorAction SilentlyContinue | "
        "Select-Object -ExpandProperty DisplayName"
    )
    if not ok or not output:
        return []
    return [line.strip() for line in output.splitlines() if line.strip()]


# Human-readable labels for classify_policy_drift() results.
DRIFT_LABELS = {
    "applied": "✅ Applied",
    "missing": "⚠️ Missing",
    "orphaned": "🧟 Orphaned rule",
    "off": "➖ Disabled",
}


def classify_policy_drift(
    policies: List[Dict[str, Any]], managed_rules: List[str]
) -> Dict[int, str]:
    """
    Pure function comparing desired policy state with the actual firewall rules.
    Returns {policy_id: state} where state is one of:
      "applied"   enabled and the rule is present
      "missing"   enabled but the rule is absent
      "orphaned"  disabled but the rule is still present
      "off"       disabled and the rule is absent
    """
    managed = set(managed_rules or [])
    states: Dict[int, str] = {}
    for policy in policies:
        try:
            policy_id = int(policy["id"])
        except (KeyError, TypeError, ValueError):
            continue
        present = rule_name(policy_id) in managed
        enabled = bool(policy.get("enabled"))
        if enabled and present:
            states[policy_id] = "applied"
        elif enabled and not present:
            states[policy_id] = "missing"
        elif not enabled and present:
            states[policy_id] = "orphaned"
        else:
            states[policy_id] = "off"
    return states


def remove_all_managed_rules() -> Tuple[bool, str]:
    if not is_windows_admin():
        return False, "The dashboard is not running as Administrator."
    return _run_powershell(
        f"Get-NetFirewallRule -Group '{FIREWALL_RULE_GROUP}' -ErrorAction SilentlyContinue | "
        "Remove-NetFirewallRule"
    )


def describe_policy(policy: Dict[str, Any]) -> str:
    port = _clean_port(policy.get("port"))
    target = f"port {port}" if port is not None else "all ports"
    return f"Block {policy.get('ip_address')} on {target} (inbound)"
