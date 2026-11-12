"""Unit tests for access_control.classify_policy_drift (pure, no PowerShell)."""

import access_control


def _policy(pid, enabled=True):
    return {"id": pid, "enabled": 1 if enabled else 0, "ip_address": "192.168.1.50", "port": 3389}


def test_applied_when_enabled_and_rule_present():
    states = access_control.classify_policy_drift(
        [_policy(1)], ["NetInv-1", "NetInv-2"]
    )
    assert states == {1: "applied"}


def test_missing_when_enabled_but_rule_absent():
    states = access_control.classify_policy_drift([_policy(3)], ["NetInv-1"])
    assert states == {3: "missing"}


def test_orphaned_when_disabled_but_rule_present():
    states = access_control.classify_policy_drift([_policy(4, enabled=False)], ["NetInv-4"])
    assert states == {4: "orphaned"}


def test_off_when_disabled_and_rule_absent():
    states = access_control.classify_policy_drift([_policy(5, enabled=False)], [])
    assert states == {5: "off"}


def test_mixed_policies_and_empty_managed_rules():
    policies = [_policy(1), _policy(2), _policy(3, enabled=False), _policy(4, enabled=False)]
    states = access_control.classify_policy_drift(policies, ["NetInv-1", "NetInv-3"])
    assert states == {1: "applied", 2: "missing", 3: "orphaned", 4: "off"}


def test_labels_cover_all_states():
    assert set(access_control.DRIFT_LABELS) == {"applied", "missing", "orphaned", "off"}


def test_skips_policies_with_bad_ids():
    states = access_control.classify_policy_drift(
        [{"id": "bad", "enabled": 1}, _policy(7)], []
    )
    assert states == {7: "missing"}
