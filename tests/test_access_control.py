import access_control


def test_validate_policy_accepts_lan_address():
    ok, message = access_control.validate_policy("192.168.1.50", 8080)
    assert ok
    assert message == ""


def test_validate_policy_rejects_loopback():
    ok, _ = access_control.validate_policy("127.0.0.1", 8080)
    assert not ok


def test_validate_policy_rejects_bad_port():
    ok, _ = access_control.validate_policy("192.168.1.50", 70000)
    assert not ok


def test_build_new_rule_command_for_port():
    command = access_control.build_new_rule_command(
        {"id": 7, "ip_address": "192.168.1.50", "port": 8080}
    )
    assert "New-NetFirewallRule" in command
    assert "-LocalPort 8080" in command
    assert "NetInv-7" in command
    assert "-RemoteAddress '192.168.1.50'" in command


def test_build_new_rule_command_all_ports():
    command = access_control.build_new_rule_command(
        {"id": 8, "ip_address": "192.168.1.51", "port": None}
    )
    assert "-Protocol Any" in command
    assert "-LocalPort" not in command


def test_nan_port_is_treated_as_all_ports():
    command = access_control.build_new_rule_command(
        {"id": 10, "ip_address": "192.168.1.52", "port": float("nan")}
    )
    assert "-Protocol Any" in command
    assert "-LocalPort" not in command


def test_build_remove_rule_command():
    command = access_control.build_remove_rule_command(9)
    assert "Remove-NetFirewallRule" in command
    assert "NetInv-9" in command
