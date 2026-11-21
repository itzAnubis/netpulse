import scanner
import remote_actions


def test_magic_packet_is_102_bytes_of_ff_then_mac_x16():
    packet = scanner.build_magic_packet("AA:BB:CC:DD:EE:FF")
    assert packet is not None
    assert len(packet) == 102
    assert packet[:6] == b"\xff" * 6
    assert packet[6:] == bytes.fromhex("aabbccddeeff") * 16


def test_magic_packet_accepts_dash_and_lowercase():
    assert scanner.build_magic_packet("d0-67-e5-23-55-9a") == scanner.build_magic_packet("D0:67:E5:23:55:9A")


def test_magic_packet_rejects_invalid_mac():
    assert scanner.build_magic_packet("nope") is None
    assert scanner.build_magic_packet("") is None


def test_directed_broadcast_uses_the_real_local_prefix(monkeypatch):
    # A /16 lab NIC must produce 1.55.255.255, not the old hardcoded /24 guess.
    monkeypatch.setattr(
        scanner,
        "get_local_ipv4_subnets",
        lambda refresh=False: [("1.55.2.89", 16, "1.55.255.255")],
    )
    assert remote_actions._directed_broadcast_ip("1.55.2.7") == "1.55.255.255"


def test_directed_broadcast_falls_back_to_24_for_foreign_subnet(monkeypatch):
    monkeypatch.setattr(
        scanner,
        "get_local_ipv4_subnets",
        lambda refresh=False: [("192.168.1.100", 24, "192.168.1.255")],
    )
    assert remote_actions._directed_broadcast_ip("10.20.30.40") == "10.20.30.255"


def test_directed_broadcast_ignores_garbage(monkeypatch):
    monkeypatch.setattr(scanner, "get_local_ipv4_subnets", lambda refresh=False: [])
    assert remote_actions._directed_broadcast_ip("") is None
    assert remote_actions._directed_broadcast_ip("not-an-ip") is None


def test_send_wol_for_member_hits_every_broadcast_and_every_port(monkeypatch):
    calls = []
    monkeypatch.setattr(
        scanner,
        "get_local_ipv4_broadcasts",
        lambda refresh=False: ["255.255.255.255", "1.55.255.255"],
    )
    monkeypatch.setattr(
        scanner,
        "get_local_ipv4_subnets",
        lambda refresh=False: [("1.55.2.89", 16, "1.55.255.255")],
    )
    monkeypatch.setattr(
        scanner,
        "send_wake_on_lan",
        lambda mac, broadcast_ip="255.255.255.255", port=9: calls.append((mac, broadcast_ip, port)) or True,
    )

    result = remote_actions.send_wol_for_member(
        "6c-3c-8c-54-26-6a", current_ip="1.55.2.7", wol_port=9, wol_ports=[7, 9]
    )

    assert result["ok"] is True
    assert result["ports"] == [7, 9]
    assert ("255.255.255.255", 7) in [(b, p) for _, b, p in calls]
    assert ("1.55.255.255", 9) in [(b, p) for _, b, p in calls]
    # directed broadcast from the member IP is de-duplicated, not repeated
    assert [b for _, b, _ in calls].count("1.55.255.255") == 2  # once per port


def test_send_wol_for_member_reports_failure_instead_of_raising(monkeypatch):
    monkeypatch.setattr(scanner, "get_local_ipv4_broadcasts", lambda refresh=False: ["255.255.255.255"])
    monkeypatch.setattr(scanner, "get_local_ipv4_subnets", lambda refresh=False: [])
    monkeypatch.setattr(
        scanner,
        "send_wake_on_lan",
        lambda mac, broadcast_ip="255.255.255.255", port=9: False,
    )

    result = remote_actions.send_wol_for_member("aa-bb-cc-dd-ee-ff", current_ip="", wol_ports=[9])

    assert result["ok"] is False
    assert result["broadcasts"] == []
    assert result["attempted"] == ["255.255.255.255"]


def test_send_wol_for_member_works_without_a_current_ip(monkeypatch):
    monkeypatch.setattr(
        scanner,
        "get_local_ipv4_broadcasts",
        lambda refresh=False: ["255.255.255.255", "192.168.1.255"],
    )
    monkeypatch.setattr(scanner, "get_local_ipv4_subnets", lambda refresh=False: [])
    monkeypatch.setattr(
        scanner,
        "send_wake_on_lan",
        lambda mac, broadcast_ip="255.255.255.255", port=9: True,
    )

    result = remote_actions.send_wol_for_member("aa-bb-cc-dd-ee-ff", current_ip="", wol_port=9)

    assert result["ok"] is True
    assert set(result["broadcasts"]) == {"255.255.255.255", "192.168.1.255"}


def test_send_wake_on_lan_bursts_and_reports_bad_mac(monkeypatch):
    sent = []

    class FakeSocket:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def setsockopt(self, *args):
            pass

        def bind(self, *args):
            pass

        def sendto(self, packet, target):
            sent.append((packet, target))

    monkeypatch.setattr(scanner.socket, "socket", FakeSocket)
    assert scanner.send_wake_on_lan("aa-bb-cc-dd-ee-ff", "192.168.1.255", 9, repeats=3) is True
    assert len(sent) == 3
    assert all(target == ("192.168.1.255", 9) for _, target in sent)
    assert all(len(packet) == 102 for packet, _ in sent)
    assert scanner.send_wake_on_lan("bad-mac") is False


def test_send_wake_on_lan_returns_false_when_send_fails(monkeypatch):
    class FailingSocket:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def setsockopt(self, *args):
            pass

        def bind(self, *args):
            pass

        def sendto(self, packet, target):
            raise OSError("network unreachable")

    monkeypatch.setattr(scanner.socket, "socket", FailingSocket)
    assert scanner.send_wake_on_lan("aa-bb-cc-dd-ee-ff", "255.255.255.255", 9) is False
