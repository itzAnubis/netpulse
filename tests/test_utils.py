from utils import normalize_mac


def test_normalize_mac_colon_format():
    assert normalize_mac("00:11:22:AA:BB:CC") == "00-11-22-aa-bb-cc"


def test_normalize_mac_plain_hex():
    assert normalize_mac("001122AABBCC") == "00-11-22-aa-bb-cc"


def test_normalize_mac_dash_format():
    assert normalize_mac("00-11-22-aa-bb-cc") == "00-11-22-aa-bb-cc"


def test_normalize_mac_invalid_passthrough():
    assert normalize_mac("not-a-mac") == "not-a-mac"
