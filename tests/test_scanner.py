from scanner import parse_and_validate_subnets


def test_single_ip_becomes_32():
    nets, errors = parse_and_validate_subnets(["192.168.1.10"])
    assert errors == []
    assert str(nets[0]) == "192.168.1.10/32"


def test_valid_private_subnet():
    nets, errors = parse_and_validate_subnets(["192.168.1.0/24"])
    assert errors == []
    assert nets[0].num_addresses == 256


def test_invalid_subnet_reports_error():
    nets, errors = parse_and_validate_subnets(["not-a-subnet"])
    assert nets == []
    assert len(errors) == 1


def test_subnet_larger_than_limit_is_rejected():
    nets, errors = parse_and_validate_subnets(["10.0.0.0/19"])  # 8192 addresses
    assert nets == []
    assert "too large" in errors[0]


def test_empty_input_is_ignored():
    nets, errors = parse_and_validate_subnets(["", "   "])
    assert nets == []
    assert errors == []
