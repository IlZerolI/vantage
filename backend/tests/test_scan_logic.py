from app.scanners.ports_scan import check_port, COMMON_PORTS


def test_check_port_closed():
    # unlikely to be open
    assert check_port("127.0.0.1", 65530, timeout=0.5) is False


def test_common_ports_list():
    assert len(COMMON_PORTS) > 5
    ports = [p for p, _ in COMMON_PORTS]
    for p in (80, 443, 22, 21, 3389):
        assert p in ports
