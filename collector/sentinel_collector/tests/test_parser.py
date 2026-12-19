
from sentinel_collector.parser import parse_log


def test_failed_ssh_login():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL sshd[1234]: "
        "Failed password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    result = parse_log(log_line)

    assert result is not None
    assert result["event_type"] == "ssh_failed_login"
    assert result["username"] == "admin"
    assert result["source_ip"] == "192.168.1.100"
    assert result["hostname"] == "LaptopDELL"
    assert result["severity"] == "high"


def test_failed_ssh_login_invalid_user():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL sshd[1234]: "
        "Failed password for invalid user hacker "
        "from 192.168.1.200 port 54321 ssh2"
    )

    result = parse_log(log_line)

    assert result is not None
    assert result["event_type"] == "ssh_failed_login"
    assert result["username"] == "hacker"
    assert result["source_ip"] == "192.168.1.200"


def test_successful_ssh_password_login():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL sshd[1234]: "
        "Accepted password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    result = parse_log(log_line)

    assert result is not None
    assert result["event_type"] == "ssh_successful_login"
    assert result["username"] == "admin"
    assert result["source_ip"] == "192.168.1.100"
    assert result["hostname"] == "LaptopDELL"
    assert result["severity"] == "medium"


def test_successful_ssh_publickey_login():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL sshd[1234]: "
        "Accepted publickey for admin from 192.168.1.150 "
        "port 54321 ssh2"
    )

    result = parse_log(log_line)

    assert result is not None
    assert result["event_type"] == "ssh_successful_login"
    assert result["username"] == "admin"
    assert result["source_ip"] == "192.168.1.150"


def test_unrelated_log_returns_none():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL systemd[1]: Started system service."
    )

    result = parse_log(log_line)

    assert result is None


def test_invalid_source_ip_returns_none():
    log_line = (
        "2026-12-19T14:10:21.123456+01:00 "
        "LaptopDELL sshd[1234]: "
        "Failed password for admin from invalid-ip "
        "port 54321 ssh2"
    )

    result = parse_log(log_line)

    assert result is None
