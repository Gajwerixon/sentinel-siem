from datetime import datetime, timezone

from app.detection.rules.file_activity import detect_file_activity


def create_event(
    username="john",
    file_path="/etc/shadow",
    operation="read",
    event_type="file_access",
    source_ip="192.168.1.100",
    timestamp=None
):
    return {
        "event_type": event_type,
        "username": username,
        "file_path": file_path,
        "operation": operation,
        "source_ip": source_ip,
        "timestamp": timestamp or datetime.now(timezone.utc)
    }


def test_root_can_read_protected_file():
    event = create_event(username="root", operation="read")

    alerts = detect_file_activity([event])

    assert alerts == []


def test_root_can_modify_protected_file():
    event = create_event(username="root", operation="modify")

    alerts = detect_file_activity([event])

    assert alerts == []


def test_unauthorized_file_read_generates_alert():
    event = create_event(username="john", operation="read")

    alerts = detect_file_activity([event])

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "unauthorized_file_access"
    assert alerts[0]["source_ip"] == "192.168.1.100"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 1


def test_unauthorized_file_modification_generates_alert():
    event = create_event(username="john", operation="modify")

    alerts = detect_file_activity([event])

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "critical_file_modification"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 1


def test_unprotected_file_does_not_generate_alert():
    event = create_event(
        username="john",
        file_path="/home/john/test.txt",
        operation="read"
    )

    alerts = detect_file_activity([event])

    assert alerts == []


def test_unsupported_operation_does_not_generate_alert():
    event = create_event(
        username="john",
        operation="delete"
    )

    alerts = detect_file_activity([event])

    assert alerts == []


def test_other_event_type_is_ignored():
    event = create_event(
        username="john",
        event_type="ssh_failed_login"
    )

    alerts = detect_file_activity([event])

    assert alerts == []