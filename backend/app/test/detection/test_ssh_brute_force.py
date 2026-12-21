from datetime import datetime, timedelta, timezone

from app.detection.rules.ssh_brute_force import detect_ssh_brute_force


# Create SSH event (example)
def create_event(
        source_ip: str,
        timestamp: datetime,
        event_type: str = "ssh_failed_login",
) -> dict:
    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "username": "admin",
        "timestamp": timestamp
    }


def test_detect_ssh_brute_force():
    """Test 5 unsuccessfull login attemps"""

    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            "192.168.1.100",
            start_time + timedelta(seconds=i * 10)
        )
        for i in range(5)
    ]

    alerts = detect_ssh_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ssh_brute_force"
    assert alerts[0]["source_ip"] == "192.168.1.100"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 5


def test_no_alert_below_threshold():
    """Test 4 unsuccessfull login attemps"""

    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            source_ip="192.168.1.100",
            timestamp=start_time + timedelta(seconds=i * 10),
        )
        for i in range(4)
    ]

    alerts = detect_ssh_brute_force(events)

    assert alerts == []


def test_no_alert_outside_time_window():
    """Test 5 unsuccessfull login atemps over the 60 seconds"""
    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            "192.168.1.100",
            start_time + timedelta(seconds=i * 20)
        )
        for i in range(5)
    ]

    alerts = detect_ssh_brute_force(events)

    assert alerts == []


def test_no_alert_for_successful_login():
    """Test 5 successfull login"""
    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            "192.168.1.100",
            start_time + timedelta(seconds=i * 10),
            event_type="ssh_successful_login"
        )
        for i in range(5)
    ]

    alerts = detect_ssh_brute_force(events)

    assert alerts == []