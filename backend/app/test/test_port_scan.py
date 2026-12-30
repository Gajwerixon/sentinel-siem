from datetime import datetime, timedelta, timezone

from app.detection.rules.port_scan import detect_port_scan


def create_event(
    source_ip="192.168.1.100",
    destination_ip="192.168.1.50",
    destination_port=443,
    timestamp=None,
    event_type="network_connection_attempt"
):
    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "timestamp": timestamp or datetime.now(timezone.utc)
    }


def test_detect_port_scan():
    base_time = datetime.now(timezone.utc)

    events = [
        create_event(
            destination_port=port,
            timestamp=base_time + timedelta(milliseconds=index * 100)
        )
        for index, port in enumerate(range(1, 6))
    ]

    alerts = detect_port_scan(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "port_scan"
    assert alerts[0]["source_ip"] == "192.168.1.100"
    assert alerts[0]["severity"] == "high"
    assert alerts[0]["event_count"] == 5


def test_no_alert_below_threshold():
    base_time = datetime.now(timezone.utc)

    events = [
        create_event(
            destination_port=port,
            timestamp=base_time + timedelta(milliseconds=index * 100)
        )
        for index, port in enumerate(range(1, 5))
    ]

    alerts = detect_port_scan(events)

    assert alerts == []


def test_repeated_ports_do_not_trigger_alert():
    base_time = datetime.now(timezone.utc)

    events = [
        create_event(
            destination_port=22,
            timestamp=base_time + timedelta(milliseconds=index * 100)
        )
        for index in range(10)
    ]

    alerts = detect_port_scan(events)

    assert alerts == []


def test_different_source_ips_are_not_combined():
    base_time = datetime.now(timezone.utc)

    events = []

    for port in range(1, 3):
        events.append(create_event(
            source_ip="192.168.1.100",
            destination_port=port,
            timestamp=base_time
        ))

        events.append(create_event(
            source_ip="192.168.1.101",
            destination_port=port + 100,
            timestamp=base_time
        ))

    alerts = detect_port_scan(events)

    assert alerts == []


def test_different_destination_ips_are_not_combined():
    base_time = datetime.now(timezone.utc)

    events = []

    for port in range(1, 3):
        events.append(create_event(
            destination_ip="192.168.1.50",
            destination_port=port,
            timestamp=base_time
        ))

        events.append(create_event(
            destination_ip="192.168.1.60",
            destination_port=port + 100,
            timestamp=base_time
        ))

    alerts = detect_port_scan(events)

    assert alerts == []


def test_ports_outside_time_window_do_not_trigger_alert():
    base_time = datetime.now(timezone.utc)

    events = [
        create_event(
            destination_port=port,
            timestamp=base_time + timedelta(seconds=index * 10)
        )
        for index, port in enumerate(range(1, 6))
    ]

    alerts = detect_port_scan(events)

    assert alerts == []


def test_unrelated_event_types_are_ignored():
    base_time = datetime.now(timezone.utc)

    events = [
        create_event(
            destination_port=port,
            timestamp=base_time,
            event_type="ssh_failed_login"
        )
        for port in range(1, 6)
    ]

    alerts = detect_port_scan(events)

    assert alerts == []