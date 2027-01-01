from datetime import datetime, timedelta, timezone

from app.detection.engine import DetectionEngine


def create_ssh_event(
    source_ip="192.168.1.100",
    timestamp=None
):
    return {
        "event_type": "ssh_failed_login",
        "source_ip": source_ip,
        "timestamp": timestamp or datetime.now(timezone.utc)
    }


def create_network_event(
    source_ip="192.168.1.100",
    destination_ip="192.168.1.50",
    destination_port=443,
    timestamp=None
):
    return {
        "event_type": "network_connection_attempt",
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "timestamp": timestamp or datetime.now(timezone.utc)
    }


def test_detection_engine_runs_all_rules():
    base_time = datetime.now(timezone.utc)

    events = []

    # Generate SSH failed login events
    for index in range(5):
        events.append(create_ssh_event(
            timestamp=base_time + timedelta(milliseconds=index * 100)
        ))

    # Generate network connection attempts
    for index, port in enumerate(range(1, 6)):
        events.append(create_network_event(
            destination_port=port,
            timestamp=base_time + timedelta(milliseconds=index * 100)
        ))

    engine = DetectionEngine()
    alerts = engine.analyze(events)

    assert len(alerts) == 2

    alert_types = {
        alert["alert_type"]
        for alert in alerts
    }

    assert "ssh_brute_force" in alert_types
    assert "port_scan" in alert_types


def test_engine_no_events():

    engine = DetectionEngine()

    alerts = engine.analyze([])

    assert alerts == []
