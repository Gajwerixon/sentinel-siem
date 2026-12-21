from datetime import datetime, timedelta, timezone

from app.detection.engine import DetectionEngine


def create_event(source_ip: str, timestamp: datetime) -> dict:
    return {
        "event_type": "ssh_failed_login",
        "source_ip": source_ip,
        "username": "admin",
        "timestamp": timestamp
    }


def test_engine_detects_ssh_brute_force():

    engine = DetectionEngine()
    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            "192.168.1.100",
            start_time + timedelta(seconds=i * 10)
        )
        for i in range(5)
    ]

    alerts = engine.analyze(events)

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "ssh_brute_force"
    assert alerts[0]["source_ip"] == "192.168.1.100"


def test_engine_no_alert_below_threshold():

    engine = DetectionEngine()
    start_time = datetime.now(timezone.utc)

    events = [
        create_event(
            "192.168.1.100",
            start_time + timedelta(seconds=i * 10)
        )
        for i in range(4)
    ]

    alerts = engine.analyze(events)

    assert alerts == []


def test_engine_no_events():

    engine = DetectionEngine()

    alerts = engine.analyze([])

    assert alerts == []