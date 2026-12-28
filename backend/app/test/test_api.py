import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.base import Base
from app.database.connection import get_db
from app.models import SecurityEvent, Alert


@pytest.fixture
def test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )

    Base.metadata.create_all(bind=engine)

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False
    )

    yield TestingSessionLocal

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def client(test_db):
    def override_get_db():
        db = test_db()

        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()


def test_receive_event_success(client, test_db):
    payload = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "linux-server",
        "severity": "high",
        "raw_log": "Failed password for admin",
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 201

    response_data = response.json()

    assert response_data["message"] == "Event stored successfully"
    assert response_data["event_id"] is not None

    db = test_db()

    try:
        saved_event = db.query(SecurityEvent).first()

        assert saved_event is not None
        assert saved_event.event_type == "ssh_failed_login"
    finally:
        db.close()


def test_receive_event_invalid_severity(client, test_db):
    payload = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "linux-server",
        "severity": "extreme",
    }

    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 422

    db = test_db()

    try:
        saved_events = db.query(SecurityEvent).count()
        assert saved_events == 0
    finally:
        db.close()


def test_detect_ssh_brute_force(client, test_db):
    payload = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "linux-server",
        "severity": "high",
        "raw_log": "Failed password for admin",
    }

    # Wysyłamy 5 nieudanych logowań z tego samego IP
    for _ in range(5):
        response = client.post("/api/v1/events", json=payload)
        assert response.status_code == 201

    # Sprawdzamy, czy alert został zapisany w bazie
    db = test_db()

    try:
        alerts = db.query(Alert).all()

        assert len(alerts) == 1

        alert = alerts[0]

        assert alert.alert_type == "ssh_brute_force"
        assert alert.source_ip == "192.168.1.100"
        assert alert.severity == "high"
        assert alert.event_count >= 5
        assert alert.status == "open"

    finally:
        db.close()


def test_update_alert_status(client, test_db):
    db = test_db()

    try:
        alert = Alert(
            alert_type="ssh_brute_force",
            source_ip="192.168.1.100",
            severity="high",
            description="Multiple failed SSH login attempts",
            event_count=5,
            status="open"
        )

        db.add(alert)
        db.commit()
        db.refresh(alert)

        response = client.patch(
            f"/api/v1/alerts/{alert.id}",
            json={"status": "acknowledged"}
        )

        assert response.status_code == 200
        assert response.json()["status"] == "acknowledged"

        db.refresh(alert)
        assert alert.status == "acknowledged"

    finally:
        db.close()


def test_update_nonexistent_alert(client):
    response = client.patch(
        "/api/v1/alerts/999",
        json={"status": "acknowledged"}
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Alert not found"


def test_get_alerts_list(client, test_db):
    db = test_db()

    alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.1.100",
        severity="high",
        description="SSH brute force detected",
        event_count=5,
        status="open"
    )

    db.add(alert)
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 1
    assert data["total"] == 1
    assert data["items"][0]["alert_type"] == "ssh_brute_force"
    assert data["items"][0]["source_ip"] == "192.168.1.100"
    assert data["items"][0]["severity"] == "high"
    assert data["items"][0]["event_count"] == 5
    assert data["items"][0]["status"] == "open"


def test_get_alert_by_id(client, test_db):
    db = test_db()

    alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="high",
        description="SSH brute force detected",
        event_count=5,
        status="open"
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    alert_id = alert.id
    db.close()

    response = client.get(f"/api/v1/alerts/{alert_id}")

    assert response.status_code == 200

    data = response.json()

    assert data["id"] == alert_id
    assert data["alert_type"] == "ssh_brute_force"
    assert data["source_ip"] == "192.168.100.1"
    assert data["severity"] == "high"
    assert data["event_count"] == 5
    assert data["status"] == "open"


def test_get_nonexistent_alert(client):
    response = client.get("/api/v1/alerts/999")

    assert response.status_code == 404
    assert response.json()["detail"] == "Alert not found"


def test_get_alerts_by_status(test_db, client):
    db = test_db()

    open_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="high",
        description="SSH brute force detected",
        event_count=5,
        status="open"
    )

    resolved_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.2",
        severity="high",
        description="SSH brute force detected",
        event_count=6,
        status="resolved"
    )

    db.add_all([open_alert, resolved_alert])
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?status=open")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 1
    assert data["total"] == 1
    assert data["items"][0]["status"] == "open"
    assert data["items"][0]["source_ip"] == "192.168.100.1"    


def test_get_alerts_by_severity(client, test_db):
    db = test_db()

    high_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="high",
        description="SSH brute force detected",
        event_count=5,
        status="open"
    )

    critical_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.2",
        severity="critical",
        description="Critical security event",
        event_count=10,
        status="open"
    )

    low_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.3",
        severity="low",
        description="Low severity event",
        event_count=2,
        status="resolved"
    )

    db.add_all([high_alert, critical_alert, low_alert])
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?severity=high")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 1
    assert data["total"] == 1
    assert data["items"][0]["severity"] == "high"
    assert data["items"][0]["source_ip"] == "192.168.100.1"


def test_get_alerts_by_source_ip(client, test_db):
    db = test_db()

    first_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="critical",
        description="Critical SSH brute force",
        event_count=10,
        status="open"
    )

    second_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.2",
        severity="critical",
        description="Critical SSH brute force",
        event_count=10,
        status="open"
    )

    db.add_all([first_alert, second_alert])
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?source_ip=192.168.100.1")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 1
    assert data["total"] == 1
    assert data["items"][0]["source_ip"] == "192.168.100.1"


def test_get_alerts_by_status_and_severity(client, test_db):
    db = test_db()

    matching_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="high",
        description="SSH brute force detected",
        event_count=5,
        status="open"
    )

    wrong_status_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.2",
        severity="high",
        description="Resolved SSH brute force",
        event_count=6,
        status="resolved"
    )

    wrong_severity_alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.3",
        severity="critical",
        description="Critical SSH brute force",
        event_count=10,
        status="open"
    )

    db.add_all([
        matching_alert,
        wrong_status_alert,
        wrong_severity_alert
    ])

    db.commit()
    db.close()

    response = client.get(
        "/api/v1/alerts?status=open&severity=high"
    )

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 1
    assert data["total"] == 1
    assert data["items"][0]["status"] == "open"
    assert data["items"][0]["severity"] == "high"
    assert data["items"][0]["source_ip"] == "192.168.100.1"


def test_get_alerts_invalid_status(client):
    response = client.get("/api/v1/alerts?status=unknown")

    assert response.status_code == 422


def test_get_alerts_invalid_severity(client):
    response = client.get("/api/v1/alerts?severity=extreme")

    assert response.status_code == 422


def test_get_alerts_invalid_source_ip(client):
    response = client.get(
        "/api/v1/alerts?source_ip=999.999.999.999"
    )

    assert response.status_code == 422


def test_get_alerts_first_page(client, test_db):
    db = test_db()

    alerts = [
        Alert(
            alert_type="ssh_brute_force",
            source_ip=f"192.168.100.{i}",
            severity="high",
            description=f"SSH brute force attack {i}",
            event_count=5,
            status="open"
        )
        for i in range(1, 26)
    ]

    db.add_all(alerts)
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?page=1&page_size=10")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 10
    assert data["page"] == 1
    assert data["page_size"] == 10
    assert data["total"] == 25
    assert data["total_pages"] == 3


def test_get_alerts_second_page(client, test_db):
    db = test_db()

    alerts = [
        Alert(
            alert_type="ssh_brute_force",
            source_ip=f"192.168.100.{i}",
            severity="high",
            description=f"SSH brute force attack {i}",
            event_count=5,
            status="open"
        )
        for i in range(1, 26)
    ]

    db.add_all(alerts)
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?page=2&page_size=10")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 10
    assert data["page"] == 2
    assert data["page_size"] == 10
    assert data["total"] == 25
    assert data["total_pages"] == 3


def test_get_alerts_last_page(client, test_db):
    db = test_db()

    alerts = [
        Alert(
            alert_type="ssh_brute_force",
            source_ip=f"192.168.100.{i}",
            severity="high",
            description=f"SSH brute force attack {i}",
            event_count=5,
            status="open"
        )
        for i in range(1, 26)
    ]

    db.add_all(alerts)
    db.commit()
    db.close()

    response = client.get("/api/v1/alerts?page=3&page_size=10")

    assert response.status_code == 200

    data = response.json()

    assert len(data["items"]) == 5
    assert data["page"] == 3
    assert data["page_size"] == 10
    assert data["total"] == 25
    assert data["total_pages"] == 3


def test_get_alerts_invalid_page(client):
    response = client.get(
        "/api/v1/alerts?page=0"
    )

    assert response.status_code == 422


def test_get_alerts_invalid_page_size(client):
    response = client.get(
        "/api/v1/alerts?page_size=101"
    )

    assert response.status_code == 422


def test_get_alerts_empty_database(client):
    response = client.get("/api/v1/alerts")

    assert response.status_code == 200

    data = response.json()

    assert data["items"] == []
    assert data["page"] == 1
    assert data["page_size"] == 20
    assert data["total"] == 0
    assert data["total_pages"] == 0


def test_get_alerts_nonexistent_page(client, test_db):
    db = test_db()

    alert = Alert(
        alert_type="ssh_brute_force",
        source_ip="192.168.100.1",
        severity="critical",
        description="SSH brute force attack",
        event_count=10,
        status="open"
    )

    db.add(alert)
    db.commit()
    db.close()

    response = client.get(
        "/api/v1/alerts?page=5&page_size=10"
    )

    assert response.status_code == 200

    data = response.json()

    assert data["items"] == []
    assert data["page"] == 5
    assert data["total"] == 1
    assert data["total_pages"] == 1