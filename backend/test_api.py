import pytest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.base import Base
from app.database.connection import get_db
from app.models import SecurityEvent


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