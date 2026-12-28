from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, status, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from app.database.connection import get_db
from app.models import SecurityEvent, Alert
from app.schemas.event import SecurityEvent as SecurityEventSchema
from app.schemas.alert import AlertUpdate, AlertResponse, PaginatedAlertsResponse
from app.detection.engine import DetectionEngine

# Create FastAPI application
app = FastAPI(
    title="Sentinel SIEM API",
    description="Security Information and Event Management.",
    version="0.1.0",
)

# Create Detection Engine instacne
detection_engine = DetectionEngine()

# Service of HTTP GET (health)
@app.get("/health")
def healthy_check():
    return {
        "status": "online",
        "service": "sentinel-siem-api",
    }

# Service of HTTP POST (security events)
@app.post("/api/v1/events", status_code=status.HTTP_201_CREATED)
def receive_event(
    event: SecurityEventSchema,
    db: Session = Depends(get_db)
):
    db_event = SecurityEvent(
        event_type=event.event_type,
        source_ip=str(event.source_ip) if event.source_ip else None,
        username=event.username,
        hostname=event.hostname,
        severity=event.severity,
        timestamp=event.timestamp,
        raw_log=event.raw_log
    )

    try:
        # Add event to session
        db.add(db_event)

        # Share event SQL querries without commit
        db.flush()

        detected_alerts = []

        # Analyse events only from specific event
        if (
            db_event.event_type == "ssh_failed_login"
            and db_event.source_ip is not None
        ):
            # 60-seconds detection window
            window_start = db_event.timestamp - timedelta(seconds=60)

            # Take unsuccessfull logins from this specific IP
            recent_events = (
                db.query(SecurityEvent)
                .filter(
                    SecurityEvent.source_ip == db_event.source_ip,
                    SecurityEvent.event_type == "ssh_failed_login",
                    SecurityEvent.timestamp >= window_start,
                    SecurityEvent.timestamp <= db_event.timestamp
                )
                .order_by(SecurityEvent.timestamp.asc())
                .all()
            )

            # Prepare events for Detection Engine
            events_data = [
                {
                    "event_type": recent_event.event_type,
                    "source_ip": recent_event.source_ip,
                    "username": recent_event.username,
                    "timestamp": recent_event.timestamp
                }
                for recent_event in recent_events
            ]

            # Staring all detection rules
            detected_alerts = detection_engine.analyze(events_data)

        # Save detected alerts
        saved_alerts = []

        for detected_alert in detected_alerts:

            # Check, if similar event was not saved
            deduplication_time = (
                datetime.now(timezone.utc) - timedelta(seconds=60)
            )

            existing_alert = (
                db.query(Alert)
                .filter(
                    Alert.alert_type == detected_alert["alert_type"],
                    Alert.source_ip == detected_alert["source_ip"],
                    Alert.created_at >= deduplication_time
                )
                .first()
            )

            # If alert already exists, not create copy
            if existing_alert:
                continue

            # Create alert
            db_alert = Alert(
                alert_type=detected_alert["alert_type"],
                source_ip=detected_alert["source_ip"],
                severity=detected_alert["severity"],
                description=detected_alert["description"],
                event_count=detected_alert["event_count"]
            )

            db.add(db_alert)
            saved_alerts.append(db_alert)

        db.commit()

        db.refresh(db_event)

        for alert in saved_alerts:
            db.refresh(alert)


    except Exception:
        db.rollback()
        raise

    return {
        "message": "Event stored successfully",
        "event_id": db_event.id,
        "event": event.model_dump(mode="json"),
        "alerts_detected": len(saved_alerts),
        "alerts": [
            {
                "id": alert.id,
                "alert_type": alert.alert_type,
                "source_ip": alert.source_ip,
                "severity": alert.severity,
                "description": alert.description,
                "event_count": alert.event_count,
                "status": alert.status
            }
            for alert in saved_alerts
        ]
    }


# Update alerts status bu using HTTP PATCH 
@app.patch("/api/v1/alerts/{alert_id}", response_model=AlertResponse)
def update_alert(
    alert_id: int,
    alert_data: AlertUpdate,
    db: Session = Depends(get_db)
):
    # Find alert in database
    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    # Check if alert exists
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    # Update alert status
    alert.status = alert_data.status

    # Save changes
    db.commit()
    db.refresh(alert)

    return alert


# Get paginated list of alerts in descending order
@app.get("/api/v1/alerts", response_model=PaginatedAlertsResponse)
def get_alerts_list(
    alert_status: Literal["open", "acknowledged", "resolved"] | None = Query(default=None, alias="status"),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    source_ip: IPv4Address | IPv6Address | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    query = db.query(Alert)

    if alert_status is not None:
        query = query.filter(Alert.status == alert_status)

    if severity is not None:
        query = query.filter(Alert.severity == severity)

    if source_ip is not None:
        query = query.filter(Alert.source_ip == str(source_ip))

    total = query.count()

    total_pages = (total + page_size - 1) // page_size
    offset = (page - 1) * page_size

    alerts = (
        query
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .offset(offset)
        .limit(page_size)
        .all()
    )

    return {
        "items": alerts,
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages
    }


# Get one alert by id
@app.get("/api/v1/alerts/{alert_id}", response_model=AlertResponse)
def get_alert_by_id(alert_id: int, db: Session = Depends(get_db)):
    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    return alert