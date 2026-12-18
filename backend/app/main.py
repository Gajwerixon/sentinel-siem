from fastapi import FastAPI, status, Depends
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models import SecurityEvent
from app.schemas.event import SecurityEvent as SecurityEventSchema

# Utworzenie instacji aplikacji
app = FastAPI(
    title="Sentinel SIEM API",
    description="Security Information and Event Management.",
    version="0.1.0",
)

# Funkcja obsługujaja zadanie HTTP GET pod adresem /health
@app.get("/health")
def healthy_check():
    return {
        "status": "online",
        "service": "sentinel-siem-api",
    }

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
        db.add(db_event)
        db.commit()
        db.refresh(db_event)
    except Exception:
        db.rollback()
        raise

    return {
        "message": "Event stored successfully",
        "event_id": db_event.id,
        "event": event.model_dump(mode="json")
    }