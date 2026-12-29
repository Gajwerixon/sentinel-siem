from app.services.event_service import process_event
from app.services.alert_service import get_alert_by_id, update_alert_status, get_alerts_list

from fastapi import FastAPI, status, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from app.database.connection import get_db
from app.schemas.event import SecurityEvent as SecurityEventSchema
from app.schemas.alert import AlertUpdate, AlertResponse, PaginatedAlertsResponse

# Create FastAPI application
app = FastAPI(
    title="Sentinel SIEM API",
    description="Security Information and Event Management.",
    version="0.1.0",
)

@app.get("/health")
def healthy_check():
    """Check API health status"""

    return {
        "status": "online",
        "service": "sentinel-siem-api",
    }


@app.post("/api/v1/events", status_code=status.HTTP_201_CREATED)
def receive_event(
    event: SecurityEventSchema,
    db: Session = Depends(get_db)
):
    """
    Receive a security event and process it
    """

    return process_event(event, db)


@app.patch("/api/v1/alerts/{alert_id}", response_model=AlertResponse)
def update_alert(
    alert_id: int,
    alert_data: AlertUpdate,
    db: Session = Depends(get_db)
):
    """
    Update the status of an existing alert
    """

    alert = update_alert_status(alert_id, alert_data, db)

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    return alert


@app.get("/api/v1/alerts", response_model=PaginatedAlertsResponse)
def get_alerts_list_endpoint(
    alert_status: Literal["open", "acknowledged", "resolved"] | None = Query(default=None, alias="status"),
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    source_ip: IPv4Address | IPv6Address | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    """
    Get paginated list of alerts in descending order
    """

    return get_alerts_list(
        db=db,
        alert_status=alert_status,
        severity=severity,
        source_ip=source_ip,
        page=page,
        page_size=page_size
    )


@app.get("/api/v1/alerts/{alert_id}", response_model=AlertResponse)
def get_alert_by_id_endpoint(alert_id: int, db: Session = Depends(get_db)):
    """Retrieve an alert by its ID"""

    alert = get_alert_by_id(alert_id, db)

    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Alert not found"
        )

    return alert