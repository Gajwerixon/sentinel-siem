from sqlalchemy.orm import Session

from app.models import Alert
from app.schemas.alert import AlertUpdate

from ipaddress import IPv4Address, IPv6Address
from typing import Literal


def get_alert_by_id(alert_id: int, db: Session):
    alert = (
        db.query(Alert)
        .filter(Alert.id == alert_id)
        .first()
    )

    return alert


def update_alert_status(
    alert_id: int,
    alert_data: AlertUpdate,
    db: Session
):
    alert = get_alert_by_id(alert_id, db)

    if alert is None:
        return None

    alert.status = alert_data.status

    db.commit()
    db.refresh(alert)

    return alert


def get_alerts_list(
    db: Session,
    alert_status: Literal["open", "acknowledged", "resolved"] | None = None,
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    source_ip: IPv4Address | IPv6Address | None = None,
    page: int = 1,
    page_size: int = 20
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