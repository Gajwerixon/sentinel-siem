from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Alert(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_type: str = Field(min_length=1, max_length=100)

    source_ip: IPv4Address | IPv6Address | None = None

    severity: Literal["low", "medium", "high", "critical"]

    description: str = Field(min_length=1)

    event_count: int = Field(ge=1)

    status: Literal["open", "acknowledged", "resolved"] = "open"

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class AlertResponse(Alert):
    id: int

    model_config = ConfigDict(
        extra="forbid",
        from_attributes=True
    )


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "acknowledged", "resolved"]


class PaginatedAlertsResponse(BaseModel):
    items: list[AlertResponse]
    page: int
    page_size: int
    total: int
    total_pages: int