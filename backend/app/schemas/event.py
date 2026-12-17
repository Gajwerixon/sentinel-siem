from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class SecurityEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=100)
    source_ip: IPv4Address | IPv6Address | None = None
    username: str | None = None
    hostname: str = Field(min_length=1, max_length=255)

    severity: Literal["low", "medium", "high", "critical"] = "medium" 

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    raw_log: str | None = None