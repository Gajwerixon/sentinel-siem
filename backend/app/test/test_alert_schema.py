import pytest
from pydantic import ValidationError

from app.schemas.alert import AlertUpdate


def test_alert_update_valid_status():
    alert = AlertUpdate(status="acknowledged")

    assert alert.status == "acknowledged"


def test_alert_update_allows_valid_statuses():
    for status in ["open", "acknowledged", "resolved"]:
        alert = AlertUpdate(status=status)

        assert alert.status == status


def test_alert_update_rejects_invalid_status():
    with pytest.raises(ValidationError):
        AlertUpdate(status="invalid_status")


def test_alert_update_rejects_extra_fields():
    with pytest.raises(ValidationError):
        AlertUpdate(
            status="acknowledged",
            source_ip="192.168.1.10"
        )