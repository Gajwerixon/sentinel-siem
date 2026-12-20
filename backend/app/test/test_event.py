from pydantic import ValidationError

from app.schemas.event import SecurityEvent

# Test 1: Poprawne zdarzenie
event = SecurityEvent(
    event_type="authentication_failure",
    source_ip="192.168.1.42",
    username="admin",
    hostname="ubuntu-server",
    severity="high",
    raw_log="Failed password for admin from 192.168.1.42"
)

print("POPRAWNE ZDARZENIE:")
print(event.model_dump())

# Test 2: Niepoprawny poziom ważności
try:
    SecurityEvent(
        event_type="authentication_failure",
        hostname="ubuntu-server",
        severity="extreme",
    )
except ValidationError as error:
    print("\nBŁĄD WALIDACJI:")
    print(error)