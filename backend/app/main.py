from fastapi import FastAPI, status

from app.schemas.event import SecurityEvent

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

@app.post("/api/vi/events", status_code=status.HTTP_201_CREATED)
def receive_event(event: SecurityEvent):
    return {
        "message": "Event received successfully",
        "event": event.model_dump(mode="json"),
    }