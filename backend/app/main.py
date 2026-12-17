from fastapi import FastAPI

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