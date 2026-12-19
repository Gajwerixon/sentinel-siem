import os

# Source of Linux authentiaction logs
LOG_FILE = os.getenv(
    "SENTINEL_LOG_FILE",
    "/var/log/auth.log"
)

# Sentinel SIEM API endpoint
API_URL = os.getenv(
    "SENTINEL_API_URL",
    "http://127.0.0.1:8000/api/v1/events"
)

# Interval log check (seconds)
POLL_INTERVAL = 1

# HTTP request timeout (seconds)
REQUEST_TIMEOUT = 5