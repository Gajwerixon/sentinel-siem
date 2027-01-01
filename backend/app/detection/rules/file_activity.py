from app.detection.config.file_activity import PROTECTED_FILES


def detect_file_activity(events: list[dict]) -> list[dict]:
    """
    Detected unautorized access and modification of protected files
    """

    alerts = []

    for event in events:

        if event["event_type"] != "file_access":
            continue

        username = event["username"]
        file_path = event["file_path"]
        operation = event["operation"]

        if file_path not in PROTECTED_FILES:
            continue

        if operation not in ["read", "modify"]:
            continue

        allowed_user = PROTECTED_FILES[file_path][operation]

        if username in allowed_user:
            continue

        alert_type = (
            "unauthorized_file_access"
            if operation == "read"
            else "critical_file_modification"
        )

        alerts.append({
            "alert_type": alert_type,
            "source_ip": event.get("source_ip"),
            "severity": "high",
            "description": (
                f"User {username} performed unauthorized "
                f"{operation} operation on protected file {file_path}."
            ),
            "event_count": 1
        })

    return alerts
