from datetime import datetime, timedelta, timezone


# Configuration
FAILED_LOGIN_THRESHOLD = 5
TIME_WINDOW_SECONDS = 60


def normalize_timestamp(timestamp: datetime) -> datetime:
    """
    Normalize timestamp to UTC timezone
    """
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def detect_ssh_brute_force(events: list[dict]) -> list[dict]:
    """
    Get the list of events from database.
    """
    events_by_ip = {}

    for event in events:
        if event["event_type"] != "ssh_failed_login":
            continue

        source_ip = event["source_ip"]

        # If key exist in dict append event to key
        # If key not exist create key with event
        events_by_ip.setdefault(source_ip, []).append(event)

    alerts = []

    for source_ip, ip_events in events_by_ip.items():

        normalized_events = [
            {
                **event,
                "timestamp": normalize_timestamp(event["timestamp"])
            }
            for event in ip_events
        ]

        # Chronogicaly sort the events
        sorted_events = sorted(
            normalized_events,
            key=lambda event: event["timestamp"]
        )

        for index, event in enumerate(sorted_events):

            # Get timestamp of current event
            window_start = event["timestamp"]

            window_end = window_start + timedelta(
                seconds=TIME_WINDOW_SECONDS
            )

            # Count the events
            matching_events = [
                candidate
                for candidate in sorted_events[index:]
                if window_start <= candidate["timestamp"] <= window_end
            ]

            if len(matching_events) >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "alert_type": "ssh_brute_force",
                    "source_ip": source_ip,
                    "severity": "high",
                    "description": (
                        f"Detected {len(matching_events)} failed SSH "
                        f"logins from {source_ip} within "
                        f"{TIME_WINDOW_SECONDS} seconds."
                    ),
                    "event_count": len(matching_events)
                })

            # Trigger only one allert of given IP address
            break

    return alerts