from datetime import datetime, timedelta, timezone


PORT_SCAN_THRESHOLD = 5
TIME_WINDOW_SECONDS = 30


def normalize_timestamp(timestamp: datetime) -> datetime:
    """
    Normalize timestamp to UTC timezone.
    """
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def detect_port_scan(events: list[dict]) -> list[dict]:
    """
    Detect port scanning activity based on network connection attempts
    """

    events_by_target = {}

    for event in events:
        if event["event_type"] != "network_connection_attempt":
            continue

        source_ip = event["source_ip"]
        destination_ip = event["destination_ip"]

        key = (source_ip, destination_ip)

        events_by_target.setdefault(key, []).append(event)

    alerts = []

    for (source_ip, destination_ip), target_events in events_by_target.items():

        normalized_events = [
            {
                **event,
                "timestamp": normalize_timestamp(event["timestamp"])
            }
            for event in target_events
        ]

        sorted_events = sorted(
            normalized_events,
            key=lambda event: event["timestamp"]
        )

        for index, event in enumerate(sorted_events):

            window_start = event["timestamp"]

            window_end = window_start + timedelta(
                seconds=TIME_WINDOW_SECONDS
            )

            matching_events = [
                candidate
                for candidate in sorted_events[index:]
                if window_start <= candidate["timestamp"] <= window_end
            ]

            unique_ports = {
                candidate["destination_port"]
                for candidate in matching_events
            }

            if len(unique_ports) >= PORT_SCAN_THRESHOLD:
                alerts.append({
                    "alert_type": "port_scan",
                    "source_ip": source_ip,
                    "severity": "high",
                    "description": (
                        f"Detected {len(unique_ports)} diffrent "
                        f"destination ports from {source_ip} to "
                        f"{destination_ip} within "
                        f"{TIME_WINDOW_SECONDS} seconds."
                    ),
                    "event_count": len(unique_ports)
                })

                break

    return alerts
