from app.detection.rules.ssh_brute_force import detect_ssh_brute_force
from app.detection.rules.port_scan import detect_port_scan

class DetectionEngine:

    def __init__(self):

        # List of rules
        self.rules = [
            detect_ssh_brute_force,
            detect_port_scan
        ]

    def analyze(self, events: list[dict]) -> list[dict]:
        """Activate all available rules"""

        alerts = []

        for rule in self.rules:

            # Pass the event to current rule
            detected_alerts = rule(events)

            # Add detected alert to alert list
            alerts.extend(detected_alerts)

        return alerts

