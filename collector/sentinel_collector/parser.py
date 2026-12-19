import re
from ipaddress import ip_address

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(?P<username>\S+) "
    r"from (?P<source_ip>\S+)"
)

HOSTNAME_PATTERN = re.compile(
    r"^(?:"
    r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r"|"
    r"\d{4}-\d{2}-\d{2}T\S+"
    r")\s+(?P<hostname>\S+)"
)

# Accepted publickey for admin from 192.168.1.100 port 54321 ssh2
SUCCESSFUL_LOGIN_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (?P<username>\S+) "
    r"from (?P<source_ip>\S+)"
)

def parse_log(log_line: str) -> dict | None:
    """
    Parse a Linux authentication log line.
    Return normalized dict (if a failed SSH login).
    Otherwise, return None
    """

    failed_match = FAILED_LOGIN_PATTERN.search(log_line)
    successful_match = SUCCESSFUL_LOGIN_PATTERN.search(log_line)


    if failed_match:
        match = failed_match
        event_type = "ssh_failed_login"
        severity = "high"

    elif successful_match:
        match = successful_match
        event_type = "ssh_successful_login"
        severity = "medium"

    else:
        return None

    username = match.group("username")
    source_ip_raw = match.group("source_ip")

    try:
        source_ip =str(ip_address(source_ip_raw))
    except ValueError:
        return None

    hostname_match = HOSTNAME_PATTERN.search(log_line)

    if not hostname_match:
        return None

    hostname = hostname_match.group("hostname")

    return {
        "event_type": event_type,
        "source_ip": source_ip,
        "username": username,
        "hostname": hostname,
        "severity": severity,
        "raw_log": log_line.strip(),
    }
