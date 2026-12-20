import time

from collector.sentinel_collector.config import POLL_INTERVAL, LOG_FILE


def follow_log_file():
    """Continously read log file"""

    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as log_file:

        # Start reading from the end of a file
        log_file.seek(0, 2)

        while True:
            log_line = log_file.readline()

            if not log_line:
                time.sleep(POLL_INTERVAL)
                continue

            yield log_line.strip()