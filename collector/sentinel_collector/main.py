from collector.sentinel_collector.log_reader import follow_log_file
from collector.sentinel_collector.parser import parse_log
from collector.sentinel_collector.api_client import send_event


def main():
    print("[Sentinel] SSH Collector started")
    print("[Sentinel] Monitoring authentication logs...")

    try:
        for log_line in follow_log_file():

            event = parse_log(log_line)

            if event is None:
                continue

            print("[Sentinel] SSH event detected:")
            print(event)

            api_response = send_event(event)

            if api_response is not None:
                event_id = api_response.get("event_id")
                print(
                    f"[Sentinel] Event sent successfully. "
                    f"Database ID: {event_id}"
                )

            else:
                print("[Sentinel] Event could not be sent to backend")


    except KeyboardInterrupt:
        print("\n[Sentinel] Collector stopped")


if __name__ == "__main__":
    main()