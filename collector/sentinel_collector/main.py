from collector.sentinel_collector.log_reader import follow_log_file
from collector.sentinel_collector.parser import parse_log


def main():
    print("[Sentinel] SSH Collector started")
    print("[Sentinel] Monitoring authentication logs...")

    try:
        for log_line in follow_log_file():
            event = parse_log(log_line)

            if event is not None:
                print("[Sentinel] SSH event detected:")
                print(event)

    except KeyboardInterrupt:
        print("\n[Sentinel] Collector stopped")


if __name__ == "__main__":
    main()