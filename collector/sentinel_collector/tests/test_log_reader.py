import threading
import time

from collector.sentinel_collector.log_reader import follow_log_file


def test_follow_log_file_reads_new_lines(tmp_path, monkeypatch):
    log_file = tmp_path / "auth.log"
    log_file.write_text("Old log entry\n", encoding="utf-8")

    monkeypatch.setattr(
        "collector.sentinel_collector.log_reader.LOG_FILE",
        str(log_file)
    )

    def append_new_log():
        # Give the reader time to open the file and seek to its end.
        time.sleep(0.1)

        with log_file.open("a", encoding="utf-8") as file:
            file.write("New SSH event\n")

    reader = follow_log_file()

    writer = threading.Thread(target=append_new_log)
    writer.start()

    try:
        assert next(reader) == "New SSH event"
    finally:
        reader.close()
        writer.join()