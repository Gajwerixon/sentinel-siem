
from collector.sentinel_collector import main as collector_main


def test_main_detects_ssh_event(monkeypatch, capsys):
    log_line = (
        "2026-12-20T17:41:09.759006+01:00 "
        "LaptopDELL sshd: "
        "Failed password for admin from 192.168.1.100 "
        "port 54321 ssh2"
    )

    monkeypatch.setattr(
        collector_main,
        "follow_log_file",
        lambda: iter([log_line])
    )

    collector_main.main()

    captured = capsys.readouterr()

    assert "[Sentinel] SSH Collector started" in captured.out
    assert "[Sentinel] Monitoring authentication logs..." in captured.out
    assert "[Sentinel] SSH event detected:" in captured.out
    assert "'event_type': 'ssh_failed_login'" in captured.out
    assert "'username': 'admin'" in captured.out


def test_main_stops_on_keyboard_interrupt(monkeypatch, capsys):
    def interrupted_reader():
        raise KeyboardInterrupt
        yield

    monkeypatch.setattr(
        collector_main,
        "follow_log_file",
        interrupted_reader
    )

    collector_main.main()

    captured = capsys.readouterr()

    assert "[Sentinel] Collector stopped" in captured.out