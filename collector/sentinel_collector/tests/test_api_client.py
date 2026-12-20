from collector.sentinel_collector import api_client


def test_send_event_success(monkeypatch):
    event = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "LaptopDELL",
        "severity": "high",
        "raw_log": "Failed password for admin",
    }

    expected_response = {
        "message": "Event stored successfully",
        "event_id": 1
    }

    def mock_post(url, json, timeout):
        assert url == api_client.API_URL
        assert json == event
        assert timeout == api_client.REQUEST_TIMEOUT

        class MockResponse:
            def raise_for_status(self):
                pass

            def json(self):
                return expected_response

        return MockResponse()

    monkeypatch.setattr(api_client.httpx, "post", mock_post)

    result = api_client.send_event(event)

    assert result == expected_response


def test_send_event_http_error(monkeypatch, capsys):
    event = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "LaptopDELL",
        "severity": "high",
        "raw_log": "Failed password for admin"
    }

    def mock_post(url, json, timeout):
        class MockResponse:
            def raise_for_status(self):
                raise api_client.httpx.HTTPStatusError(
                    "Internal Server Error",
                    request=api_client.httpx.Request("POST", url),
                    response=api_client.httpx.Response(
                        500,
                        request=api_client.httpx.Request("POST", url)
                    )
                )

        return MockResponse()

    monkeypatch.setattr(api_client.httpx, "post", mock_post)

    result = api_client.send_event(event)

    assert result is None

    captured = capsys.readouterr()
    assert "[Sentinel] Failed to send event" in captured.out


def test_send_event_connection_error(monkeypatch, capsys):
    event = {
        "event_type": "ssh_failed_login",
        "source_ip": "192.168.1.100",
        "username": "admin",
        "hostname": "LaptopDELL",
        "severity": "high",
        "raw_log": "Failed password for admin"
    }

    def mock_post(url, json, timeout):
        raise api_client.httpx.ConnectError("Connection refused")

    monkeypatch.setattr(api_client.httpx, "post", mock_post)

    result = api_client.send_event(event)

    assert result is None

    captured = capsys.readouterr()
    assert "[Sentinel] Failed to send event" in captured.out