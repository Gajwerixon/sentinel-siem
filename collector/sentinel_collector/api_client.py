import httpx

from collector.sentinel_collector.config import API_URL, REQUEST_TIMEOUT


def send_event(event: dict) -> dict | None:
    """
    Send security event to Sentinel SIEM API.
    Return the API response if successful, otherwise None.
    """

    try:
        response = httpx.post(
            API_URL,
            json=event,
            timeout=REQUEST_TIMEOUT
        )

        # Check if FastAPI backend return correct HTTP status
        # If the response is incorrect raise Error
        response.raise_for_status()

        api_response = response.json()

        return api_response

    except httpx.HTTPError as error:
        print(f"[Sentinel] Failed to send event {error}")
        return None