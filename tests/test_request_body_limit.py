import asyncio

from fastapi.testclient import TestClient

from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.middleware import MAX_REQUEST_BODY_BYTES


def test_request_body_over_limit_is_rejected_before_route_parsing():
    app = create_app(Settings(environment="test", database_url="sqlite://"))
    client = TestClient(app)

    response = client.post(
        "/health",
        content=b"x" * (MAX_REQUEST_BODY_BYTES + 1),
        headers={"Content-Type": "application/octet-stream"},
    )

    assert response.status_code == 413
    assert response.json() == {"detail": "Request body too large"}


def test_request_body_within_limit_reaches_application():
    app = create_app(Settings(environment="test", database_url="sqlite://"))
    client = TestClient(app)

    response = client.post(
        "/health",
        content=b"small request",
        headers={"Content-Type": "application/octet-stream"},
    )

    assert response.status_code == 405



def test_chunked_request_without_content_length_is_bounded():
    from aegis_cloud.middleware import RequestBodyLimitMiddleware

    messages = [
        {"type": "http.request", "body": b"abc", "more_body": True},
        {"type": "http.request", "body": b"de", "more_body": False},
    ]
    sent = []

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    async def downstream(_scope, _receive, _send):
        raise AssertionError("oversized request reached the application")

    scope = {"type": "http", "method": "POST", "path": "/", "headers": []}
    middleware = RequestBodyLimitMiddleware(downstream, max_bytes=4)

    asyncio.run(middleware(scope, receive, send))

    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413
