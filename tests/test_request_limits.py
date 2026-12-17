"""Tests for declared and streamed HTTP request-body limits."""

import asyncio

from fastapi.testclient import TestClient

from aegis_cloud.config import Settings
from aegis_cloud.main import create_app
from aegis_cloud.request_limits import RequestBodyLimitMiddleware


def test_declared_oversized_body_is_rejected_before_route_execution():
    client = TestClient(create_app(Settings(environment="test")))
    response = client.post(
        "/health",
        content=b"x" * (1_048_576 + 1),
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 413
    assert response.json()["detail"] == "Request body exceeds the configured limit"


def test_declared_body_at_limit_reaches_normal_routing():
    client = TestClient(create_app(Settings(environment="test")))
    response = client.post(
        "/health",
        content=b"x" * 1_048_576,
        headers={"Content-Type": "application/octet-stream"},
    )
    assert response.status_code == 405


def test_streamed_body_without_content_length_is_limited():
    sent = []
    messages = iter(
        [
            {"type": "http.request", "body": b"a" * 600, "more_body": True},
            {"type": "http.request", "body": b"b" * 500, "more_body": False},
        ]
    )

    async def receive():
        return next(messages)

    async def send(message):
        sent.append(message)

    async def app(scope, receive, send):
        while True:
            message = await receive()
            if not message.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = RequestBodyLimitMiddleware(app, max_body_bytes=1000)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/upload",
        "raw_path": b"/upload",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }

    asyncio.run(middleware(scope, receive, send))
    assert sent[0]["status"] == 413


def test_non_http_scope_passes_through_unchanged():
    observed = []

    async def app(scope, receive, send):
        observed.append(scope["type"])

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        raise AssertionError("send should not be called")

    middleware = RequestBodyLimitMiddleware(app, max_body_bytes=1000)
    scope = {"type": "websocket"}
    asyncio.run(middleware(scope, receive, send))
    assert observed == ["websocket"]
