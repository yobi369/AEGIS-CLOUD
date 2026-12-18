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
