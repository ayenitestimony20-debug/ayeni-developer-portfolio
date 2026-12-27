from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from aegischeck.main import create_app


@pytest.fixture()
def app():
    return create_app(
        database_url="sqlite://",
        lab_mode=True,
        app_env="test",
        jwt_secret="test-secret-with-at-least-thirty-two-characters",
    )


@pytest.fixture()
def client(app) -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


def login(client: TestClient, email: str = "admin@example.com", password: str = "AdminOnly!2026") -> dict[str, str]:
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}
