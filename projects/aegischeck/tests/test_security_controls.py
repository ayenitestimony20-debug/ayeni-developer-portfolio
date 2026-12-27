from datetime import datetime, timedelta, timezone

import jwt
from fastapi.testclient import TestClient

from aegischeck.models import User
from tests.conftest import login


def test_login_and_profile_never_exposes_password_hash(client: TestClient) -> None:
    headers = login(client)
    response = client.get("/api/v1/me", headers=headers)
    assert response.status_code == 200
    assert response.json()["role"] == "admin"
    assert "password_hash" not in response.json()


def test_member_cannot_read_another_tenants_asset(client: TestClient) -> None:
    headers = login(client, "analyst@example.com", "MemberOnly!2026")
    assert client.get("/api/v1/assets/asset-b-001", headers=headers).status_code == 404
    assert client.get("/api/v1/assets/asset-a-001", headers=headers).status_code == 200


def test_member_cannot_call_admin_function(client: TestClient) -> None:
    headers = login(client, "analyst@example.com", "MemberOnly!2026")
    assert client.get("/api/v1/admin/audit", headers=headers).status_code == 403


def test_profile_patch_rejects_role_and_tenant_mass_assignment(client: TestClient) -> None:
    headers = login(client, "analyst@example.com", "MemberOnly!2026")
    response = client.patch(
        "/api/v1/me",
        headers=headers,
        json={"display_name": "Updated Analyst", "role": "admin", "tenant_id": "tenant-b"},
    )
    assert response.status_code == 422
    profile = client.get("/api/v1/me", headers=headers).json()
    assert profile["role"] == "member"
    assert profile["tenant_id"] == "tenant-a"


def test_search_treats_injection_payload_as_data_and_keeps_tenant_scope(client: TestClient) -> None:
    headers = login(client, "analyst@example.com", "MemberOnly!2026")
    response = client.get("/api/v1/assets/search", params={"q": "%' OR '1'='1' -- "}, headers=headers)
    assert response.status_code == 200
    assert response.json()["items"] == []


def test_invalid_or_missing_token_is_rejected(client: TestClient) -> None:
    assert client.get("/api/v1/assets").status_code == 401
    assert client.get("/api/v1/assets", headers={"Authorization": "Bearer invalid-token"}).status_code == 401


def test_security_run_compares_vulnerable_and_hardened_routes(client: TestClient) -> None:
    headers = login(client)
    response = client.post("/api/v1/security/runs", headers=headers, json={})
    assert response.status_code == 200, response.text
    report = response.json()
    assert report["summary"] == {"total": 6, "passed": 6, "failed": 0}
    assert {item["id"] for item in report["results"]} == {
        "API1-BOLA", "API5-BFLA", "API3-EXPOSURE", "API3-MASS-ASSIGNMENT", "SQLI-PARAMETERIZATION", "API2-AUTH"
    }
    history = client.get("/api/v1/security/runs", headers=headers)
    assert history.status_code == 200
    assert history.json()["items"][0]["id"] == report["id"]


def test_lab_vulnerable_routes_are_hidden_when_lab_mode_is_off() -> None:
    from aegischeck.main import create_app

    app = create_app(
        database_url="sqlite://",
        lab_mode=False,
        app_env="test",
        jwt_secret="test-secret-with-at-least-thirty-two-characters",
    )
    with TestClient(app) as client:
        assert client.get("/lab/vulnerable/assets/asset-b-001").status_code == 404
        assert client.post("/api/v1/security/runs", json={}).status_code == 404


def test_production_cannot_start_with_lab_enabled() -> None:
    import pytest
    from aegischeck.main import create_app

    with pytest.raises(RuntimeError, match="must never be enabled in production"):
        create_app(
            database_url="sqlite://",
            lab_mode=True,
            app_env="production",
            jwt_secret="production-secret-with-at-least-thirty-two-characters",
        )



def test_invalid_password_is_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@example.com", "password": "incorrect-password"},
    )
    assert response.status_code == 401


def test_second_workspace_admin_is_scoped_to_own_assets_and_audit(client: TestClient) -> None:
    headers = login(client, "admin-b@example.com", "SecondAdmin!2026")
    assert client.get("/api/v1/assets/asset-a-001", headers=headers).status_code == 404
    assert client.get("/api/v1/assets/asset-b-001", headers=headers).status_code == 200
    audit = client.get("/api/v1/admin/audit", headers=headers)
    assert audit.status_code == 200
    assert all(item["actor"] == "admin-b@example.com" for item in audit.json()["items"])


def test_expired_token_is_rejected(client: TestClient) -> None:
    claims = {
        "sub": "user-admin-a",
        "iat": datetime.now(timezone.utc) - timedelta(hours=2),
        "exp": datetime.now(timezone.utc) - timedelta(hours=1),
        "iss": "aegischeck",
        "aud": "aegischeck-web",
    }
    token = jwt.encode(claims, "test-secret-with-at-least-thirty-two-characters", algorithm="HS256")
    response = client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_security_headers_are_present(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_lab_disabled_is_removed_from_openapi_schema() -> None:
    from aegischeck.main import create_app

    app = create_app(
        database_url="sqlite://",
        lab_mode=False,
        app_env="test",
        jwt_secret="test-secret-with-at-least-thirty-two-characters",
    )
    schema = app.openapi()
    assert "/lab/vulnerable/assets/{asset_id}" not in schema["paths"]
    assert "/api/v1/security/runs" not in schema["paths"]



def test_production_mode_is_always_rejected() -> None:
    import pytest
    from aegischeck.main import create_app

    with pytest.raises(RuntimeError, match="does not support production deployment"):
        create_app(
            database_url="sqlite://",
            lab_mode=False,
            app_env="production",
            jwt_secret="a-unique-production-secret-that-is-at-least-thirty-two-characters",
        )


def test_dashboard_assets_are_same_origin_and_dynamic_results_use_safe_text(client: TestClient) -> None:
    html = client.get("/")
    script = client.get("/static/app.js")
    stylesheet = client.get("/static/app.css")
    assert html.status_code == script.status_code == stylesheet.status_code == 200
    assert 'href="/static/app.css"' in html.text
    assert 'src="/static/app.js"' in html.text
    assert "innerHTML" not in script.text
    assert "textContent" in script.text



def test_database_role_change_takes_effect_without_reissuing_token(client: TestClient, app) -> None:
    headers = login(client)
    with app.state.session_factory() as db:
        user = db.get(User, "user-admin-a")
        user.role = "member"
        db.add(user)
        db.commit()
    assert client.get("/api/v1/admin/audit", headers=headers).status_code == 403
