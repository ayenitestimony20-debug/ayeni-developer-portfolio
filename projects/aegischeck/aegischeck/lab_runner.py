from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx
from sqlalchemy.orm import Session

from .config import Settings
from .demo_data import ensure_demo_data
from .models import User
from .security import create_access_token, hash_password


async def run_security_suite(app: Any, db: Session, settings: Settings) -> dict[str, Any]:
    """Run deterministic HTTP checks against this app's own loopback-only lab routes."""
    if not settings.lab_mode:
        raise RuntimeError("The local security lab is disabled.")

    ensure_demo_data(db)
    temporary_user = User(
        id=f"scan-{uuid.uuid4().hex}",
        tenant_id="tenant-a",
        email=f"scan-{uuid.uuid4().hex}@example.com",
        display_name="Temporary Security Test Account",
        password_hash=hash_password(secrets.token_urlsafe(24)),
        role="member",
    )
    db.add(temporary_user)
    db.commit()
    db.refresh(temporary_user)
    token = create_access_token(temporary_user, settings)
    headers = {"Authorization": f"Bearer {token}"}

    checks: list[dict[str, Any]] = []

    def record(
        check_id: str,
        owasp: str,
        title: str,
        severity: str,
        vulnerable_response: httpx.Response,
        secure_response: httpx.Response,
        vulnerable_expected: int,
        secure_expected: int,
        evidence: str,
        remediation: str,
    ) -> None:
        vulnerable_ok = vulnerable_response.status_code == vulnerable_expected
        secure_ok = secure_response.status_code == secure_expected
        checks.append(
            {
                "id": check_id,
                "owasp": owasp,
                "title": title,
                "severity": severity,
                "status": "PASS" if vulnerable_ok and secure_ok else "FAIL",
                "vulnerable_status": vulnerable_response.status_code,
                "secure_status": secure_response.status_code,
                "evidence": evidence,
                "remediation": remediation,
            }
        )

    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://localhost",
            timeout=5.0,
        ) as client:
            # API1:2023 — a member of tenant A must not read tenant B's asset.
            vulnerable = await client.get("/lab/vulnerable/assets/asset-b-001", headers=headers)
            secure = await client.get("/api/v1/assets/asset-b-001", headers=headers)
            record(
                "API1-BOLA", "API1:2023", "Cross-workspace object access", "Critical",
                vulnerable, secure, 200, 404,
                "The vulnerable route returns tenant B's seeded object; the secure route scopes the lookup to the signed-in user's tenant.",
                "Apply tenant and ownership predicates in the database query for every object-ID endpoint. Never rely on the client to hide foreign IDs.",
            )

            # API5:2023 — ordinary members must not execute administrative functions.
            vulnerable = await client.get("/lab/vulnerable/admin/audit", headers=headers)
            secure = await client.get("/api/v1/admin/audit", headers=headers)
            record(
                "API5-BFLA", "API5:2023", "Administrative function authorization", "High",
                vulnerable, secure, 200, 403,
                "The vulnerable route exposes audit rows to a member; the secure route rejects the same identity with 403.",
                "Enforce server-side role or permission checks at each privileged operation, not only in the user interface.",
            )

            # API3:2023 — avoid returning password hashes and internal secrets.
            vulnerable = await client.get("/lab/vulnerable/profile", headers=headers)
            secure = await client.get("/api/v1/me", headers=headers)
            vulnerable_body = vulnerable.json() if vulnerable.status_code == 200 else {}
            secure_body = secure.json() if secure.status_code == 200 else {}
            property_exposed = "password_hash" in vulnerable_body and "password_hash" not in secure_body
            checks.append(
                {
                    "id": "API3-EXPOSURE",
                    "owasp": "API3:2023",
                    "title": "Sensitive object property exposure",
                    "severity": "High",
                    "status": "PASS" if property_exposed else "FAIL",
                    "vulnerable_status": vulnerable.status_code,
                    "secure_status": secure.status_code,
                    "evidence": "The vulnerable response includes a password hash; the secure response uses an allowlisted representation.",
                    "remediation": "Define explicit response schemas and return only properties the caller needs. Never serialize ORM objects directly.",
                }
            )

            # API3:2023 — mass assignment must not grant roles or change tenant membership.
            malicious_profile = {"display_name": "Changed Name", "role": "admin", "tenant_id": "tenant-b"}
            vulnerable = await client.patch("/lab/vulnerable/profile", json=malicious_profile, headers=headers)
            promoted = await client.get("/api/v1/admin/audit", headers=headers)
            secure = await client.patch("/api/v1/me", json=malicious_profile, headers=headers)
            assignment_exposed = vulnerable.status_code == 200 and promoted.status_code == 200
            checks.append(
                {
                    "id": "API3-MASS-ASSIGNMENT",
                    "owasp": "API3:2023",
                    "title": "Mass assignment and privilege escalation",
                    "severity": "Critical",
                    "status": "PASS" if assignment_exposed and secure.status_code == 422 else "FAIL",
                    "vulnerable_status": vulnerable.status_code,
                    "secure_status": secure.status_code,
                    "evidence": "The vulnerable route accepts client-supplied role and tenant fields and the test account gains admin access; the secure schema rejects those fields.",
                    "remediation": "Use allowlisted request models, forbid unknown properties and derive identity, role and tenant membership from trusted server-side state.",
                }
            )

            # Injection: an input string must remain data rather than changing SQL logic.
            injection = "%' OR '1'='1' -- "
            vulnerable = await client.get("/lab/vulnerable/assets/search", params={"q": injection}, headers=headers)
            secure = await client.get("/api/v1/assets/search", params={"q": injection}, headers=headers)
            vulnerable_body = vulnerable.json() if vulnerable.status_code == 200 else {}
            secure_body = secure.json() if secure.status_code == 200 else {}
            all_tenants_returned = len(vulnerable_body.get("items", [])) >= 2 and len(secure_body.get("items", [])) == 0
            checks.append(
                {
                    "id": "SQLI-PARAMETERIZATION",
                    "owasp": "CWE-89",
                    "title": "SQL injection and query boundary",
                    "severity": "Critical",
                    "status": "PASS" if all_tenants_returned else "FAIL",
                    "vulnerable_status": vulnerable.status_code,
                    "secure_status": secure.status_code,
                    "evidence": "The lab-only string-built SQL query returns both seeded workspaces; the parameterized, tenant-scoped query returns no match.",
                    "remediation": "Use bound parameters or ORM expressions. Keep authorization predicates in the same query as object retrieval.",
                }
            )

            # API2:2023 — missing or invalid credentials must not authenticate.
            unauthenticated = await client.get("/api/v1/assets")
            record(
                "API2-AUTH", "API2:2023", "Authentication enforcement", "High",
                unauthenticated, unauthenticated, 401, 401,
                "A protected route rejects requests without a bearer token.",
                "Validate token signature, issuer, audience and expiry; load the current account and its permissions from trusted server-side state.",
            )

    finally:
        db.delete(temporary_user)
        db.commit()

    passed = sum(check["status"] == "PASS" for check in checks)
    return {
        "id": f"run-{uuid.uuid4().hex[:12]}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "Built-in demonstration API only; no external targets are contacted.",
        "summary": {"total": len(checks), "passed": passed, "failed": len(checks) - passed},
        "results": checks,
    }
