# Local verification record

**Project:** AegisCheck — API Security Verification Workbench  
**Verification date:** 27 December 2026  
**Environment:** Python 3.13.5, FastAPI 0.128.2, SQLAlchemy 2.0.50, PyJWT 2.13.0, httpx 0.28.1, Uvicorn and Node.js

## Results

| Check | Result | Evidence boundary |
|---|---|---|
| Automated API/security tests | **17 passed** | Local `pytest -q`; no hosted CI claim |
| Python compilation | **Passed** | `python -m compileall -q aegischeck tests` |
| Frontend JavaScript syntax | **Passed** | `node --check aegischeck/static/app.js` |
| Live HTTP smoke test | **Passed** | Fresh temporary SQLite DB; local Uvicorn served dashboard, static JS and OpenAPI; demo admin login succeeded |
| Built-in API verification | **6/6 passed** | The run endpoint tested only this project's own in-process ASGI app; no external systems contacted |
| Safe frontend rendering check | **Passed** | Current browser JS source contains no `innerHTML` assignment; app uses safe DOM/text APIs |
| Production startup guard | **Passed** | Startup with `APP_ENV=production` is intentionally refused |
| Docker image build | **Not run** | Docker CLI unavailable in the verification environment |
| Hosted GitHub Actions | **Not run** | Workflow templates are included, but no hosted result is claimed |
| CodeQL / dependency audit / secret scanning | **Not run** | Workflow templates exist; scanners have not been executed for this project |
| Public deployment / external DAST / pentest | **Not performed** | No public service or external target was scanned; no independent assessment is claimed |

## Automated test coverage

The 17 local tests cover login and invalid passwords, account profile response shaping, cross-tenant object denial for two tenants, role-based administrative access and role revocation after sign-in, allowlisted profile updates, parameterized search, missing/invalid/expired JWT rejection, the six-check security runner, hidden lab routes, production startup guards, security headers, safe frontend text handling and OpenAPI exposure when lab mode is disabled.

## Built-in verification suite

| Scenario | Purpose |
|---|---|
| API1 — BOLA | Compare cross-workspace object access with tenant-scoped object retrieval |
| API5 — BFLA | Compare member access to administrative functions with server-side role enforcement |
| API3 — Sensitive property exposure | Compare an unsafe profile response with an allowlisted response |
| API3 — Mass assignment | Compare role/tenant field injection with a strict request schema |
| CWE-89 — SQL injection | Compare deliberately unsafe SQL construction with parameterized, tenant-scoped search |
| API2 — Authentication | Confirm protected routes reject missing credentials |

The latest local smoke run returned six passing checks and zero failures. Deliberately vulnerable routes are available only in local lab mode.

## Important limitations

This is a training and portfolio workbench, not a production security scanner. The deliberately vulnerable endpoints use fake records and are intended for an isolated local environment. The runner tests this application's own ASGI application and does not contact external systems. There is no account lockout, distributed rate limiting, MFA, session revocation, external DAST, load test or independent penetration test.
