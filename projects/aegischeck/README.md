# AegisCheck — API Security Verification Workbench

A local-first, full-stack security training application with a browser dashboard, a FastAPI service, SQLAlchemy persistence, authentication and authorization controls, deliberately vulnerable demonstration routes, and repeatable regression tests comparing insecure patterns with hardened implementations.

**Public source:** [AegisCheck source directory](https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/tree/main/projects/aegischeck)  
**Source archive:** `AegisCheck_Source_Pack.zip` in this directory.

**The security runner only tests this application's own in-process API. It does not scan external websites, domains or IP addresses.** Vulnerable endpoints are available only in lab mode. Docker Compose binds to `127.0.0.1`, and the application refuses to start in production mode.

## What it demonstrates

- **Frontend:** responsive semantic HTML/CSS/JavaScript interface, async API state, loading/error/empty states, accessible controls and safe text rendering.
- **Backend:** FastAPI REST endpoints, SQLAlchemy persistence, request validation, response shaping, health endpoint and saved test reports.
- **Application security:** Argon2id password hashing, short-lived JWTs, server-side role checks, tenant-scoped queries, allowlisted profile updates, explicit response models and security headers.
- **API security verification:** reproducible BOLA, BFLA, object-property exposure, mass assignment, SQL injection and missing-authentication cases.
- **Engineering:** pytest regression tests, Docker, CI workflow templates, CodeQL, dependency auditing and secret scanning configuration.

## Run locally (Windows PowerShell)

Requirements: Python 3.11 or newer. Docker is optional.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
$env:APP_ENV = "lab"
$env:LAB_MODE = "true"
$env:JWT_SECRET = "replace-with-a-random-secret-of-at-least-32-characters"
uvicorn aegischeck.main:app --reload
```

Open `http://127.0.0.1:8000`. The OpenAPI contract is available at `http://127.0.0.1:8000/api/openapi.json`.

### Seeded demonstration accounts

| Role | Email | Password |
|---|---|---|
| Administrator | `admin@example.com` | `AdminOnly!2026` |
| Member | `analyst@example.com` | `MemberOnly!2026` |
| Second workspace administrator | `admin-b@example.com` | `SecondAdmin!2026` |

These fixed credentials are for a local disposable lab only. Do not reuse them or expose this service to the public internet. The `example.com` domain is reserved for documentation examples; no real inbox is involved.

## Run with Docker

```powershell
docker compose up --build
```

The host port is bound to loopback (`127.0.0.1:8000`). Stop with `Ctrl+C`, then use `docker compose down` when finished. To remove the disposable local database as well, use `docker compose down -v`.

## Run verification tests

```powershell
python -m pytest
python -m compileall -q aegischeck tests
node --check aegischeck/static/app.js
```

The dashboard's **Run verification suite** button executes six deterministic checks against this application's own API. Each report shows the test ID, OWASP mapping, status codes, observed evidence and remediation guidance. Reports are persisted locally and visible in run history.

## Security boundaries and limitations

- The `/lab/vulnerable/*` routes intentionally contain insecure examples. They must not be deployed or exposed to an untrusted network.
- The application defaults to `LAB_MODE=false`. Vulnerable routes and the security-run API return 404 when lab mode is disabled. The app refuses to start with `APP_ENV=production`; it is a local training workbench, not a production service.
- No external target scanning, crawling, fuzzing or network probing is implemented.
- The sample uses seeded fake data, a local SQLite database and a demonstration JWT secret. It is intentionally not a production deployment template.
- MFA, account recovery, distributed rate limiting, secret rotation, session revocation, production observability, DAST against a deployed environment, load testing and independent penetration testing are not included. The demo login has no account lockout or brute-force throttle; keep it local.
- A green test suite demonstrates only the specified cases. It is not a penetration test, certification or claim of OWASP compliance.

## Verification status

Verified locally on 27 December 2026:

- 17 automated tests passed.
- Python compilation and browser JavaScript syntax checks passed.
- A fresh-database Uvicorn smoke test returned HTTP 200 for the dashboard, login, static JavaScript and OpenAPI contract.
- The built-in API security suite returned **6/6 passing checks**.
- The production startup guard refused to start in production mode.
- Docker is not installed in the verification environment; no container build is claimed. GitHub Actions, CodeQL, dependency audit, Gitleaks and external deployment have not yet run for this project.

See [Local verification record](docs/LOCAL_VERIFICATION.md), [Architecture](docs/ARCHITECTURE.md), [Threat Model](docs/THREAT_MODEL.md) and [Test Plan](docs/TEST_PLAN.md).
