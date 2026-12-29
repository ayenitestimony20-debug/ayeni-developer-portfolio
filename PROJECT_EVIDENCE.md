# Project evidence register

Verification reviewed on 28 December 2026. This register distinguishes source availability, local checks, hosted CI/security checks and deployment.

## Webhook Delivery Console

- Source: https://github.com/ayenitestimony20-debug/webhook-delivery-console
- Main-branch CI (29 Dec 2026): https://github.com/ayenitestimony20-debug/webhook-delivery-console/actions/runs/52517861480
- Main-branch security (29 Dec 2026): https://github.com/ayenitestimony20-debug/webhook-delivery-console/actions/runs/52517861520
- Verified scope: unit tests, PostgreSQL/Redis integration, TypeScript checks, production build, dashboard syntax, Docker build, CodeQL, high-severity npm audit and Gitleaks. CI generates ephemeral test credentials; the narrow Gitleaks allowlist covers one deterministic, non-production test key in historical workflow revisions.
- Not claimed: external deployment, load test, independent penetration test or compliance certification.

## Field Service Operations

- Source: https://github.com/ayenitestimony20-debug/Field-service-operations-
- Main-branch CI: https://github.com/ayenitestimony20-debug/Field-service-operations-/actions/runs/52084877822
- Main-branch security: https://github.com/ayenitestimony20-debug/Field-service-operations-/actions/runs/52084877774
- Verified scope: 21 local SQLite workflow/authorization tests; hosted PostgreSQL 18 migration, dispatch/inventory concurrency tests, JS syntax and Docker build; CodeQL, dependency audit and Gitleaks.
- Not claimed: public API deployment, MFA, account recovery, load test or independent pentest.

## AegisCheck — API Security Verification Workbench

- Source directory: https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/tree/main/projects/aegischeck
- Source archive: https://ayeni-developer-portfolio.onrender.com/projects/aegischeck/AegisCheck_Source_Pack.zip
- Local verification record: `projects/aegischeck/docs/LOCAL_VERIFICATION.md`
- Verified scope: 17 pytest tests; Python compilation; Node syntax check; local Uvicorn dashboard/login/OpenAPI/static asset smoke test; six built-in API checks returned 6 PASS, 0 FAIL; production-mode startup guard refused startup.
- Not claimed: hosted CI, Docker image build, CodeQL, pip-audit, Gitleaks, deployed service, external DAST, external target scanning or independent pentest.
- Safety boundary: the lab runner tests only its own in-process ASGI app. Intentionally vulnerable routes are for local lab mode and not production.

## TraceLens — Security Event Triage Lab

- Public source: https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/tree/main/projects/tracelens/source
- Rulebook: https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/blob/main/projects/tracelens/source/docs/RULEBOOK.md
- Triage playbook: https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/blob/main/projects/tracelens/source/docs/TRIAGE_PLAYBOOK.md
- Local verification: `projects/tracelens/source/docs/LOCAL_VERIFICATION.md`
- Verified scope: Python 3.11+ standard-library tool; supported Linux SSH/sudo, Windows Security JSONL subset and Nginx combined logs; seven transparent rules; time-window correlations; HTML/JSON/CSV reporting; source-line evidence; best-effort secret redaction; safe HTML escaping.
- Local proof: 27 unit tests; Python compile check; synthetic run parses 26 events, generates 7 alerts (5 HIGH, 2 MEDIUM), 0 parser issues.
- Hosted CI: portfolio workflow passed HTML/link validation, all 27 TraceLens unit tests, source compilation and synthetic output assertions on 28 December 2026: https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/actions/runs/52290781892.
- Not claimed: real incident investigation, enterprise log corpus validation, Wazuh/Splunk/Sentinel experience, production SOC operations, live monitoring, automatic containment, independent security review or production deployment.
- Safety boundary: the fixtures are synthetic and use documentation-reserved IP ranges. Every detection is a review lead, not a compromise verdict.

## Cimet Juku

- Public product: https://cimetjuku.org/
- Evidence type: live education/examination product workflows.
- Internal administration source is private. Do not claim public source or security verification not evidenced by the live product.

## Northstar Ops — React / NestJS inventory platform

- Repository: https://github.com/ayenitestimony20-debug/northstar-ops-
- Main-branch CI: https://github.com/ayenitestimony20-debug/northstar-ops-/actions/runs/52288741168
- Main-branch security: https://github.com/ayenitestimony20-debug/northstar-ops-/actions/runs/52288741177
- Verified scope: public React/TypeScript frontend and NestJS/Prisma API source; reproducible npm lockfile; Prisma client generation and PostgreSQL 18 migrations; API/web type checks; backend unit/API tests; five frontend domain regression tests; PostgreSQL integration tests; production builds; API and web Docker image builds.
- Security evidence: npm audit passed at the high-severity threshold after patched transitive dependencies were pinned; CodeQL and Gitleaks workflows passed on main.
- Not claimed: public deployment, load testing, independent penetration testing, formal compliance certification or vulnerability-free status.
- Functional scope: tenant-scoped authentication and role guards, products/warehouses, stock balances, idempotent adjustments, reservations, transit-based warehouse transfers and append-only stock movement ledger.
- Outstanding product work: supplier purchase orders and partial receipts, role-management UI, stocktake workflow, distributed throttling, refresh-session rotation, structured telemetry, backup/restore drill and external security testing.

## Skills evidence map

| Area | Public/local proof |
|---|---|
| Frontend | Northstar React/TypeScript operations console; AegisCheck accessible HTML/CSS/JS dashboard; Field Service browser console; live Cimet Juku product |
| Backend | Node.js/TypeScript webhook API; NestJS/Prisma Northstar API; Python/FastAPI field-service and AegisCheck APIs |
| Data engineering fundamentals | PostgreSQL transactions, migrations, SQLAlchemy, SQL constraints and Redis-backed queues |
| Application security | JWT, Argon2id, role/object authorization, tenant isolation, HMAC, encrypted secrets, SSRF-aware validation, security test cases |
| Security analysis | TraceLens synthetic log triage; parser coverage checks, transparent detection rules, source-line evidence and analyst dispositions |
| DevOps and CI | Docker and GitHub Actions hosted checks for Webhook, Field Service and Northstar; AegisCheck local verification; TraceLens portfolio CI checks |

No professional employment, certification, external penetration-testing engagement, SOC/SIEM operation or production incident response is represented by these projects.
