# Project evidence register

Verification reviewed on 27 December 2026. This register distinguishes source availability, local checks, hosted CI/security checks and deployment.

## Webhook Delivery Console

- Source: https://github.com/ayenitestimony20-debug/webhook-delivery-console
- Hosted CI: https://github.com/ayenitestimony20-debug/webhook-delivery-console/actions/runs/51867559366
- Main-branch security: https://github.com/ayenitestimony20-debug/webhook-delivery-console/actions/runs/51867709821
- Verified scope: PostgreSQL/Redis integration, idempotent event ingestion, transactional outbox, retry worker, HMAC signing, encrypted destination secrets, SSRF-aware destination checks, Docker build, CodeQL, dependency audit and Gitleaks.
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

## Cimet Juku

- Public product: https://cimetjuku.org/
- Evidence type: live education/examination product workflows.
- Internal administration source is private. Do not claim public source or security verification not evidenced by the live product.

## Northstar Ops — excluded pending completion

- Repository: https://github.com/ayenitestimony20-debug/northstar-ops-
- The public main branch has not been confirmed to contain the full source tree and reproducible lockfile. A previous hosted source-restore run passed dependency installation, Prisma generation/migration, type checks, unit tests, PostgreSQL integration tests, production builds and both Docker builds, but failed during its final push. The subsequent bootstrap workflow is currently failing before source publication.
- It is excluded from the portfolio and CV until the complete source tree is public on main and fresh main-branch CI/security checks pass.

## Skills evidence map

| Area | Public/local proof |
|---|---|
| Frontend | AegisCheck accessible HTML/CSS/JS dashboard; Field Service browser console; live Cimet Juku product |
| Backend | Node.js/TypeScript webhook API; Python/FastAPI field-service and AegisCheck APIs |
| Data engineering fundamentals | PostgreSQL transactions, migrations, SQLAlchemy, SQL constraints and Redis-backed queues |
| Application security | JWT, Argon2id, role/object authorization, tenant isolation, HMAC, encrypted secrets, SSRF-aware validation, security test cases |
| DevOps and CI | Docker and GitHub Actions hosted checks for Webhook/Field Service; AegisCheck has local verification and workflow templates only |

No professional employment, certification, external penetration-testing engagement, SOC/SIEM operation or production incident response is represented by these projects.
