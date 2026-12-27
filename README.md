# Ayeni Testimony — Software Engineering Portfolio

A static portfolio documenting independently built full-stack and application-security projects. Each project distinguishes source availability, local tests, hosted CI/security evidence and deployment status.

## Featured work

- **Webhook Delivery Console:** public TypeScript/Node.js webhook service with idempotent ingestion, transactional outbox, asynchronous delivery, bounded retries, HMAC signatures, encrypted destination secrets and SSRF-aware URL validation. Hosted PostgreSQL/Redis CI, Docker build and security workflow checks passed. Not externally deployed.
- **Northstar Ops:** multi-warehouse inventory platform with reservations, stock transfers, idempotent stock movements and tenant-scoped access. The original source archive is SHA-256 verified and the complete hosted restoration pipeline is in progress. Do not treat it as fully verified until lockfile install, type-check, PostgreSQL integration tests and both Docker builds pass.
- **Field Service Operations:** FastAPI workflow application for service requests, technician dispatch, checklists, parts usage, SLA visibility and customer sign-off. 21 local SQLite workflow/authorization tests pass. Hosted PostgreSQL 18 migration, dispatch and inventory concurrency tests, JS syntax and Docker build passed on the tested dependency-update branch. Main-branch CodeQL, pip-audit and Gitleaks security scans passed. API not publicly deployed.
- **Cimet Juku:** education and examination product work covering curated bi-weekly assessments, exam access, student administration and results workflows. The existing education product is separate from the portfolio deployments.

## Evidence standard

A configured scanner is not called a clean result until it has run and findings are reviewed. SQLite tests do not prove PostgreSQL locking correctness. A repository does not imply a production deployment. No independent penetration test, load test or compliance certification is claimed.

## Deployment

This is a static site. It does not need an application server or database. Render hosts the portfolio site at:

https://ayeni-developer-portfolio.onrender.com

The existing Cimet Juku deployment is separate and is not modified by this portfolio.
