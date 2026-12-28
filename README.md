# Ayeni Testimony — Software Engineering Portfolio

A static portfolio documenting independently built full-stack, frontend and application-security projects. Each project separates source availability, local tests, hosted CI/security evidence and deployment status.

## Featured work

- **Webhook Delivery Console:** public TypeScript/Node.js webhook service with idempotent ingestion, transactional outbox, asynchronous delivery, bounded retries, HMAC signatures, encrypted destination secrets and SSRF-aware URL validation. Hosted PostgreSQL/Redis CI, Docker build and security workflow checks passed. Not externally deployed.
- **Field Service Operations:** FastAPI workflow application for service requests, technician dispatch, checklists, parts usage, SLA visibility and customer sign-off. 21 local SQLite workflow/authorization tests pass. Hosted PostgreSQL 18 migration, dispatch and inventory concurrency tests, JavaScript syntax and Docker build passed on main. Main-branch CodeQL, dependency audit and Gitleaks security scans passed. API not publicly deployed.
- **Northstar Ops:** React/TypeScript and NestJS/Prisma multi-warehouse inventory platform with tenant-scoped authorization, idempotent stock operations, PostgreSQL ledger constraints, reservations and transfers. Main-branch CI passed Prisma generation/migrations, API/web type checks, unit/API tests, PostgreSQL integration tests, production builds and both Docker image builds. Main-branch security checks passed npm audit, CodeQL and Gitleaks. Not publicly deployed or independently penetration-tested.
- **AegisCheck — API Security Workbench:** local-first FastAPI/SQLAlchemy and HTML/CSS/JavaScript application comparing six intentionally vulnerable API patterns with hardened behavior. 17 local tests passed; fresh-database Uvicorn smoke test passed; built-in checks returned 6/6. [Public source](projects/aegischeck/) and source ZIP are included in this repository. No hosted CI, Docker build, external DAST or independent pentest is claimed.
- **TraceLens — Security Event Triage Lab:** dependency-free Python workbench for local Linux authentication, Windows Security JSONL and Nginx access-log investigation. Parses and normalizes events, applies seven transparent correlation rules, and writes evidence-linked HTML/JSON/CSV reports. 27 local tests passed; the synthetic demonstration parsed 26 events and generated 7 alerts with no parser issues. [Public source](projects/tracelens/source/) includes rules, analyst playbook, limitations and synthetic fixtures. It is not a production SIEM/EDR and no real incident is claimed.
- **Cimet Juku:** education and examination product work covering curated bi-weekly assessments, exam access, student administration and results workflows. The live product is public; internal administration source is private and is not presented as public code.

## Skills demonstrated in project work

- **Frontend:** semantic HTML, responsive CSS, JavaScript, React, accessible controls and browser workflows.
- **Backend:** TypeScript/Node.js/Express, NestJS, Python/FastAPI, REST APIs, SQL, PostgreSQL, Prisma, Redis, migrations, transactions and data constraints.
- **Application security and security analysis:** authentication, role/object-level authorization, tenant isolation, Argon2id, JWT, encrypted secrets, HMAC signatures, SSRF-aware destination validation, API security regression testing and local log-triage rule design.
- **Delivery:** unit/integration tests, GitHub Actions, Docker, CodeQL, dependency auditing and secret scanning. Verification depth differs by project and is documented in [PROJECT_EVIDENCE.md](PROJECT_EVIDENCE.md).

## Evidence standard

A configured scanner is not called a clean result until it has run and findings are reviewed. SQLite tests do not prove PostgreSQL locking correctness. A repository does not imply a production deployment. No independent penetration test, load test or compliance certification is claimed.

## Deployment

This is a static site and does not need an application server or database. Render hosts the portfolio site at:

https://ayeni-developer-portfolio.onrender.com

The existing Cimet Juku deployment is separate and is not modified by this portfolio.
