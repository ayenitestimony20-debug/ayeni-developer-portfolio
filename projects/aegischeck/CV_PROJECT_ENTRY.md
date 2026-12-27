# CV project entry — AegisCheck

**AegisCheck — API Security Verification Workbench** | Python, FastAPI, SQLAlchemy, HTML, CSS, JavaScript, JWT, Argon2id, pytest

Built a local-first full-stack workbench that compares deliberately vulnerable API routes with hardened implementations across six repeatable scenarios: BOLA, BFLA, sensitive-property exposure, mass assignment, SQL injection and missing authentication. Implemented tenant-scoped data access, role enforcement, short-lived JWT validation, Argon2id password hashing, an accessible browser dashboard and saved security reports. Verified with 17 local tests, a fresh-database Uvicorn smoke test and six passing built-in API checks.

**Public source:** https://github.com/ayenitestimony20-debug/ayeni-developer-portfolio/tree/main/projects/aegischeck

**Evidence boundary:** locally tested only. No hosted CI, Docker image build, CodeQL, dependency audit, Gitleaks, external DAST, external target scanning, independent penetration test or production deployment is claimed. This is a local training workbench, not a general-purpose scanner or OWASP compliance certification.
