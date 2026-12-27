# Threat model

## Scope

The application demonstrates security flaws inside its own seeded, local training API. It is not designed to scan remote websites or arbitrary IP addresses. The vulnerable routes are disabled when lab mode is off, and the application refuses all production startup. Docker Compose binds the service to `127.0.0.1` only.

## Assets

- Tenant-isolated asset records and demonstration secret fields.
- User credentials and password hashes.
- User role and tenant membership.
- Tenant audit events.
- Security-run evidence and test history.

## Trust boundaries

- Browser to FastAPI: all browser input is untrusted.
- JWT to current account: claims identify the subject, but the database provides current role and tenant state.
- Tenant boundary: each object query must apply tenant scope in the database.
- Lab route boundary: vulnerable examples must remain unavailable outside a local lab environment.

## Abuse cases and controls

| Abuse case | Demonstration flaw | Hardened control | Regression evidence |
|---|---|---|---|
| Read another workspace's asset by changing an ID | Unscoped object lookup | Tenant-scoped SQL predicate | API1-BOLA |
| Call an admin audit endpoint as a member | Missing function-level authorization | Server-side role dependency | API5-BFLA |
| Read a password hash from a profile response | Serializing internal object fields | Explicit response allowlist | API3-EXPOSURE |
| Change role or tenant in a profile patch | Mass assignment | Request model forbids unapproved properties | API3-MASS-ASSIGNMENT |
| Change SQL logic through a search parameter | String-built SQL | SQLAlchemy bound expression | SQLI-PARAMETERIZATION |
| Call a protected route without a token | Missing authentication | JWT validation and account lookup | API2-AUTH |

## Residual risks

This is an educational sample, not a production identity platform. It does not implement MFA, account recovery, a distributed rate limiter, centralized secrets management, external DAST, production monitoring or an independent penetration test. SQLite is intended for local demonstration only. Production use would require a reviewed deployment architecture, managed database, secret rotation, session revocation strategy and operational controls.
