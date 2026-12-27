# Architecture

AegisCheck is a small full-stack application-security workbench. The browser console is served by the FastAPI process; it calls versioned JSON endpoints on the same origin. SQLAlchemy provides the persistence boundary, and SQLite is the default local store.

## Request flow

1. The browser signs in with a seeded lab account.
2. FastAPI verifies the password using Argon2id and returns a short-lived, signed JWT.
3. Protected routes validate token signature, issuer, audience and expiry, then reload the user from the database. The database remains authoritative for role and tenant membership.
4. Asset queries include the authenticated user's tenant ID in the database predicate. Administrative routes apply a server-side role check.
5. The security-run endpoint creates a temporary member account and uses an in-process ASGI client to exercise the lab-only vulnerable route and the hardened API route. No external hostname is accepted or contacted.
6. The result is stored as a report and can be reviewed in the browser or through the API.

## Components

- `config.py`: environment settings and production guardrails.
- `database.py` / `models.py`: SQLAlchemy engine, sessions and data model.
- `security.py`: password hashing and JWT creation/validation.
- `main.py`: HTTP routes, dependencies and security headers.
- `lab_runner.py`: deterministic HTTP-based security regression suite.
- `static/`: accessible, responsive browser console.

## Design choices

- The UI holds the access token in memory only; refreshing clears the session.
- The API uses allowlisted Pydantic request models and explicit response objects.
- User role and workspace identity are reloaded from the database after token validation.
- Demo secrets are intentionally fake and have no relationship to real accounts or systems.
- The lab is disabled by default. The app refuses to start with `APP_ENV=production` because it is an isolated training workbench, not a production service.
