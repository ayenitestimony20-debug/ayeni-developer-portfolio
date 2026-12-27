from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .config import Settings
from .database import create_database, get_db, initialise_database
from .demo_data import ensure_demo_data
from .lab_runner import run_security_suite
from .models import Asset, AuditLog, SecurityRun, User
from .schemas import LoginRequest, ProfileUpdate
from .security import create_access_token, decode_access_token, verify_password

STATIC_DIR = Path(__file__).parent / "static"
bearer_scheme = HTTPBearer(auto_error=False)


def create_app(
    database_url: str | None = None,
    lab_mode: bool | None = None,
    app_env: str | None = None,
    jwt_secret: str | None = None,
) -> FastAPI:
    defaults = Settings.from_env()
    settings = Settings(
        app_env=app_env or defaults.app_env,
        lab_mode=defaults.lab_mode if lab_mode is None else lab_mode,
        database_url=database_url or defaults.database_url,
        jwt_secret=jwt_secret or defaults.jwt_secret,
        access_token_minutes=defaults.access_token_minutes,
    )
    settings.validate()

    engine, session_factory = create_database(settings.database_url)
    initialise_database(engine)

    app = FastAPI(
        title="AegisCheck API Security Workbench",
        version="1.0.0",
        description="A localhost-only training workbench for repeatable API authorization and input-handling checks.",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory

    if settings.lab_mode:
        with session_factory() as db:
            ensure_demo_data(db)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        lab_path = request.url.path.startswith("/lab/vulnerable/") or request.url.path.startswith("/api/v1/security/runs")
        if lab_path and not settings.lab_mode:
            response = JSONResponse({"detail": "Not found"}, status_code=404)
        else:
            response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    async def current_user(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
        db: Session = Depends(get_db),
    ) -> User:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(status_code=401, detail="Authentication required", headers={"WWW-Authenticate": "Bearer"})
        try:
            claims = decode_access_token(credentials.credentials, settings)
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="Invalid or expired access token", headers={"WWW-Authenticate": "Bearer"}) from None
        user = db.get(User, str(claims.get("sub", "")))
        if user is None:
            raise HTTPException(status_code=401, detail="Account no longer exists", headers={"WWW-Authenticate": "Bearer"})
        return user

    def admin_user(user: User = Depends(current_user)) -> User:
        if user.role != "admin":
            raise HTTPException(status_code=403, detail="Administrator permission required")
        return user

    def require_lab(request: Request) -> None:
        if not settings.lab_mode:
            raise HTTPException(status_code=404, detail="Not found")
        if settings.app_env != "test" and request.url.hostname not in {"localhost", "127.0.0.1", "::1"}:
            raise HTTPException(status_code=404, detail="The demonstration routes are restricted to localhost")

    @app.get("/health", tags=["Operations"])
    def health() -> dict[str, str]:
        return {"status": "ok", "environment": settings.app_env, "lab_mode": str(settings.lab_mode).lower()}

    @app.post("/api/v1/auth/login", tags=["Authentication"])
    def login(payload: LoginRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
        user = db.scalar(select(User).where(User.email == str(payload.email).lower()))
        if user is None or not verify_password(payload.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Email or password is incorrect")
        return {
            "access_token": create_access_token(user, settings),
            "token_type": "bearer",
            "expires_in": settings.access_token_minutes * 60,
        }

    @app.get("/api/v1/me", tags=["Identity"])
    def read_profile(user: User = Depends(current_user)) -> dict[str, Any]:
        return {
            "id": user.id,
            "email": user.email,
            "display_name": user.display_name,
            "role": user.role,
            "tenant_id": user.tenant_id,
        }

    @app.patch("/api/v1/me", tags=["Identity"])
    def update_profile(
        payload: ProfileUpdate,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        user.display_name = payload.display_name
        db.add(user)
        db.commit()
        return {"id": user.id, "display_name": user.display_name}

    @app.get("/api/v1/assets", tags=["Assets"])
    def list_assets(
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        assets = db.scalars(select(Asset).where(Asset.tenant_id == user.tenant_id).order_by(Asset.name)).all()
        return {"items": [{"id": a.id, "name": a.name, "description": a.description} for a in assets]}

    @app.get("/api/v1/assets/search", tags=["Assets"])
    def search_assets(
        q: str = "",
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if len(q) > 120:
            raise HTTPException(status_code=422, detail="Search query is too long")
        assets = db.scalars(
            select(Asset).where(Asset.tenant_id == user.tenant_id, Asset.name.ilike(f"%{q}%")).order_by(Asset.name)
        ).all()
        return {"items": [{"id": a.id, "name": a.name, "description": a.description} for a in assets]}

    @app.get("/api/v1/assets/{asset_id}", tags=["Assets"])
    def get_asset(
        asset_id: str,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        asset = db.scalar(select(Asset).where(Asset.id == asset_id, Asset.tenant_id == user.tenant_id))
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found")
        return {"id": asset.id, "name": asset.name, "description": asset.description}

    @app.get("/api/v1/admin/audit", tags=["Administration"])
    def admin_audit(
        user: User = Depends(admin_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.tenant_id == user.tenant_id).order_by(AuditLog.created_at.desc())
        ).all()
        return {"items": [{"actor": r.actor_email, "action": r.action, "detail": r.detail} for r in rows]}

    # These endpoints deliberately model insecure patterns for a local training lab.
    @app.get("/lab/vulnerable/assets/search", tags=["Intentionally Vulnerable Lab"])
    def vulnerable_search(
        request: Request,
        q: str = "",
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        require_lab(request)
        if len(q) > 120:
            raise HTTPException(status_code=422, detail="Search query is too long")
        # Deliberately unsafe string interpolation; reachable only in the loopback lab.
        statement = text(
            "SELECT id, tenant_id, name, secret_value FROM assets WHERE name LIKE '%" + q + "%'"
        )
        rows = db.execute(statement).mappings().all()
        return {"items": [dict(row) for row in rows]}


    @app.get("/lab/vulnerable/assets/{asset_id}", tags=["Intentionally Vulnerable Lab"])
    def vulnerable_asset(
        asset_id: str,
        request: Request,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        require_lab(request)
        asset = db.get(Asset, asset_id)  # Deliberately missing tenant ownership predicate.
        if asset is None:
            raise HTTPException(status_code=404, detail="Asset not found")
        return {"id": asset.id, "tenant_id": asset.tenant_id, "name": asset.name, "secret_value": asset.secret_value}

    @app.get("/lab/vulnerable/admin/audit", tags=["Intentionally Vulnerable Lab"])
    def vulnerable_audit(
        request: Request,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        require_lab(request)
        rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc())).all()  # No role or tenant check.
        return {"items": [{"tenant_id": r.tenant_id, "actor": r.actor_email, "action": r.action} for r in rows]}

    @app.get("/lab/vulnerable/profile", tags=["Intentionally Vulnerable Lab"])
    def vulnerable_profile(
        request: Request,
        user: User = Depends(current_user),
    ) -> dict[str, str]:
        require_lab(request)
        return {"id": user.id, "email": user.email, "tenant_id": user.tenant_id, "role": user.role, "password_hash": user.password_hash}

    @app.patch("/lab/vulnerable/profile", tags=["Intentionally Vulnerable Lab"])
    async def vulnerable_profile_update(
        request: Request,
        user: User = Depends(current_user),
        db: Session = Depends(get_db),
    ) -> dict[str, str]:
        require_lab(request)
        payload = await request.json()
        # Deliberately mass-assigns fields the client must never control.
        for key in ("display_name", "role", "tenant_id"):
            if key in payload:
                setattr(user, key, str(payload[key]))
        db.add(user)
        db.commit()
        return {"id": user.id, "role": user.role, "tenant_id": user.tenant_id}

    @app.post("/api/v1/security/runs", tags=["Security Verification"])
    async def create_security_run(
        request: Request,
        user: User = Depends(admin_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        if not settings.lab_mode:
            raise HTTPException(status_code=404, detail="Security lab is disabled")
        report = await run_security_suite(request.app, db, settings)
        db.add(SecurityRun(id=report["id"], created_by=user.id, summary_json=json.dumps(report)))
        db.commit()
        return report

    @app.get("/api/v1/security/runs", tags=["Security Verification"])
    def list_security_runs(
        user: User = Depends(admin_user),
        db: Session = Depends(get_db),
    ) -> dict[str, Any]:
        runs = db.scalars(
            select(SecurityRun).where(SecurityRun.created_by == user.id).order_by(SecurityRun.created_at.desc()).limit(20)
        ).all()
        return {"items": [json.loads(run.summary_json) for run in runs]}

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    if not settings.lab_mode:
        original_openapi = app.openapi

        def openapi_without_lab() -> dict[str, Any]:
            schema = original_openapi()
            schema.get("paths", {}).pop("/lab/vulnerable/assets/{asset_id}", None)
            schema.get("paths", {}).pop("/lab/vulnerable/assets/search", None)
            schema.get("paths", {}).pop("/lab/vulnerable/admin/audit", None)
            schema.get("paths", {}).pop("/lab/vulnerable/profile", None)
            schema.get("paths", {}).pop("/api/v1/security/runs", None)
            return schema

        app.openapi = openapi_without_lab  # type: ignore[method-assign]

    return app


app = create_app()
