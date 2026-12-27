from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Settings:
    app_env: str = "development"
    lab_mode: bool = False
    database_url: str = "sqlite:///./aegischeck.db"
    jwt_secret: str = "local-demo-only-change-this-secret-before-use-2026"
    access_token_minutes: int = 15

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            app_env=os.getenv("APP_ENV", "development").strip().lower(),
            lab_mode=os.getenv("LAB_MODE", "false").strip().lower() in {"1", "true", "yes"},
            database_url=os.getenv("DATABASE_URL", "sqlite:///./aegischeck.db"),
            jwt_secret=os.getenv(
                "JWT_SECRET", "local-demo-only-change-this-secret-before-use-2026"
            ),
            access_token_minutes=int(os.getenv("ACCESS_TOKEN_MINUTES", "15")),
        )

    def validate(self) -> None:
        if self.app_env == "production" and self.lab_mode:
            raise RuntimeError("Lab vulnerabilities must never be enabled in production.")
        if self.app_env == "production":
            raise RuntimeError("AegisCheck is a local training workbench and does not support production deployment.")
        if self.access_token_minutes < 1 or self.access_token_minutes > 60:
            raise RuntimeError("ACCESS_TOKEN_MINUTES must be between 1 and 60.")
