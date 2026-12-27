from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Asset, AuditLog, Tenant, User
from .security import hash_password

DEMO_ACCOUNTS = {
    "admin@example.com": "AdminOnly!2026",
    "analyst@example.com": "MemberOnly!2026",
    "admin-b@example.com": "SecondAdmin!2026",
}


def ensure_demo_data(db: Session) -> None:
    tenants = {
        "tenant-a": "Northwind Demonstration Workspace",
        "tenant-b": "Contoso Demonstration Workspace",
    }
    for tenant_id, name in tenants.items():
        if db.get(Tenant, tenant_id) is None:
            db.add(Tenant(id=tenant_id, name=name))

    db.flush()

    users = [
        ("user-admin-a", "tenant-a", "admin@example.com", "Workspace Administrator", "AdminOnly!2026", "admin"),
        ("user-member-a", "tenant-a", "analyst@example.com", "Security Analyst", "MemberOnly!2026", "member"),
        ("user-admin-b", "tenant-b", "admin-b@example.com", "Second Workspace Administrator", "SecondAdmin!2026", "admin"),
    ]
    for user_id, tenant_id, email, display_name, password, role in users:
        if db.get(User, user_id) is None:
            db.add(
                User(
                    id=user_id,
                    tenant_id=tenant_id,
                    email=email,
                    display_name=display_name,
                    password_hash=hash_password(password),
                    role=role,
                )
            )

    assets = [
        ("asset-a-001", "tenant-a", "Laptop Inventory", "Northwind endpoint inventory example.", "DEMO-SECRET-NORTHWIND"),
        ("asset-b-001", "tenant-b", "Payroll Data Service", "Contoso payroll service example.", "DEMO-SECRET-CONTOSO"),
    ]
    for asset_id, tenant_id, name, description, secret_value in assets:
        if db.get(Asset, asset_id) is None:
            db.add(
                Asset(
                    id=asset_id,
                    tenant_id=tenant_id,
                    name=name,
                    description=description,
                    secret_value=secret_value,
                )
            )

    if db.scalar(select(AuditLog.id).limit(1)) is None:
        db.add_all(
            [
                AuditLog(tenant_id="tenant-a", actor_email="admin@example.com", action="asset.created", detail="Created Laptop Inventory"),
                AuditLog(tenant_id="tenant-b", actor_email="admin-b@example.com", action="asset.created", detail="Created Payroll Data Service"),
            ]
        )

    db.commit()
