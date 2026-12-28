"""Seed canonical application roles and permissions.

Revision ID: 0008_role_permission_bootstrap
Revises: 0007_media_assets_persistence
"""
from __future__ import annotations

import uuid

from alembic import op
import sqlalchemy as sa


revision = "0008_role_permission_bootstrap"
down_revision = "0007_media_assets_persistence"
branch_labels = None
depends_on = None


ROLE_MATRIX: dict[str, tuple[str, tuple[str, ...]]] = {
    "administrator": (
        "Administrador do Sistema",
        (
            "shell:access", "search:execute", "documents:read", "media:ingest",
            "audit:read", "audit:read:global", "access:read", "system:read",
            "metadata:read", "metadata:write", "crosslink:execute", "jobs:read",
            "jobs:cancel",
        ),
    ),
    "analyst": (
        "Analista Autorizado",
        (
            "shell:access", "search:execute", "documents:read", "media:ingest",
            "system:read", "metadata:read", "metadata:write", "crosslink:execute",
            "jobs:read", "jobs:cancel",
        ),
    ),
    "auditor": (
        "Auditor de Segurança",
        (
            "shell:access", "audit:read", "audit:read:global", "access:read",
            "system:read", "metadata:read",
        ),
    ),
}


def upgrade() -> None:
    bind = op.get_bind()
    roles = sa.table("roles", sa.column("id", sa.String()), sa.column("label", sa.String()))
    permissions = sa.table(
        "role_permissions",
        sa.column("id", sa.Uuid()),
        sa.column("role_id", sa.String()),
        sa.column("permission", sa.String()),
    )

    for role_id, (label, canonical_permissions) in ROLE_MATRIX.items():
        existing = bind.execute(
            sa.select(sa.literal_column("id")).select_from(roles).where(roles.c.id == role_id)
        ).first()
        if existing is None:
            bind.execute(roles.insert().values(id=role_id, label=label))

        existing_permissions = {
            row[0]
            for row in bind.execute(
                sa.select(permissions.c.permission).where(permissions.c.role_id == role_id)
            )
        }
        for permission in canonical_permissions:
            if permission not in existing_permissions:
                bind.execute(
                    permissions.insert().values(
                        id=uuid.uuid4(),
                        role_id=role_id,
                        permission=permission,
                    )
                )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text(
            "DELETE FROM role_permissions "
            "WHERE role_id IN ('administrator', 'analyst', 'auditor')"
        )
    )
