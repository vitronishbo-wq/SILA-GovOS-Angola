"""Idempotent RBAC roles & role_permissions bootstrap aligned with ROLE_MATRIX (30 pairs)

Revision ID: 0008_role_permission_bootstrap
Revises: 0007_media_assets_persistence
Create Date: 2026-12-28

Active Alembic linear chain in backend/alembic/versions/:
  0001_initial_foundation -> 0002_metadata_crosslink_jobs -> 0003_metadata_ver_append_only ->
  0004_abac_clearance -> 0005_audit_events_append_only -> 0006_dossiers_triage ->
  0007_media_assets_persistence -> 0008_role_permission_bootstrap.

Frozen snapshot matching backend/app/security.py:ROLE_MATRIX and server/core.ts:ROLES:
  - administrator: 13 permissions
  - analyst:       10 permissions
  - auditor:        7 permissions
  Total:           30 (role_id, permission) pairs.

Notes:
  - Inserts are fully idempotent via ON CONFLICT DO NOTHING (zero extension dependency).
  - Deterministic UUIDv5 IDs allow safe, surgical downgrade() removing only rows seeded
    by this revision without touching pre-existing rows or deleting from `roles`
    (which are referenced by `users.role_id`).
  - Zero destructive drops. Zero changes to historical migrations 0001..0007.
"""
from __future__ import annotations

import uuid
from alembic import op

revision = "0008_role_permission_bootstrap"
down_revision = "0007_media_assets_persistence"
branch_labels = None
depends_on = None

SEED_NAMESPACE = uuid.UUID("7f3d4b8c-9e2a-4c61-b5d0-8e1a2f4c9d30")

SEED_ROLES: tuple[tuple[str, str], ...] = (
    ("administrator", "Administrador do Sistema"),
    ("analyst", "Analista Autorizado"),
    ("auditor", "Auditor de Segurança"),
)

SEED_ROLE_PERMISSIONS: tuple[tuple[str, str], ...] = (
    # administrator (13)
    ("administrator", "shell:access"),
    ("administrator", "search:execute"),
    ("administrator", "documents:read"),
    ("administrator", "media:ingest"),
    ("administrator", "audit:read"),
    ("administrator", "audit:read:global"),
    ("administrator", "access:read"),
    ("administrator", "system:read"),
    ("administrator", "metadata:read"),
    ("administrator", "metadata:write"),
    ("administrator", "crosslink:execute"),
    ("administrator", "jobs:read"),
    ("administrator", "jobs:cancel"),
    # analyst (10)
    ("analyst", "shell:access"),
    ("analyst", "search:execute"),
    ("analyst", "documents:read"),
    ("analyst", "media:ingest"),
    ("analyst", "system:read"),
    ("analyst", "metadata:read"),
    ("analyst", "metadata:write"),
    ("analyst", "crosslink:execute"),
    ("analyst", "jobs:read"),
    ("analyst", "jobs:cancel"),
    # auditor (7)
    ("auditor", "shell:access"),
    ("auditor", "audit:read"),
    ("auditor", "audit:read:global"),
    ("auditor", "access:read"),
    ("auditor", "system:read"),
    ("auditor", "metadata:read"),
    ("auditor", "jobs:read"),
)


def _seed_permission_uuid(role_id: str, permission: str) -> str:
    return str(uuid.uuid5(SEED_NAMESPACE, f"{role_id}:{permission}"))


def _sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def upgrade() -> None:
    for role_id, label in SEED_ROLES:
        op.execute(
            f"INSERT INTO roles (id, label) "
            f"VALUES ({_sql_literal(role_id)}, {_sql_literal(label)}) "
            f"ON CONFLICT (id) DO NOTHING;"
        )

    for role_id, permission in SEED_ROLE_PERMISSIONS:
        row_id = _seed_permission_uuid(role_id, permission)
        op.execute(
            f"INSERT INTO role_permissions (id, role_id, permission) "
            f"VALUES ({_sql_literal(row_id)}, {_sql_literal(role_id)}, {_sql_literal(permission)}) "
            f"ON CONFLICT (role_id, permission) DO NOTHING;"
        )


def downgrade() -> None:
    # Delete strictly rows seeded with this revision's deterministic UUIDv5 IDs.
    # Never delete from `roles` (referenced by `users.role_id`).
    for role_id, permission in SEED_ROLE_PERMISSIONS:
        row_id = _seed_permission_uuid(role_id, permission)
        op.execute(
            f"DELETE FROM role_permissions "
            f"WHERE id = {_sql_literal(row_id)} "
            f"AND role_id = {_sql_literal(role_id)} "
            f"AND permission = {_sql_literal(permission)};"
        )
