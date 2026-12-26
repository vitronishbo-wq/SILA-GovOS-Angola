"""Candidate ABAC/MAC subject_clearances schema (NOT active in Alembic versions/)

Revision ID: 0004_abac_clearance
Revises: 0003_metadata_ver_append_only
Create Date: 2026-12-25

STATUS: CANDIDATE ONLY — DO NOT move into backend/alembic/versions/ until:
  1. ADR for SqlAlchemyDraftClearanceProvider._parse_rows is approved.
  2. scripts/verify_migrations_0004_dryrun.sh passes against ephemeral PostgreSQL 16.
  3. Explicit authorization is granted to advance the Alembic head past
     0003_metadata_ver_append_only (protected dry-run script asserts head ==
     0003_metadata_ver_append_only on DB A).

Source of truth: schemas/migrations_draft/0004_abac_clearance.sql
Target PostgreSQL: 13+ (staging target: postgres:16-alpine) for native
gen_random_uuid() and isfinite(TIMESTAMPTZ).
Never apply to production/Neon without explicit change approval.
"""
from __future__ import annotations

from alembic import op

revision = "0004_abac_clearance"
down_revision = "0003_metadata_ver_append_only"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS subject_clearances (
            id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            clearance_rank SMALLINT NOT NULL CHECK (clearance_rank BETWEEN 1 AND 4),
            compartment_code VARCHAR(64) NULL CHECK (
                compartment_code IS NULL
                OR compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'
            ),
            is_break_glass BOOLEAN NOT NULL DEFAULT FALSE,
            granted_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            reason_ref VARCHAR(160) NOT NULL CHECK (length(btrim(reason_ref)) >= 4),
            granted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            expires_at_utc TIMESTAMPTZ NULL,
            revoked_at_utc TIMESTAMPTZ NULL,

            CONSTRAINT chk_subject_clearances_break_glass_expiry
                CHECK (NOT is_break_glass OR expires_at_utc IS NOT NULL),
            CONSTRAINT chk_subject_clearances_break_glass_reason
                CHECK (NOT is_break_glass OR length(btrim(reason_ref)) >= 4),
            CONSTRAINT chk_subject_clearances_expiry_after_grant
                CHECK (expires_at_utc IS NULL OR expires_at_utc > granted_at_utc),
            CONSTRAINT chk_subject_clearances_revoked_after_grant
                CHECK (revoked_at_utc IS NULL OR revoked_at_utc >= granted_at_utc),
            CONSTRAINT chk_subject_clearances_no_self_grant
                CHECK (user_id <> granted_by_user_id),
            CONSTRAINT chk_subject_clearances_finite_timestamps
                CHECK (
                    isfinite(granted_at_utc)
                    AND (expires_at_utc IS NULL OR isfinite(expires_at_utc))
                    AND (revoked_at_utc IS NULL OR isfinite(revoked_at_utc))
                )
        );
        """
    )
    op.execute(
        """
        COMMENT ON TABLE subject_clearances IS
            'Credenciações MAC/ABAC e compartimentos com expiração e revogação (candidata 0004_abac_clearance).';
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_subject_clearances_active_user
            ON subject_clearances (user_id, compartment_code, expires_at_utc)
            WHERE revoked_at_utc IS NULL;
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_subject_clearances_granted_by
            ON subject_clearances (granted_by_user_id, granted_at_utc);
        """
    )


def downgrade() -> None:
    # Explicit non-CASCADE reversal mirroring scripts/verify_migrations_0004_dryrun.sh
    op.execute("DROP INDEX IF EXISTS ix_subject_clearances_granted_by;")
    op.execute("DROP INDEX IF EXISTS ix_subject_clearances_active_user;")
    op.execute("DROP TABLE IF EXISTS subject_clearances;")
