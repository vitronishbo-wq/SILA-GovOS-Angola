"""Enforce append-only trigger and outcome CHECK constraint on audit_events table

Revision ID: 0005_audit_events_append_only
Revises: 0004_abac_clearance
Create Date: 2026-12-26
"""
from __future__ import annotations

from alembic import op

revision = "0005_audit_events_append_only"
down_revision = "0004_abac_clearance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM pg_constraint
                WHERE conname = 'chk_audit_events_outcome'
                  AND conrelid = 'public.audit_events'::regclass
            ) THEN
                ALTER TABLE audit_events
                    ADD CONSTRAINT chk_audit_events_outcome
                    CHECK (outcome IN ('ALLOWED', 'DENIED', 'INFO'));
            END IF;
        END
        $$;
        """
    )
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_events_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events is append-only: % is forbidden', TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_events_append_only
        BEFORE UPDATE OR DELETE ON audit_events
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_events_mutation();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_events_append_only ON audit_events;")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_events_mutation();")
    op.execute("ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS chk_audit_events_outcome;")
