"""Enforce append-only immutability trigger on metadata_versions table

Revision ID: 0003_metadata_ver_append_only
Revises: 0002_metadata_crosslink_jobs
Create Date: 2026-12-25
"""
from __future__ import annotations

from alembic import op

revision = "0003_metadata_ver_append_only"
down_revision = "0002_metadata_crosslink_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_metadata_versions_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'metadata_versions is append-only: % is forbidden', TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_metadata_versions_append_only
        BEFORE UPDATE OR DELETE ON metadata_versions
        FOR EACH ROW
        EXECUTE FUNCTION prevent_metadata_versions_mutation();
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_metadata_versions_append_only ON metadata_versions;")
    op.execute("DROP FUNCTION IF EXISTS prevent_metadata_versions_mutation();")
