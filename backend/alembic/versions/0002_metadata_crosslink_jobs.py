"""Add metadata_records, metadata_versions, and task_jobs tables

Revision ID: 0002_metadata_crosslink_jobs
Revises: 0001_initial_foundation
Create Date: 2026-12-25
"""
from __future__ import annotations

import uuid
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_metadata_crosslink_jobs"
down_revision = "0001_initial_foundation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metadata_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, default=uuid.uuid4),
        sa.Column("record_key", sa.String(length=120), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("entity_ref", sa.String(length=120), nullable=False),
        sa.Column("provenance", sa.String(length=160), nullable=False),
        sa.Column("source_ref", sa.String(length=160), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=True),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tags_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("attributes_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("archived", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_by", sa.String(length=120), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
    )
    op.create_index("ix_metadata_records_record_key", "metadata_records", ["record_key"])
    op.create_index("ix_metadata_records_entity_type", "metadata_records", ["entity_type"])
    op.create_index("ix_metadata_records_entity_ref", "metadata_records", ["entity_ref"])
    op.create_index("ix_metadata_records_window_start", "metadata_records", ["window_start"])
    op.create_index("ix_metadata_records_window_end", "metadata_records", ["window_end"])
    op.create_index("ix_metadata_records_archived", "metadata_records", ["archived"])

    op.create_table(
        "metadata_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, default=uuid.uuid4),
        sa.Column(
            "record_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("metadata_records.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("change_type", sa.String(length=24), nullable=False),
        sa.Column("snapshot_json", sa.Text(), nullable=False),
        sa.Column("changed_by", sa.String(length=120), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("record_id", "version", name="uq_metadata_record_version"),
    )
    op.create_index("ix_metadata_versions_record_id", "metadata_versions", ["record_id"])

    op.create_table(
        "task_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, default=uuid.uuid4),
        sa.Column("job_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("progress", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("result_json", sa.Text(), nullable=True),
    )
    op.create_index("ix_task_jobs_job_type", "task_jobs", ["job_type"])
    op.create_index("ix_task_jobs_status", "task_jobs", ["status"])


def downgrade() -> None:
    op.drop_table("task_jobs")
    op.drop_table("metadata_versions")
    op.drop_table("metadata_records")
