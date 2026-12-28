"""Incremental durable media persistence schema (media_assets, compartments, attestations)

Revision ID: 0007_media_assets_persistence
Revises: 0006_dossiers_triage
Create Date: 2026-12-27

Active Alembic linear chain in backend/alembic/versions/:
  0001_initial_foundation -> 0002_metadata_crosslink_jobs -> 0003_metadata_ver_append_only ->
  0004_abac_clearance -> 0005_audit_events_append_only -> 0006_dossiers_triage ->
  0007_media_assets_persistence.

Target PostgreSQL: 13+ (staging/CI target: postgres:16-alpine) for native
isfinite(TIMESTAMPTZ) and JSONB operators.
All foreign keys use ON DELETE RESTRICT. Zero TEXT[] columns. Zero CASCADE. Zero triggers.

NOTE: Never stores raw binary payloads or public URLs in SQL. Object references
must match content-addressable storage keys (<2hex>/<sha256>), and
`storage_status = 'PERSISTED'` requires `read_back_verified = TRUE`.
Automatic promotion is prohibited in Stage 1 (`promotion_allowed = FALSE`).
"""
from __future__ import annotations

from alembic import op

revision = "0007_media_assets_persistence"
down_revision = "0006_dossiers_triage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. media_assets
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS media_assets (
            asset_id VARCHAR(80) PRIMARY KEY,
            filename VARCHAR(220) NOT NULL,
            media_kind VARCHAR(16) NOT NULL,
            asset_origin VARCHAR(16) NOT NULL,
            storage_status VARCHAR(16) NOT NULL,
            storage_backend VARCHAR(64) NOT NULL,
            object_key VARCHAR(128) NULL,
            sha256 CHAR(64) NOT NULL,
            byte_size BIGINT NOT NULL,
            mime_verified VARCHAR(128) NULL,
            read_back_verified BOOLEAN NOT NULL DEFAULT FALSE,
            processing_status VARCHAR(24) NOT NULL,
            extraction_status VARCHAR(24) NOT NULL,
            ocr_status VARCHAR(24) NULL,
            transcription_status VARCHAR(24) NULL,
            extractor_mode VARCHAR(16) NOT NULL,
            extractor_name VARCHAR(80) NOT NULL,
            extractor_version VARCHAR(40) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            promotion_allowed BOOLEAN NOT NULL DEFAULT FALSE,
            provenance_json JSONB NOT NULL,
            technical_metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
            error_code VARCHAR(64) NULL,
            error_detail VARCHAR(500) NULL,
            created_by_user_id UUID NULL,
            created_by_actor VARCHAR(120) NOT NULL,
            job_id UUID NULL,
            received_audit_event_id UUID NULL,
            stored_audit_event_id UUID NULL,
            received_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            finished_at_utc TIMESTAMPTZ NULL,

            CONSTRAINT chk_media_assets_id_format
                CHECK (asset_id ~ '^asset-[a-f0-9]{16,64}$'),
            CONSTRAINT chk_media_assets_filename_nonempty
                CHECK (length(btrim(filename)) > 0),
            CONSTRAINT chk_media_assets_kind
                CHECK (media_kind IN ('PDF','IMAGE','audio','VIDEO')),
            CONSTRAINT chk_media_assets_origin
                CHECK (asset_origin IN ('ORIGINAL','SYNTHETIC')),
            CONSTRAINT chk_media_assets_storage_status
                CHECK (storage_status IN ('PERSISTED','EPHEMERAL','FAILED')),
            CONSTRAINT chk_media_assets_storage_backend_nonempty
                CHECK (length(btrim(storage_backend)) > 0),
            CONSTRAINT chk_media_assets_sha256_format
                CHECK (sha256 ~ '^[a-f0-9]{64}$'),
            CONSTRAINT chk_media_assets_byte_size_positive
                CHECK (byte_size > 0),
            CONSTRAINT chk_media_assets_object_key_cas
                CHECK (
                    object_key IS NULL
                    OR object_key = substring(sha256, 1, 2) || '/' || sha256
                ),
            CONSTRAINT chk_media_assets_persisted_verified
                CHECK (
                    storage_status <> 'PERSISTED'
                    OR (object_key IS NOT NULL AND read_back_verified = TRUE)
                ),
            CONSTRAINT chk_media_assets_processing_status
                CHECK (
                    processing_status IN (
                        'RECEIVED','STORED','COMPLETED','PARTIAL',
                        'UNAVAILABLE','NOT_CONFIGURED','FAILED','COMPENSATED'
                    )
                ),
            CONSTRAINT chk_media_assets_extraction_status
                CHECK (
                    extraction_status IN (
                        'COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED'
                    )
                ),
            CONSTRAINT chk_media_assets_ocr_status
                CHECK (
                    ocr_status IS NULL
                    OR ocr_status IN (
                        'COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED'
                    )
                ),
            CONSTRAINT chk_media_assets_transcription_status
                CHECK (
                    transcription_status IS NULL
                    OR transcription_status IN (
                        'COMPLETED','PARTIAL','UNAVAILABLE','NOT_CONFIGURED','FAILED'
                    )
                ),
            CONSTRAINT chk_media_assets_extractor_mode
                CHECK (extractor_mode IN ('REAL','DEMO','NONE')),
            CONSTRAINT chk_media_assets_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_media_assets_synthetic_origin
                CHECK (is_synthetic = (asset_origin = 'SYNTHETIC')),
            CONSTRAINT chk_media_assets_promotion_blocked
                CHECK (promotion_allowed = FALSE),
            CONSTRAINT chk_media_assets_provenance_object
                CHECK (jsonb_typeof(provenance_json) = 'object'),
            CONSTRAINT chk_media_assets_technical_object
                CHECK (jsonb_typeof(technical_metadata_json) = 'object'),
            CONSTRAINT chk_media_assets_actor_nonempty
                CHECK (length(btrim(created_by_actor)) > 0),
            CONSTRAINT chk_media_assets_received_finite
                CHECK (isfinite(received_at_utc)),
            CONSTRAINT chk_media_assets_updated_after_received
                CHECK (isfinite(updated_at_utc) AND updated_at_utc >= received_at_utc),
            CONSTRAINT chk_media_assets_finished_after_received
                CHECK (
                    finished_at_utc IS NULL
                    OR (isfinite(finished_at_utc) AND finished_at_utc >= received_at_utc)
                ),
            CONSTRAINT uq_media_assets_sha256
                UNIQUE (sha256),
            CONSTRAINT fk_media_assets_created_by_user
                FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
            CONSTRAINT fk_media_assets_job
                FOREIGN KEY (job_id) REFERENCES task_jobs(id) ON DELETE RESTRICT,
            CONSTRAINT fk_media_assets_received_audit
                FOREIGN KEY (received_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT,
            CONSTRAINT fk_media_assets_stored_audit
                FOREIGN KEY (stored_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    # 2. media_asset_compartments (normalized; zero TEXT[] columns)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS media_asset_compartments (
            asset_id VARCHAR(80) NOT NULL,
            compartment_code VARCHAR(64) NOT NULL,
            assigned_by_actor VARCHAR(120) NOT NULL,
            assigned_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            PRIMARY KEY (asset_id, compartment_code),
            CONSTRAINT chk_media_asset_comp_code
                CHECK (compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'),
            CONSTRAINT chk_media_asset_comp_actor_nonempty
                CHECK (length(btrim(assigned_by_actor)) > 0),
            CONSTRAINT chk_media_asset_comp_assigned_finite
                CHECK (isfinite(assigned_at_utc)),
            CONSTRAINT fk_media_asset_comp_asset
                FOREIGN KEY (asset_id) REFERENCES media_assets(asset_id) ON DELETE RESTRICT
        );
        """
    )

    # 3. media_asset_attestations (server-side four-eyes attestations)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS media_asset_attestations (
            attestation_id UUID PRIMARY KEY,
            asset_id VARCHAR(80) NOT NULL,
            attestor_user_id UUID NULL,
            attestor_actor VARCHAR(120) NOT NULL,
            note VARCHAR(500) NULL,
            audit_event_id UUID NULL,
            recorded_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_media_asset_att_actor_nonempty
                CHECK (length(btrim(attestor_actor)) > 0),
            CONSTRAINT chk_media_asset_att_recorded_finite
                CHECK (isfinite(recorded_at_utc)),
            CONSTRAINT fk_media_asset_att_asset
                FOREIGN KEY (asset_id) REFERENCES media_assets(asset_id) ON DELETE RESTRICT,
            CONSTRAINT fk_media_asset_att_user
                FOREIGN KEY (attestor_user_id) REFERENCES users(id) ON DELETE RESTRICT,
            CONSTRAINT fk_media_asset_att_audit
                FOREIGN KEY (audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    # Indexes
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_assets_status_received
            ON media_assets (storage_status, received_at_utc DESC);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_assets_processing_status
            ON media_assets (processing_status);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_assets_classification_rank
            ON media_assets (classification_rank);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_assets_job_id
            ON media_assets (job_id);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_asset_compartments_code
            ON media_asset_compartments (compartment_code);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_media_asset_attestations_asset
            ON media_asset_attestations (asset_id, recorded_at_utc DESC);
        """
    )


def downgrade() -> None:
    # Explicit non-cascading reversal in reverse dependency order
    op.execute("DROP INDEX IF EXISTS ix_media_asset_attestations_asset;")
    op.execute("DROP INDEX IF EXISTS ix_media_asset_compartments_code;")
    op.execute("DROP INDEX IF EXISTS ix_media_assets_job_id;")
    op.execute("DROP INDEX IF EXISTS ix_media_assets_classification_rank;")
    op.execute("DROP INDEX IF EXISTS ix_media_assets_processing_status;")
    op.execute("DROP INDEX IF EXISTS ix_media_assets_status_received;")

    op.execute("DROP TABLE IF EXISTS media_asset_attestations;")
    op.execute("DROP TABLE IF EXISTS media_asset_compartments;")
    op.execute("DROP TABLE IF EXISTS media_assets;")
