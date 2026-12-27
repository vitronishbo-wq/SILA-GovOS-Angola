"""Promoted Dossiers, Triage, Graph and Temporal schema (active in versions/)

Revision ID: 0006_dossiers_triage
Revises: 0005_audit_events_append_only
Create Date: 2026-12-26

STATUS: PROMOTED LINEAR CHAIN (0004_abac_clearance -> 0005_audit_events_append_only -> 0006_dossiers_triage)
Verified in PostgreSQL 16 ephemeral CI (GitHub Actions run #70, 7/7 gates passed).

Contract source of truth:
  docs/SPEC_0005_DOSSIERS_TRIAGE.md
  sha256: 326a5102e94cdfecd84d851b7c84c57eb2bc36b998a94ffb3d2ef2fdbd4408d1

Active Alembic linear chain in backend/alembic/versions/:
  0001_initial_foundation -> 0002_metadata_crosslink_jobs -> 0003_metadata_ver_append_only ->
  0004_abac_clearance -> 0005_audit_events_append_only -> 0006_dossiers_triage.
Target PostgreSQL: 13+ (staging/CI target: postgres:16-alpine) for native
isfinite(TIMESTAMPTZ) and JSONB operators.
All foreign keys use ON DELETE RESTRICT. Zero TEXT[] columns. Zero triggers.
"""
from __future__ import annotations

from alembic import op

revision = "0006_dossiers_triage"
down_revision = "0005_audit_events_append_only"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. dossiers
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossiers (
            dossier_id VARCHAR(128) PRIMARY KEY,
            title VARCHAR(280) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            validation_state VARCHAR(24) NOT NULL,
            correlation_id VARCHAR(128) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            created_by_user_id UUID NOT NULL,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            archived_at_utc TIMESTAMPTZ NULL,

            CONSTRAINT chk_dossiers_id_format
                CHECK (dossier_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_dossiers_title_nonempty
                CHECK (length(btrim(title)) > 0),
            CONSTRAINT chk_dossiers_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_dossiers_validation_state
                CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')),
            CONSTRAINT chk_dossiers_correlation_id_nonempty
                CHECK (length(btrim(correlation_id)) > 0),
            CONSTRAINT chk_dossiers_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT chk_dossiers_updated_after_created
                CHECK (isfinite(updated_at_utc) AND updated_at_utc >= created_at_utc),
            CONSTRAINT chk_dossiers_archived_after_created
                CHECK (
                    archived_at_utc IS NULL
                    OR (isfinite(archived_at_utc) AND archived_at_utc >= created_at_utc)
                ),
            CONSTRAINT fk_dossiers_created_by_user
                FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
            CONSTRAINT uq_dossiers_id_synthetic
                UNIQUE (dossier_id, is_synthetic)
        );
        """
    )

    # 2. triage_items
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS triage_items (
            item_id VARCHAR(128) PRIMARY KEY,
            provider_id VARCHAR(64) NOT NULL,
            source_id VARCHAR(128) NOT NULL,
            correlation_id VARCHAR(128) NOT NULL,
            query_hash CHAR(64) NOT NULL,
            triage_status VARCHAR(24) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            payload_json JSONB NOT NULL,
            promoted_dossier_id VARCHAR(128) NULL,
            decision_by_user_id UUID NULL,
            decision_reason VARCHAR(280) NULL,
            ingested_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            decided_at_utc TIMESTAMPTZ NULL,

            CONSTRAINT chk_triage_items_id_format
                CHECK (item_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_triage_items_query_hash
                CHECK (query_hash ~ '^[0-9a-f]{64}$'),
            CONSTRAINT chk_triage_items_status
                CHECK (triage_status IN ('QUARANTINED','PROMOTED','DISCARDED')),
            CONSTRAINT chk_triage_items_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_triage_items_ingested_finite
                CHECK (isfinite(ingested_at_utc)),
            CONSTRAINT chk_triage_items_decided_after_ingested
                CHECK (
                    decided_at_utc IS NULL
                    OR (isfinite(decided_at_utc) AND decided_at_utc >= ingested_at_utc)
                ),
            CONSTRAINT chk_triage_items_lifecycle
                CHECK (
                    (
                        triage_status = 'QUARANTINED'
                        AND decided_at_utc IS NULL
                        AND decision_by_user_id IS NULL
                        AND promoted_dossier_id IS NULL
                    )
                    OR (
                        triage_status = 'PROMOTED'
                        AND decided_at_utc IS NOT NULL
                        AND decision_by_user_id IS NOT NULL
                        AND promoted_dossier_id IS NOT NULL
                    )
                    OR (
                        triage_status = 'DISCARDED'
                        AND decided_at_utc IS NOT NULL
                        AND decision_by_user_id IS NOT NULL
                        AND promoted_dossier_id IS NULL
                    )
                ),
            CONSTRAINT chk_triage_items_discarded_redacted
                CHECK (
                    triage_status <> 'DISCARDED'
                    OR (
                        jsonb_typeof(payload_json) = 'object'
                        AND payload_json ?& ARRAY['redacted','reason','redacted_at_utc','original_sha256']
                        AND payload_json->'redacted' = 'true'::jsonb
                        AND jsonb_typeof(payload_json->'reason') = 'string'
                        AND coalesce(payload_json->>'reason', '') = 'DISCARDED_RETENTION_POLICY'
                        AND jsonb_typeof(payload_json->'redacted_at_utc') = 'string'
                        AND length(btrim(coalesce(payload_json->>'redacted_at_utc', ''))) > 0
                        AND jsonb_typeof(payload_json->'original_sha256') = 'string'
                        AND coalesce(payload_json->>'original_sha256', '') ~ '^[0-9a-f]{64}$'
                    )
                ),
            CONSTRAINT fk_triage_items_decision_by_user
                FOREIGN KEY (decision_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
            CONSTRAINT fk_triage_items_promoted_dossier_synthetic
                FOREIGN KEY (promoted_dossier_id, is_synthetic)
                REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT
        );
        """
    )

    # 3. dossier_artifacts
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_artifacts (
            artifact_id VARCHAR(128) PRIMARY KEY,
            dossier_id VARCHAR(128) NOT NULL,
            source_triage_item_id VARCHAR(128) NULL,
            source VARCHAR(128) NOT NULL,
            artifact_type VARCHAR(64) NOT NULL,
            bucket VARCHAR(32) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            provenance_date_utc TIMESTAMPTZ NULL,
            validation_state VARCHAR(24) NOT NULL,
            correlation_id VARCHAR(128) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            summary VARCHAR(500) NOT NULL,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_dossier_artifacts_id_format
                CHECK (artifact_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_dossier_artifacts_bucket
                CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE')),
            CONSTRAINT chk_dossier_artifacts_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_dossier_artifacts_provenance_finite
                CHECK (provenance_date_utc IS NULL OR isfinite(provenance_date_utc)),
            CONSTRAINT chk_dossier_artifacts_validation_state
                CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')),
            CONSTRAINT chk_dossier_artifacts_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT fk_dossier_artifacts_source_triage_item
                FOREIGN KEY (source_triage_item_id)
                REFERENCES triage_items(item_id) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_artifacts_dossier_synthetic
                FOREIGN KEY (dossier_id, is_synthetic)
                REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT uq_dossier_artifacts_id_dossier_synthetic
                UNIQUE (artifact_id, dossier_id, is_synthetic)
        );
        """
    )

    # 4. dossier_nodes
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_nodes (
            node_id VARCHAR(128) PRIMARY KEY,
            dossier_id VARCHAR(128) NOT NULL,
            label VARCHAR(200) NOT NULL,
            node_type VARCHAR(64) NOT NULL,
            source VARCHAR(128) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            provenance_date_utc TIMESTAMPTZ NULL,
            validation_state VARCHAR(24) NOT NULL,
            correlation_id VARCHAR(128) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_dossier_nodes_id_format
                CHECK (node_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_dossier_nodes_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_dossier_nodes_provenance_finite
                CHECK (provenance_date_utc IS NULL OR isfinite(provenance_date_utc)),
            CONSTRAINT chk_dossier_nodes_validation_state
                CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')),
            CONSTRAINT chk_dossier_nodes_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT fk_dossier_nodes_dossier_synthetic
                FOREIGN KEY (dossier_id, is_synthetic)
                REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT uq_dossier_nodes_id_dossier_synthetic
                UNIQUE (node_id, dossier_id, is_synthetic)
        );
        """
    )

    # 5. dossier_node_artifacts
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_node_artifacts (
            node_id VARCHAR(128) NOT NULL,
            artifact_id VARCHAR(128) NOT NULL,
            dossier_id VARCHAR(128) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,

            PRIMARY KEY (node_id, artifact_id),
            CONSTRAINT fk_dossier_node_artifacts_node
                FOREIGN KEY (node_id, dossier_id, is_synthetic)
                REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_node_artifacts_artifact
                FOREIGN KEY (artifact_id, dossier_id, is_synthetic)
                REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT
        );
        """
    )

    # 6. dossier_edges
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_edges (
            edge_id VARCHAR(128) PRIMARY KEY,
            dossier_id VARCHAR(128) NOT NULL,
            source_node_id VARCHAR(128) NOT NULL,
            target_node_id VARCHAR(128) NOT NULL,
            relation_type VARCHAR(64) NOT NULL,
            explicit_basis VARCHAR(280) NOT NULL,
            evidence_artifact_id VARCHAR(128) NOT NULL,
            source VARCHAR(128) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            validation_state VARCHAR(24) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_dossier_edges_id_format
                CHECK (edge_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_dossier_edges_relation_type
                CHECK (
                    lower(btrim(relation_type)) NOT IN (
                        'coincidencia',
                        'coincidence',
                        'inferred',
                        'inferred_association',
                        'possiveis_lacos',
                        'possible_link',
                        'rumour',
                        'rumor',
                        'same_person_guess',
                        'suspeita',
                        'suspicion',
                        'unverified_link'
                    )
                ),
            CONSTRAINT chk_dossier_edges_explicit_basis
                CHECK (length(btrim(explicit_basis)) >= 4),
            CONSTRAINT chk_dossier_edges_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_dossier_edges_validation_state
                CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')),
            CONSTRAINT chk_dossier_edges_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT chk_dossier_edges_no_self_loop
                CHECK (source_node_id <> target_node_id),
            CONSTRAINT fk_dossier_edges_dossier_synthetic
                FOREIGN KEY (dossier_id, is_synthetic)
                REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_edges_source_node
                FOREIGN KEY (source_node_id, dossier_id, is_synthetic)
                REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_edges_target_node
                FOREIGN KEY (target_node_id, dossier_id, is_synthetic)
                REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_edges_evidence_artifact
                FOREIGN KEY (evidence_artifact_id, dossier_id, is_synthetic)
                REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT
        );
        """
    )

    # 7. dossier_temporal_events
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_temporal_events (
            event_id VARCHAR(128) PRIMARY KEY,
            dossier_id VARCHAR(128) NOT NULL,
            node_id VARCHAR(128) NULL,
            artifact_id VARCHAR(128) NOT NULL,
            occurred_at_utc TIMESTAMPTZ NULL,
            label VARCHAR(240) NOT NULL,
            source VARCHAR(128) NOT NULL,
            bucket VARCHAR(32) NOT NULL,
            classification_rank SMALLINT NOT NULL,
            validation_state VARCHAR(24) NOT NULL,
            correlation_id VARCHAR(128) NOT NULL,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_dossier_temporal_events_id_format
                CHECK (event_id ~ '^[A-Za-z0-9._:-]{1,128}$'),
            CONSTRAINT chk_dossier_temporal_events_occurred_finite
                CHECK (occurred_at_utc IS NULL OR isfinite(occurred_at_utc)),
            CONSTRAINT chk_dossier_temporal_events_bucket
                CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE')),
            CONSTRAINT chk_dossier_temporal_events_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_dossier_temporal_events_validation_state
                CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED')),
            CONSTRAINT chk_dossier_temporal_events_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT fk_dossier_temporal_events_dossier_synthetic
                FOREIGN KEY (dossier_id, is_synthetic)
                REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_temporal_events_artifact
                FOREIGN KEY (artifact_id, dossier_id, is_synthetic)
                REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_temporal_events_node
                FOREIGN KEY (node_id, dossier_id, is_synthetic)
                REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT
        );
        """
    )

    # 8. dossier_required_compartments
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS dossier_required_compartments (
            dossier_id VARCHAR(128) NOT NULL,
            compartment_code VARCHAR(64) NOT NULL,
            assigned_by_user_id UUID NOT NULL,
            assigned_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            PRIMARY KEY (dossier_id, compartment_code),
            CONSTRAINT chk_dossier_req_comp_code
                CHECK (compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'),
            CONSTRAINT chk_dossier_req_comp_assigned_finite
                CHECK (isfinite(assigned_at_utc)),
            CONSTRAINT fk_dossier_req_comp_dossier
                FOREIGN KEY (dossier_id) REFERENCES dossiers(dossier_id) ON DELETE RESTRICT,
            CONSTRAINT fk_dossier_req_comp_assigned_by
                FOREIGN KEY (assigned_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
        );
        """
    )

    # Planned indexes (10) per SPEC_0005 section 3
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_dossiers_rank_archived
            ON dossiers (classification_rank, archived_at_utc);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_triage_status_ingested
            ON triage_items (triage_status, ingested_at_utc DESC);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_triage_correlation
            ON triage_items (correlation_id);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_artifacts_dossier_bucket
            ON dossier_artifacts (dossier_id, bucket);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_artifacts_dossier_rank
            ON dossier_artifacts (dossier_id, classification_rank);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_nodes_dossier_type
            ON dossier_nodes (dossier_id, node_type);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_edges_dossier_src_tgt
            ON dossier_edges (dossier_id, source_node_id, target_node_id);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_edges_evidence_artifact
            ON dossier_edges (evidence_artifact_id);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_temporal_dossier_occurred
            ON dossier_temporal_events (dossier_id, occurred_at_utc NULLS LAST);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_dossier_req_comp_code
            ON dossier_required_compartments (compartment_code);
        """
    )


def downgrade() -> None:
    # Explicit non-cascading reversal in reverse dependency order (SPEC_0005 section 4.5)
    op.execute("DROP INDEX IF EXISTS ix_dossier_req_comp_code;")
    op.execute("DROP INDEX IF EXISTS ix_temporal_dossier_occurred;")
    op.execute("DROP INDEX IF EXISTS ix_edges_evidence_artifact;")
    op.execute("DROP INDEX IF EXISTS ix_edges_dossier_src_tgt;")
    op.execute("DROP INDEX IF EXISTS ix_nodes_dossier_type;")
    op.execute("DROP INDEX IF EXISTS ix_artifacts_dossier_rank;")
    op.execute("DROP INDEX IF EXISTS ix_artifacts_dossier_bucket;")
    op.execute("DROP INDEX IF EXISTS ix_triage_correlation;")
    op.execute("DROP INDEX IF EXISTS ix_triage_status_ingested;")
    op.execute("DROP INDEX IF EXISTS ix_dossiers_rank_archived;")

    op.execute("DROP TABLE IF EXISTS dossier_required_compartments;")
    op.execute("DROP TABLE IF EXISTS dossier_temporal_events;")
    op.execute("DROP TABLE IF EXISTS dossier_edges;")
    op.execute("DROP TABLE IF EXISTS dossier_node_artifacts;")
    op.execute("DROP TABLE IF EXISTS dossier_nodes;")
    op.execute("DROP TABLE IF EXISTS dossier_artifacts;")
    op.execute("DROP TABLE IF EXISTS triage_items;")
    op.execute("DROP TABLE IF EXISTS dossiers;")
