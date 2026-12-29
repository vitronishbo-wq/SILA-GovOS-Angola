"""Durable watchlists, append-only versions, alerts, transactional outbox, and dead-letter

Revision ID: 0009_watchlists_outbox_persistence
Revises: 0008_role_permission_bootstrap
Create Date: 2026-12-29

Active Alembic linear chain in backend/alembic/versions/:
  0001_initial_foundation -> 0002_metadata_crosslink_jobs -> 0003_metadata_ver_append_only ->
  0004_abac_clearance -> 0005_audit_events_append_only -> 0006_dossiers_triage ->
  0007_media_assets_persistence -> 0008_role_permission_bootstrap ->
  0009_watchlists_outbox_persistence.

NOTE:
  - schemas/migrations_draft/0009_geo_postgis_foundation.sql remains an unpromoted draft
    outside backend/alembic/versions/ and must be rebased if promoted in a future phase.
  - Zero destructive drops. Zero historical migration edits. Zero CASCADE. Zero TEXT[] arrays.
  - All foreign keys use ON DELETE RESTRICT.
  - Append-only immutability triggers protect watchlist_versions, watchlist_alert_transitions,
    and watchlist_dead_letters (matching 0003 and 0005 conventions).
  - Database CHECK constraint chk_watchlist_alerts_delivered_audited guarantees that
    PROCESSAMENTO -> ENTREGUE can only be persisted alongside delivered_at_utc, delivery_count >= 1,
    and a non-null foreign key to audit_events(id).
"""
from __future__ import annotations

from alembic import op

revision = "0009_watchlists_outbox_persistence"
down_revision = "0008_role_permission_bootstrap"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. watchlists (durable rules)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlists (
            id VARCHAR(80) PRIMARY KEY,
            name VARCHAR(160) NOT NULL,
            scope VARCHAR(24) NOT NULL DEFAULT 'all',
            entity_type VARCHAR(64) NULL,
            keywords_json JSONB NOT NULL,
            severity VARCHAR(16) NOT NULL DEFAULT 'MEDIUM',
            status VARCHAR(24) NOT NULL DEFAULT 'ACTIVO',
            status_reason VARCHAR(280) NULL,
            interval_seconds INTEGER NOT NULL DEFAULT 30,
            version INTEGER NOT NULL DEFAULT 1,
            classification_rank SMALLINT NOT NULL DEFAULT 1,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            client_request_id VARCHAR(120) NULL,
            created_by_user_id UUID NULL,
            created_by_actor VARCHAR(120) NOT NULL,
            updated_by_actor VARCHAR(120) NOT NULL,
            last_evaluated_at_utc TIMESTAMPTZ NULL,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_watchlists_id_format
                CHECK (id ~ '^[A-Za-z0-9._:-]{3,80}$'),
            CONSTRAINT chk_watchlists_name_nonempty
                CHECK (length(btrim(name)) > 0),
            CONSTRAINT chk_watchlists_scope
                CHECK (scope IN ('all', 'metadata', 'documents', 'events')),
            CONSTRAINT chk_watchlists_keywords_array
                CHECK (
                    jsonb_typeof(keywords_json) = 'array'
                    AND jsonb_array_length(keywords_json) BETWEEN 1 AND 32
                ),
            CONSTRAINT chk_watchlists_severity
                CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            CONSTRAINT chk_watchlists_status
                CHECK (status IN ('ACTIVO', 'PAUSADO', 'BLOQUEADO', 'ERRO')),
            CONSTRAINT chk_watchlists_interval_positive
                CHECK (interval_seconds BETWEEN 5 AND 86400),
            CONSTRAINT chk_watchlists_version_positive
                CHECK (version >= 1),
            CONSTRAINT chk_watchlists_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_watchlists_actor_nonempty
                CHECK (length(btrim(created_by_actor)) > 0 AND length(btrim(updated_by_actor)) > 0),
            CONSTRAINT chk_watchlists_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT chk_watchlists_updated_after_created
                CHECK (isfinite(updated_at_utc) AND updated_at_utc >= created_at_utc),
            CONSTRAINT chk_watchlists_evaluated_after_created
                CHECK (
                    last_evaluated_at_utc IS NULL
                    OR (isfinite(last_evaluated_at_utc) AND last_evaluated_at_utc >= created_at_utc)
                ),
            CONSTRAINT uq_watchlists_id_synthetic
                UNIQUE (id, is_synthetic),
            CONSTRAINT fk_watchlists_created_by_user
                FOREIGN KEY (created_by_user_id) REFERENCES users(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS uq_watchlists_creator_client_request
            ON watchlists (created_by_actor, client_request_id)
            WHERE client_request_id IS NOT NULL;
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlists_status_updated
            ON watchlists (status, updated_at_utc DESC);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlists_classification_rank
            ON watchlists (classification_rank);
        """
    )

    # 2. watchlist_versions (append-only rule snapshots)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist_versions (
            id UUID PRIMARY KEY,
            watchlist_id VARCHAR(80) NOT NULL,
            version INTEGER NOT NULL,
            change_type VARCHAR(24) NOT NULL,
            snapshot_json JSONB NOT NULL,
            changed_by_user_id UUID NULL,
            changed_by_actor VARCHAR(120) NOT NULL,
            audit_event_id UUID NOT NULL,
            changed_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_watchlist_versions_version_positive
                CHECK (version >= 1),
            CONSTRAINT chk_watchlist_versions_change_type
                CHECK (change_type IN ('created', 'updated', 'toggled', 'blocked', 'recovered')),
            CONSTRAINT chk_watchlist_versions_snapshot_object
                CHECK (jsonb_typeof(snapshot_json) = 'object'),
            CONSTRAINT chk_watchlist_versions_actor_nonempty
                CHECK (length(btrim(changed_by_actor)) > 0),
            CONSTRAINT chk_watchlist_versions_changed_finite
                CHECK (isfinite(changed_at_utc)),
            CONSTRAINT uq_watchlist_versions_wl_version
                UNIQUE (watchlist_id, version),
            CONSTRAINT fk_watchlist_versions_watchlist
                FOREIGN KEY (watchlist_id) REFERENCES watchlists(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_versions_user
                FOREIGN KEY (changed_by_user_id) REFERENCES users(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_versions_audit
                FOREIGN KEY (audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_versions_wl_changed
            ON watchlist_versions (watchlist_id, changed_at_utc DESC);
        """
    )

    # 3. watchlist_alerts (monotonic cursor seq + dedupe + audited ENTREGUE invariant)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist_alerts (
            id VARCHAR(80) PRIMARY KEY,
            seq BIGINT GENERATED ALWAYS AS IDENTITY,
            dedupe_key CHAR(64) NOT NULL,
            watchlist_id VARCHAR(80) NOT NULL,
            watchlist_version INTEGER NOT NULL,
            watchlist_name VARCHAR(160) NOT NULL,
            severity VARCHAR(16) NOT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'PROCESSAMENTO',
            status_reason VARCHAR(280) NULL,
            source_record_id VARCHAR(120) NOT NULL,
            source_record_key VARCHAR(120) NOT NULL,
            source_record_version INTEGER NOT NULL,
            matched_terms_json JSONB NOT NULL DEFAULT '[]'::jsonb,
            summary VARCHAR(500) NOT NULL,
            classification_rank SMALLINT NOT NULL DEFAULT 1,
            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
            delivery_count INTEGER NOT NULL DEFAULT 0,
            created_audit_event_id UUID NOT NULL,
            delivery_audit_event_id UUID NULL,
            ack_audit_event_id UUID NULL,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            delivered_at_utc TIMESTAMPTZ NULL,
            acknowledged_at_utc TIMESTAMPTZ NULL,
            acknowledged_by_actor VARCHAR(120) NULL,
            acknowledgement_note VARCHAR(500) NULL,

            CONSTRAINT chk_watchlist_alerts_id_format
                CHECK (id ~ '^[A-Za-z0-9._:-]{3,80}$'),
            CONSTRAINT chk_watchlist_alerts_dedupe_sha256
                CHECK (dedupe_key ~ '^[a-f0-9]{64}$'),
            CONSTRAINT chk_watchlist_alerts_wl_version_positive
                CHECK (watchlist_version >= 1 AND source_record_version >= 1),
            CONSTRAINT chk_watchlist_alerts_severity
                CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
            CONSTRAINT chk_watchlist_alerts_status
                CHECK (status IN ('PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO')),
            CONSTRAINT chk_watchlist_alerts_matched_array
                CHECK (jsonb_typeof(matched_terms_json) = 'array'),
            CONSTRAINT chk_watchlist_alerts_summary_nonempty
                CHECK (length(btrim(summary)) > 0),
            CONSTRAINT chk_watchlist_alerts_classification_rank
                CHECK (classification_rank BETWEEN 1 AND 4),
            CONSTRAINT chk_watchlist_alerts_delivery_count_nonneg
                CHECK (delivery_count >= 0),
            CONSTRAINT chk_watchlist_alerts_created_finite
                CHECK (isfinite(created_at_utc)),
            CONSTRAINT chk_watchlist_alerts_delivered_audited
                CHECK (
                    status <> 'ENTREGUE'
                    OR (
                        delivered_at_utc IS NOT NULL
                        AND isfinite(delivered_at_utc)
                        AND delivered_at_utc >= created_at_utc
                        AND delivery_count >= 1
                        AND delivery_audit_event_id IS NOT NULL
                    )
                ),
            CONSTRAINT chk_watchlist_alerts_ack_consistent
                CHECK (
                    (acknowledged_at_utc IS NULL AND acknowledged_by_actor IS NULL AND ack_audit_event_id IS NULL)
                    OR (
                        acknowledged_at_utc IS NOT NULL
                        AND isfinite(acknowledged_at_utc)
                        AND acknowledged_at_utc >= created_at_utc
                        AND acknowledged_by_actor IS NOT NULL
                        AND length(btrim(acknowledged_by_actor)) > 0
                        AND ack_audit_event_id IS NOT NULL
                    )
                ),
            CONSTRAINT uq_watchlist_alerts_seq
                UNIQUE (seq),
            CONSTRAINT uq_watchlist_alerts_dedupe_key
                UNIQUE (dedupe_key),
            CONSTRAINT fk_watchlist_alerts_watchlist_synthetic
                FOREIGN KEY (watchlist_id, is_synthetic)
                REFERENCES watchlists(id, is_synthetic) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_alerts_created_audit
                FOREIGN KEY (created_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_alerts_delivery_audit
                FOREIGN KEY (delivery_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_alerts_ack_audit
                FOREIGN KEY (ack_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_alerts_status_seq
            ON watchlist_alerts (status, seq ASC);
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_alerts_watchlist_seq
            ON watchlist_alerts (watchlist_id, seq DESC);
        """
    )

    # 4. watchlist_outbox (transactional outbox for FOR UPDATE SKIP LOCKED workers)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist_outbox (
            id UUID PRIMARY KEY,
            alert_id VARCHAR(80) NOT NULL,
            watchlist_id VARCHAR(80) NOT NULL,
            event_type VARCHAR(64) NOT NULL,
            idempotency_key VARCHAR(128) NOT NULL,
            payload_json JSONB NOT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            next_attempt_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            locked_by VARCHAR(120) NULL,
            locked_at_utc TIMESTAMPTZ NULL,
            lease_expires_at_utc TIMESTAMPTZ NULL,
            last_error_code VARCHAR(64) NULL,
            last_error_detail VARCHAR(500) NULL,
            processed_audit_event_id UUID NULL,
            delivered_at_utc TIMESTAMPTZ NULL,
            dead_lettered_at_utc TIMESTAMPTZ NULL,
            created_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_watchlist_outbox_event_type_nonempty
                CHECK (length(btrim(event_type)) > 0),
            CONSTRAINT chk_watchlist_outbox_idem_nonempty
                CHECK (length(btrim(idempotency_key)) > 0),
            CONSTRAINT chk_watchlist_outbox_payload_object
                CHECK (jsonb_typeof(payload_json) = 'object'),
            CONSTRAINT chk_watchlist_outbox_status
                CHECK (status IN ('PENDING', 'PROCESSING', 'DELIVERED', 'DEAD_LETTER')),
            CONSTRAINT chk_watchlist_outbox_attempts
                CHECK (attempt_count >= 0 AND max_attempts BETWEEN 1 AND 50 AND attempt_count <= max_attempts),
            CONSTRAINT chk_watchlist_outbox_timestamps_finite
                CHECK (
                    isfinite(next_attempt_at_utc)
                    AND isfinite(created_at_utc)
                    AND isfinite(updated_at_utc)
                    AND updated_at_utc >= created_at_utc
                ),
            CONSTRAINT chk_watchlist_outbox_processing_lease
                CHECK (
                    status <> 'PROCESSING'
                    OR (
                        locked_by IS NOT NULL
                        AND length(btrim(locked_by)) > 0
                        AND locked_at_utc IS NOT NULL
                        AND isfinite(locked_at_utc)
                        AND lease_expires_at_utc IS NOT NULL
                        AND isfinite(lease_expires_at_utc)
                        AND lease_expires_at_utc >= locked_at_utc
                    )
                ),
            CONSTRAINT chk_watchlist_outbox_delivered
                CHECK (
                    status <> 'DELIVERED'
                    OR (
                        delivered_at_utc IS NOT NULL
                        AND isfinite(delivered_at_utc)
                        AND delivered_at_utc >= created_at_utc
                        AND processed_audit_event_id IS NOT NULL
                        AND dead_lettered_at_utc IS NULL
                    )
                ),
            CONSTRAINT chk_watchlist_outbox_dead_letter
                CHECK (
                    status <> 'DEAD_LETTER'
                    OR (
                        dead_lettered_at_utc IS NOT NULL
                        AND isfinite(dead_lettered_at_utc)
                        AND dead_lettered_at_utc >= created_at_utc
                        AND attempt_count >= max_attempts
                        AND processed_audit_event_id IS NOT NULL
                        AND delivered_at_utc IS NULL
                    )
                ),
            CONSTRAINT uq_watchlist_outbox_idempotency_key
                UNIQUE (idempotency_key),
            CONSTRAINT uq_watchlist_outbox_alert_event
                UNIQUE (alert_id, event_type),
            CONSTRAINT fk_watchlist_outbox_alert
                FOREIGN KEY (alert_id) REFERENCES watchlist_alerts(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_outbox_watchlist
                FOREIGN KEY (watchlist_id) REFERENCES watchlists(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_outbox_audit
                FOREIGN KEY (processed_audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_outbox_claimable
            ON watchlist_outbox (next_attempt_at_utc ASC, created_at_utc ASC)
            WHERE status IN ('PENDING', 'PROCESSING');
        """
    )
    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_outbox_status_updated
            ON watchlist_outbox (status, updated_at_utc DESC);
        """
    )

    # 5. watchlist_dead_letters (append-only dead-letter sink)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist_dead_letters (
            id UUID PRIMARY KEY,
            outbox_id UUID NOT NULL,
            alert_id VARCHAR(80) NOT NULL,
            watchlist_id VARCHAR(80) NOT NULL,
            event_type VARCHAR(64) NOT NULL,
            idempotency_key VARCHAR(128) NOT NULL,
            final_attempt_count INTEGER NOT NULL,
            error_code VARCHAR(64) NOT NULL,
            error_detail VARCHAR(500) NOT NULL,
            payload_snapshot_json JSONB NOT NULL,
            audit_event_id UUID NOT NULL,
            moved_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_watchlist_dl_attempts_positive
                CHECK (final_attempt_count >= 1),
            CONSTRAINT chk_watchlist_dl_error_nonempty
                CHECK (length(btrim(error_code)) > 0 AND length(btrim(error_detail)) > 0),
            CONSTRAINT chk_watchlist_dl_payload_object
                CHECK (jsonb_typeof(payload_snapshot_json) = 'object'),
            CONSTRAINT chk_watchlist_dl_moved_finite
                CHECK (isfinite(moved_at_utc)),
            CONSTRAINT uq_watchlist_dead_letters_outbox
                UNIQUE (outbox_id),
            CONSTRAINT fk_watchlist_dl_outbox
                FOREIGN KEY (outbox_id) REFERENCES watchlist_outbox(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_dl_alert
                FOREIGN KEY (alert_id) REFERENCES watchlist_alerts(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_dl_watchlist
                FOREIGN KEY (watchlist_id) REFERENCES watchlists(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_dl_audit
                FOREIGN KEY (audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_dead_letters_moved
            ON watchlist_dead_letters (moved_at_utc DESC);
        """
    )

    # 6. watchlist_alert_transitions (append-only state transition ledger)
    op.execute(
        """
        CREATE TABLE IF NOT EXISTS watchlist_alert_transitions (
            id UUID PRIMARY KEY,
            alert_id VARCHAR(80) NOT NULL,
            from_status VARCHAR(24) NULL,
            to_status VARCHAR(24) NOT NULL,
            worker_id VARCHAR(120) NULL,
            actor VARCHAR(120) NOT NULL,
            reason VARCHAR(280) NULL,
            audit_event_id UUID NOT NULL,
            transitioned_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),

            CONSTRAINT chk_watchlist_alert_tr_from
                CHECK (from_status IS NULL OR from_status IN ('PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO')),
            CONSTRAINT chk_watchlist_alert_tr_to
                CHECK (to_status IN ('PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO')),
            CONSTRAINT chk_watchlist_alert_tr_actor_nonempty
                CHECK (length(btrim(actor)) > 0),
            CONSTRAINT chk_watchlist_alert_tr_finite
                CHECK (isfinite(transitioned_at_utc)),
            CONSTRAINT fk_watchlist_alert_tr_alert
                FOREIGN KEY (alert_id) REFERENCES watchlist_alerts(id) ON DELETE RESTRICT,
            CONSTRAINT fk_watchlist_alert_tr_audit
                FOREIGN KEY (audit_event_id) REFERENCES audit_events(id) ON DELETE RESTRICT
        );
        """
    )

    op.execute(
        """
        CREATE INDEX IF NOT EXISTS ix_watchlist_alert_tr_alert_time
            ON watchlist_alert_transitions (alert_id, transitioned_at_utc ASC);
        """
    )

    # Append-only immutability triggers (matching 0003 and 0005)
    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_watchlist_append_only_mutation()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION '% is append-only: % is forbidden', TG_TABLE_NAME, TG_OP;
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_watchlist_versions_append_only
        BEFORE UPDATE OR DELETE ON watchlist_versions
        FOR EACH ROW
        EXECUTE FUNCTION prevent_watchlist_append_only_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_watchlist_dead_letters_append_only
        BEFORE UPDATE OR DELETE ON watchlist_dead_letters
        FOR EACH ROW
        EXECUTE FUNCTION prevent_watchlist_append_only_mutation();
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_watchlist_alert_transitions_append_only
        BEFORE UPDATE OR DELETE ON watchlist_alert_transitions
        FOR EACH ROW
        EXECUTE FUNCTION prevent_watchlist_append_only_mutation();
        """
    )


def downgrade() -> None:
    # Explicit non-cascading reversal in strict reverse dependency order
    op.execute("DROP TRIGGER IF EXISTS trg_watchlist_alert_transitions_append_only ON watchlist_alert_transitions;")
    op.execute("DROP TRIGGER IF EXISTS trg_watchlist_dead_letters_append_only ON watchlist_dead_letters;")
    op.execute("DROP TRIGGER IF EXISTS trg_watchlist_versions_append_only ON watchlist_versions;")
    op.execute("DROP FUNCTION IF EXISTS prevent_watchlist_append_only_mutation();")

    op.execute("DROP INDEX IF EXISTS ix_watchlist_alert_tr_alert_time;")
    op.execute("DROP TABLE IF EXISTS watchlist_alert_transitions;")

    op.execute("DROP INDEX IF EXISTS ix_watchlist_dead_letters_moved;")
    op.execute("DROP TABLE IF EXISTS watchlist_dead_letters;")

    op.execute("DROP INDEX IF EXISTS ix_watchlist_outbox_status_updated;")
    op.execute("DROP INDEX IF EXISTS ix_watchlist_outbox_claimable;")
    op.execute("DROP TABLE IF EXISTS watchlist_outbox;")

    op.execute("DROP INDEX IF EXISTS ix_watchlist_alerts_watchlist_seq;")
    op.execute("DROP INDEX IF EXISTS ix_watchlist_alerts_status_seq;")
    op.execute("DROP TABLE IF EXISTS watchlist_alerts;")

    op.execute("DROP INDEX IF EXISTS ix_watchlist_versions_wl_changed;")
    op.execute("DROP TABLE IF EXISTS watchlist_versions;")

    op.execute("DROP INDEX IF EXISTS ix_watchlists_classification_rank;")
    op.execute("DROP INDEX IF EXISTS ix_watchlists_status_updated;")
    op.execute("DROP INDEX IF EXISTS uq_watchlists_creator_client_request;")
    op.execute("DROP TABLE IF EXISTS watchlists;")
