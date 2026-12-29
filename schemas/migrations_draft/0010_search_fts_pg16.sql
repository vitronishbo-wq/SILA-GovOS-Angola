-- DRAFT ONLY (NOT IN ACTIVE ALEMBIC CHAIN)
-- Task: TD-11 — Pesquisa documental indexada (FTS PostgreSQL 16 + pg_trgm + paginação por cursor)
-- Target base revision: after 0009_watchlists_outbox_persistence (promote as 0010/next head only after TD-03 PG16 & staging approval).
-- DO NOT copy into backend/alembic/versions/ without staging verification and explicit human approval.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Immutable helper producing weighted Portuguese tsvector strictly from real metadata_records columns.
-- Note: attributes_json is intentionally excluded until post-tear-line field classification is enforced at index time.
CREATE OR REPLACE FUNCTION sinse_metadata_search_tsv(
    p_record_key text,
    p_entity_type text,
    p_entity_ref text,
    p_provenance text,
    p_source_ref text,
    p_tags_json text
) RETURNS tsvector
LANGUAGE sql
IMMUTABLE
AS $$
    SELECT
        setweight(to_tsvector('portuguese', coalesce(p_record_key, '')), 'A') ||
        setweight(to_tsvector('portuguese', coalesce(p_entity_ref, '')), 'A') ||
        setweight(to_tsvector('portuguese', coalesce(p_entity_type, '')), 'B') ||
        setweight(to_tsvector('portuguese', coalesce(p_tags_json, '')), 'B') ||
        setweight(to_tsvector('portuguese', coalesce(p_provenance, '')), 'C') ||
        setweight(to_tsvector('portuguese', coalesce(p_source_ref, '')), 'C');
$$;

-- Active-only GIN full-text index matching backend/app/models.py (metadata_records)
CREATE INDEX IF NOT EXISTS idx_metadata_records_fts_pt_active
    ON metadata_records
    USING gin (
        sinse_metadata_search_tsv(
            record_key,
            entity_type,
            entity_ref,
            provenance,
            source_ref,
            tags_json
        )
    )
    WHERE archived = FALSE;

-- Trigram indexes for typo-tolerant identifiers (record_key, entity_ref)
CREATE INDEX IF NOT EXISTS idx_metadata_records_record_key_trgm
    ON metadata_records
    USING gin (record_key gin_trgm_ops)
    WHERE archived = FALSE;

CREATE INDEX IF NOT EXISTS idx_metadata_records_entity_ref_trgm
    ON metadata_records
    USING gin (entity_ref gin_trgm_ops)
    WHERE archived = FALSE;

-- Keyset pagination composite index (matches ORDER BY updated_at DESC, id::text DESC)
CREATE INDEX IF NOT EXISTS idx_metadata_records_active_updated_id
    ON metadata_records (updated_at DESC, id DESC)
    WHERE archived = FALSE;

-- Partial operational search index on media_assets excluding SYNTHETIC, FAILED, and DEMO outputs.
-- Respects real column names in backend/app/models.py (media_assets).
CREATE INDEX IF NOT EXISTS idx_media_assets_operational_search_rank
    ON media_assets (classification_rank, updated_at_utc DESC, asset_id DESC)
    WHERE asset_origin = 'ORIGINAL'
      AND storage_status <> 'FAILED'
      AND extractor_mode <> 'DEMO';

COMMIT;

-- ROLLBACK (manual reference):
-- DROP INDEX IF EXISTS idx_media_assets_operational_search_rank;
-- DROP INDEX IF EXISTS idx_metadata_records_active_updated_id;
-- DROP INDEX IF EXISTS idx_metadata_records_entity_ref_trgm;
-- DROP INDEX IF EXISTS idx_metadata_records_record_key_trgm;
-- DROP INDEX IF EXISTS idx_metadata_records_fts_pt_active;
-- DROP FUNCTION IF EXISTS sinse_metadata_search_tsv(text, text, text, text, text, text);
