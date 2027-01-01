-- =============================================================================
-- SINSE 2.0 — G3 | FUNDAÇÃO POSTGIS (RASCUNHO NÃO-APLICADO)
-- =============================================================================
-- AVISO OBRIGATÓRIO:
--   RASCUNHO NÃO-APLICADO — NÃO EXECUTAR EM AMBIENTES PARTILHADOS / NEON
--   SEM AUTORIZAÇÃO EXPLÍCITA E VALIDAÇÃO PRÉVIA EM INSTÂNCIA POSTGIS REAL.
--
-- Cadeia Alembic activa (head real vigente em backend/alembic/versions/):
--   0001_initial_foundation -> ... -> 0007_media_assets_persistence ->
--   0008_role_permission_bootstrap -> 0009_watchlists_outbox
--
-- Rebase seguro (TD-07.L1 — sem colisão com 0009_watchlists_outbox):
--   revision       = '0010_geo_postgis_foundation' (quando promovida a Alembic; <= 32 chars)
--   down_revision  = '0009_watchlists_outbox'      (head linear vigente; <= 32 chars)
--   ficheiro draft = schemas/migrations_draft/0009_geo_postgis_foundation.sql
--                    (nome histórico mantido fora de backend/alembic/versions/ por
--                     referência em 0009_watchlists_outbox_persistence.py)
--
-- Nota de coordenação entre rascunhos não-promovidos:
--   schemas/migrations_draft/0010_search_fts_pg16.sql (TD-11) também aponta para
--   0009_watchlists_outbox. O primeiro rascunho promovido assume o slot seguinte;
--   o segundo deve actualizar o seu down_revision antes da promoção a Alembic.
--
-- Trava fail-closed obrigatória (não alterar nesta tarefa):
--   GEO_ENABLED=false | GEO_JURISDICTION_ENABLED=false | GEO_SOURCE_STATUS=PROVISIONAL_DERIVED
--
-- Pré-requisito de extensão:
--   Requer PostgreSQL com extensão PostGIS instalada pelo administrador DB.
--   Zero códigos IGCA oficiais, coordenadas ou SRIDs oficiais alternativos
--   foram inventados neste rascunho.
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS postgis;

-- Isolamento de schemas:
--   geo_ref -> Catálogo territorial oficial e fronteiras (somente leitura na app)
--   geo_ops -> Observações operacionais com coordenadas isoladas e auditadas
CREATE SCHEMA IF NOT EXISTS geo_ref;
CREATE SCHEMA IF NOT EXISTS geo_ops;

-- -----------------------------------------------------------------------------
-- geo_ref.provinces — Províncias oficiais (sem geometria provisória autoritativa)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS geo_ref.provinces (
    id              TEXT PRIMARY KEY,
    code            TEXT NOT NULL UNIQUE,
    official_code   TEXT UNIQUE,
    name            TEXT NOT NULL,
    legacy_name     TEXT NOT NULL,
    capital         TEXT NOT NULL,
    region          TEXT NOT NULL,
    diploma_ref     TEXT NOT NULL,
    valid_from      DATE NOT NULL,
    valid_to        DATE,
    supersedes_id   TEXT REFERENCES geo_ref.provinces(id) ON DELETE RESTRICT,
    status          TEXT NOT NULL CHECK (status IN ('ACTIVE', 'INACTIVE', 'HISTORICAL')),
    origin          TEXT NOT NULL CHECK (origin IN ('OFFICIAL_IGCA', 'PROVISIONAL_DERIVED')),
    source_id       TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    srid            TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
    checksum_sha256 TEXT,
    attribution     TEXT,
    is_synthetic    BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-fA-F]{64}$'),
    CHECK (
        origin <> 'OFFICIAL_IGCA'
        OR (
            is_synthetic = FALSE
            AND btrim(diploma_ref) <> ''
            AND checksum_sha256 IS NOT NULL
            AND checksum_sha256 ~ '^[0-9a-fA-F]{64}$'
        )
    )
);

-- -----------------------------------------------------------------------------
-- geo_ref.municipalities
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS geo_ref.municipalities (
    id                 TEXT PRIMARY KEY,
    province_id        TEXT NOT NULL REFERENCES geo_ref.provinces(id) ON DELETE RESTRICT,
    official_code      TEXT UNIQUE,
    name               TEXT NOT NULL,
    is_provincial_seat BOOLEAN NOT NULL DEFAULT FALSE,
    diploma_ref        TEXT NOT NULL,
    valid_from         DATE NOT NULL,
    valid_to           DATE,
    supersedes_id      TEXT REFERENCES geo_ref.municipalities(id) ON DELETE RESTRICT,
    status             TEXT NOT NULL CHECK (status IN ('ACTIVE', 'INACTIVE', 'HISTORICAL')),
    origin             TEXT NOT NULL CHECK (origin IN ('OFFICIAL_IGCA', 'PROVISIONAL_DERIVED')),
    source_id          TEXT NOT NULL,
    dataset_version    TEXT NOT NULL,
    srid               TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
    checksum_sha256    TEXT,
    attribution        TEXT,
    is_synthetic       BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-fA-F]{64}$'),
    CHECK (
        origin <> 'OFFICIAL_IGCA'
        OR (
            is_synthetic = FALSE
            AND btrim(diploma_ref) <> ''
            AND checksum_sha256 IS NOT NULL
            AND checksum_sha256 ~ '^[0-9a-fA-F]{64}$'
        )
    )
);

CREATE INDEX IF NOT EXISTS ix_geo_ref_municipalities_province
    ON geo_ref.municipalities (province_id);

-- -----------------------------------------------------------------------------
-- geo_ref.communes
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS geo_ref.communes (
    id              TEXT PRIMARY KEY,
    municipality_id TEXT NOT NULL REFERENCES geo_ref.municipalities(id) ON DELETE RESTRICT,
    province_id     TEXT NOT NULL REFERENCES geo_ref.provinces(id) ON DELETE RESTRICT,
    official_code   TEXT UNIQUE,
    name            TEXT NOT NULL,
    diploma_ref     TEXT NOT NULL,
    valid_from      DATE NOT NULL,
    valid_to        DATE,
    supersedes_id   TEXT REFERENCES geo_ref.communes(id) ON DELETE RESTRICT,
    status          TEXT NOT NULL CHECK (status IN ('ACTIVE', 'INACTIVE', 'HISTORICAL')),
    origin          TEXT NOT NULL CHECK (origin IN ('OFFICIAL_IGCA', 'PROVISIONAL_DERIVED')),
    source_id       TEXT NOT NULL,
    dataset_version TEXT NOT NULL,
    srid            TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
    checksum_sha256 TEXT,
    attribution     TEXT,
    is_synthetic    BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-fA-F]{64}$'),
    CHECK (
        origin <> 'OFFICIAL_IGCA'
        OR (
            is_synthetic = FALSE
            AND btrim(diploma_ref) <> ''
            AND checksum_sha256 IS NOT NULL
            AND checksum_sha256 ~ '^[0-9a-fA-F]{64}$'
        )
    )
);

CREATE INDEX IF NOT EXISTS ix_geo_ref_communes_province_municipality
    ON geo_ref.communes (province_id, municipality_id);

-- -----------------------------------------------------------------------------
-- geo_ref.territorial_boundaries — Polígonos PostGIS para ST_Covers autoritativo
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS geo_ref.territorial_boundaries (
    boundary_id                   BIGSERIAL PRIMARY KEY,
    admin_level                   TEXT NOT NULL CHECK (admin_level IN ('province', 'municipality', 'commune')),
    unit_id                       TEXT NOT NULL,
    province_id                   TEXT NOT NULL REFERENCES geo_ref.provinces(id) ON DELETE RESTRICT,
    official_code                 TEXT,
    unit_name                     TEXT NOT NULL,
    geom                          geometry(MultiPolygon, 4326) NOT NULL,
    valid_from                    DATE NOT NULL,
    valid_to                      DATE,
    origin                        TEXT NOT NULL CHECK (origin IN ('OFFICIAL_IGCA', 'PROVISIONAL_DERIVED')),
    source_id                     TEXT NOT NULL,
    dataset_version               TEXT NOT NULL,
    srid                          TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
    diploma_ref                   TEXT,
    checksum_sha256               TEXT,
    attribution                   TEXT,
    is_synthetic                  BOOLEAN NOT NULL DEFAULT FALSE,
    is_authoritative_jurisdiction BOOLEAN NOT NULL DEFAULT FALSE,
    CHECK (valid_to IS NULL OR valid_to >= valid_from),
    CHECK (ST_SRID(geom) = 4326),
    CHECK (ST_IsValid(geom)),
    CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-fA-F]{64}$'),
    -- Bloqueio absoluto de promoção implícita de PROVISIONAL_DERIVED / sintético:
    CHECK (
        is_authoritative_jurisdiction = FALSE
        OR (
            origin = 'OFFICIAL_IGCA'
            AND is_synthetic = FALSE
            AND diploma_ref IS NOT NULL AND btrim(diploma_ref) <> ''
            AND checksum_sha256 IS NOT NULL AND checksum_sha256 ~ '^[0-9a-fA-F]{64}$'
        )
    )
);

CREATE INDEX IF NOT EXISTS ix_geo_ref_territorial_boundaries_geom
    ON geo_ref.territorial_boundaries USING GIST (geom);

CREATE INDEX IF NOT EXISTS ix_geo_ref_territorial_boundaries_lookup
    ON geo_ref.territorial_boundaries (origin, is_authoritative_jurisdiction, admin_level, valid_from, valid_to);

-- -----------------------------------------------------------------------------
-- geo_ops.spatial_observations — Escrita operacional isolada e auditada
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS geo_ops.spatial_observations (
    observation_id           TEXT PRIMARY KEY,
    province_id              TEXT NOT NULL REFERENCES geo_ref.provinces(id) ON DELETE RESTRICT,
    resolved_unit_code       TEXT,
    geom                     geometry(Point, 4326),
    capture_source           TEXT CHECK (
        capture_source IS NULL
        OR capture_source IN ('GPS_AUTHORIZED', 'MANUAL_DECLARED', 'GEOCODER_LICENSED', 'SYNTHETIC_DEMO')
    ),
    verification_state       TEXT,
    accuracy_meters          DOUBLE PRECISION CHECK (accuracy_meters IS NULL OR accuracy_meters >= 0),
    captured_at_utc          TIMESTAMPTZ,
    sample_authorization_ref TEXT,
    tenant_id                TEXT,
    classification_rank      INTEGER NOT NULL CHECK (classification_rank >= 0),
    compartment_id           TEXT,
    authorization_ref        TEXT NOT NULL CHECK (btrim(authorization_ref) <> ''),
    origin                   TEXT NOT NULL CHECK (
        origin IN (
            'OFFICIAL_IGCA',
            'PROVISIONAL_DERIVED',
            'LICENSED_VENDOR',
            'USER_AUTHORIZED_GPS',
            'MANUAL_DECLARED',
            'SYNTHETIC_DEMO',
            'UNAVAILABLE'
        )
    ),
    source_id                TEXT NOT NULL CHECK (btrim(source_id) <> ''),
    dataset_version          TEXT NOT NULL CHECK (btrim(dataset_version) <> ''),
    srid                     TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
    diploma_ref              TEXT,
    checksum_sha256          TEXT CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[0-9a-fA-F]{64}$'),
    attribution              TEXT,
    fetched_at_utc           TIMESTAMPTZ,
    is_synthetic             BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at_utc           TIMESTAMPTZ,
    created_at_utc           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (geom IS NULL OR ST_SRID(geom) = 4326),
    CHECK (
        geom IS NULL
        OR (
            capture_source IS NOT NULL
            AND captured_at_utc IS NOT NULL
            AND sample_authorization_ref IS NOT NULL AND btrim(sample_authorization_ref) <> ''
        )
    ),
    CHECK (capture_source <> 'SYNTHETIC_DEMO' OR is_synthetic = TRUE),
    CHECK (origin <> 'SYNTHETIC_DEMO' OR is_synthetic = TRUE)
);

CREATE INDEX IF NOT EXISTS ix_geo_ops_spatial_observations_geom
    ON geo_ops.spatial_observations USING GIST (geom)
    WHERE geom IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_geo_ops_spatial_observations_authz
    ON geo_ops.spatial_observations (tenant_id, classification_rank, compartment_id, province_id, is_synthetic);

-- -----------------------------------------------------------------------------
-- Template de papéis com mínimo privilégio (executar apenas com DBA autorizado)
-- -----------------------------------------------------------------------------
-- REVOKE ALL ON SCHEMA geo_ref FROM PUBLIC;
-- REVOKE ALL ON SCHEMA geo_ops FROM PUBLIC;
--
-- -- Papel somente leitura para catálogo e ST_Covers:
-- -- CREATE ROLE geo_ref_ro NOLOGIN;
-- GRANT USAGE ON SCHEMA geo_ref TO geo_ref_ro;
-- GRANT SELECT ON ALL TABLES IN SCHEMA geo_ref TO geo_ref_ro;
-- REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA geo_ref FROM geo_ref_ro;
--
-- -- Papel operacional isolado (sem escrita em geo_ref, sem DELETE em geo_ops):
-- -- CREATE ROLE geo_ops_rw NOLOGIN;
-- GRANT USAGE ON SCHEMA geo_ops TO geo_ops_rw;
-- GRANT SELECT, INSERT ON geo_ops.spatial_observations TO geo_ops_rw;
-- REVOKE UPDATE, DELETE, TRUNCATE ON geo_ops.spatial_observations FROM geo_ops_rw;
-- REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA geo_ref FROM geo_ops_rw;

COMMIT;

-- -----------------------------------------------------------------------------
-- Rollback (referência manual — ordem inversa das FKs RESTRICT, apenas staging):
-- -----------------------------------------------------------------------------
-- BEGIN;
-- DROP TABLE IF EXISTS geo_ops.spatial_observations;
-- DROP TABLE IF EXISTS geo_ref.territorial_boundaries;
-- DROP TABLE IF EXISTS geo_ref.communes;
-- DROP TABLE IF EXISTS geo_ref.municipalities;
-- DROP TABLE IF EXISTS geo_ref.provinces;
-- DROP SCHEMA IF EXISTS geo_ops;
-- DROP SCHEMA IF EXISTS geo_ref;
-- COMMIT;

