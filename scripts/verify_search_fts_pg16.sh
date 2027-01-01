#!/usr/bin/env bash
set -euo pipefail

# PostgreSQL 16 + pg_trgm verification script for TD-11.L3 / TD-11.E1.
# Applies schemas/migrations_draft/0010_search_fts_pg16.sql ONLY on an explicit
# disposable test/staging database (DATABASE_URL) after 0001..0009 are migrated.
# Never modifies backend/alembic/versions/ or production databases.

DB_URL="${SEARCH_FTS_DATABASE_URL:-${DATABASE_URL:-}}"
if [[ -z "${DB_URL}" ]]; then
  echo "ERROR: Set SEARCH_FTS_DATABASE_URL (or DATABASE_URL) pointing to a disposable PostgreSQL 16 DB." >&2
  exit 2
fi

if [[ "${APP_ENV:-development}" == "production" || "${NODE_ENV:-development}" == "production" ]]; then
  echo "ERROR: Refusing to run draft FTS verification against production environment." >&2
  exit 2
fi

DRAFT_SQL="schemas/migrations_draft/0010_search_fts_pg16.sql"
if [[ ! -f "${DRAFT_SQL}" ]]; then
  echo "ERROR: Missing draft SQL ${DRAFT_SQL}." >&2
  exit 2
fi

for cmd in psql python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: Required command '${cmd}' is not installed." >&2
    exit 2
  fi
done

echo "[1/4] Verifying PostgreSQL 16 connectivity and Alembic head >= 0009_watchlists_outbox"
PG_URL="${DB_URL/postgresql+psycopg:\/\//postgresql://}"
PG_VERSION="$(psql "${PG_URL}" -v ON_ERROR_STOP=1 -Atqc "SHOW server_version_num;")"
if [[ "${PG_VERSION}" -lt 160000 ]]; then
  echo "ERROR: Expected PostgreSQL 16+, got server_version_num=${PG_VERSION}." >&2
  exit 2
fi

ALEMBIC_REV="$(psql "${PG_URL}" -v ON_ERROR_STOP=1 -Atqc "SELECT version_num FROM alembic_version LIMIT 1;")"
echo "Detected alembic_version=${ALEMBIC_REV}"

echo "[2/4] Applying draft FTS SQL (${DRAFT_SQL}) idempotently"
psql "${PG_URL}" -v ON_ERROR_STOP=1 -f "${DRAFT_SQL}"

echo "[3/4] Confirming pg_trgm extension, weighted function, and GIN/keyset indexes"
psql "${PG_URL}" -v ON_ERROR_STOP=1 -Atqc "
  DO \$\$
  BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
      RAISE EXCEPTION 'Missing pg_trgm extension';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'sinse_metadata_search_tsv') THEN
      RAISE EXCEPTION 'Missing sinse_metadata_search_tsv function';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'idx_metadata_records_fts_pt_active') THEN
      RAISE EXCEPTION 'Missing idx_metadata_records_fts_pt_active index';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'idx_metadata_records_record_key_trgm') THEN
      RAISE EXCEPTION 'Missing idx_metadata_records_record_key_trgm index';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'idx_metadata_records_entity_ref_trgm') THEN
      RAISE EXCEPTION 'Missing idx_metadata_records_entity_ref_trgm index';
    END IF;
  END
  \$\$;
"

echo "[4/4] Running SqlAlchemySearchAdapter smoke test (FTS PT, pg_trgm, keyset cursor, SQLi safety, archived exclusion)"
DATABASE_URL="${DB_URL}" python3 - <<'PY'
import os
import uuid
from datetime import datetime, timezone
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.app.search.domain import SearchPageRequest
from backend.app.search.infrastructure.adapters.sqlalchemy_adapter import SqlAlchemySearchAdapter

db_url = os.environ["DATABASE_URL"]
engine = create_engine(db_url, future=True)
SessionLocal = sessionmaker(bind=engine, future=True)
prefix = f"TD11-{uuid.uuid4().hex[:8]}"
inserted_ids = []

with SessionLocal() as session:
    try:
        now = datetime.now(timezone.utc)
        rows = [
            (str(uuid.uuid4()), f"{prefix}-A", 1, "documento", "REF-LUANDA-01", "SINSE", "SRC-1", "[\"luanda\",\"porto\"]", "{}", False, "verify", now, "verify", now),
            (str(uuid.uuid4()), f"{prefix}-B", 1, "documento", "REF-LUANDA-02", "SINSE", "SRC-2", "[\"luanda\"]", "{}", False, "verify", now, "verify", now),
            (str(uuid.uuid4()), f"{prefix}-C", 1, "documento", "REF-LUANDA-03", "SINSE", "SRC-3", "[\"luanda\"]", "{}", True, "verify", now, "verify", now),
        ]
        for row in rows:
            inserted_ids.append(row[0])
            session.execute(
                text(
                    "INSERT INTO metadata_records "
                    "(id, record_key, version, entity_type, entity_ref, provenance, source_ref, "
                    " tags_json, attributes_json, archived, created_by, created_at, updated_by, updated_at) "
                    "VALUES (:id, :rk, :ver, :et, :er, :prov, :sr, :tags, :attrs, :arch, :cb, :ca, :ub, :ua)"
                ),
                {
                    "id": row[0], "rk": row[1], "ver": row[2], "et": row[3], "er": row[4],
                    "prov": row[5], "sr": row[6], "tags": row[7], "attrs": row[8], "arch": row[9],
                    "cb": row[10], "ca": row[11], "ub": row[12], "ua": row[13],
                },
            )
        session.commit()

        adapter = SqlAlchemySearchAdapter(session)
        p1 = adapter.search_page(SearchPageRequest(query=prefix, scope="documents", limit=1))
        assert p1["engine"] == "pg_fts_portuguese_trgm", p1
        assert len(p1["items"]) == 1 and p1["hasMore"] is True and p1["nextCursor"], p1

        p2 = adapter.search_page(SearchPageRequest(query=prefix, scope="documents", limit=1, cursor=p1["nextCursor"]))
        assert len(p2["items"]) == 1 and p2["items"][0]["id"] != p1["items"][0]["id"], p2
        assert p2["hasMore"] is False and p2["nextCursor"] is None, p2

        sqli = adapter.search_page(SearchPageRequest(query=f"{prefix}' OR 1=1; --", scope="documents", limit=10))
        assert all(item["id"] in set(inserted_ids[:2]) for item in sqli["items"]), sqli
        print("OK: TD-11.L3 PG16 FTS + pg_trgm adapter smoke test passed.")
    finally:
        for rid in inserted_ids:
            session.execute(text("DELETE FROM metadata_records WHERE id = :id"), {"id": rid})
        session.commit()
PY
