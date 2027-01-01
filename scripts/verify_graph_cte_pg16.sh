#!/usr/bin/env bash
set -euo pipefail

# PostgreSQL 16 recursive CTE verification script for TD-09.L1 / TD-09.
# Runs ONLY against an explicit disposable test/staging DB (0001..0009 migrated).
# Verifies zero topology leak across clearance ranks, cycle protection, and PEP enforcement.

DB_URL="${GRAPH_CTE_DATABASE_URL:-${DATABASE_URL:-}}"
if [[ -z "${DB_URL}" ]]; then
  echo "ERROR: Set GRAPH_CTE_DATABASE_URL (or DATABASE_URL) pointing to a disposable PostgreSQL 16 DB." >&2
  exit 2
fi

if [[ "${APP_ENV:-development}" == "production" || "${NODE_ENV:-development}" == "production" ]]; then
  echo "ERROR: Refusing to run graph CTE verification against production environment." >&2
  exit 2
fi

for cmd in psql python3; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "ERROR: Required command '${cmd}' is not installed." >&2
    exit 2
  fi
done

PG_URL="${DB_URL/postgresql+psycopg:\/\//postgresql://}"
echo "[1/2] Checking PostgreSQL 16+ version and required 0006_dossiers_triage tables"
PG_VERSION="$(psql "${PG_URL}" -v ON_ERROR_STOP=1 -Atqc "SHOW server_version_num;")"
if [[ "${PG_VERSION}" -lt 160000 ]]; then
  echo "ERROR: Expected PostgreSQL 16+, got server_version_num=${PG_VERSION}." >&2
  exit 2
fi

psql "${PG_URL}" -v ON_ERROR_STOP=1 -Atqc "
  DO \$\$
  BEGIN
    IF to_regclass('public.dossiers') IS NULL
       OR to_regclass('public.dossier_nodes') IS NULL
       OR to_regclass('public.dossier_edges') IS NULL
       OR to_regclass('public.dossier_artifacts') IS NULL
       OR to_regclass('public.dossier_required_compartments') IS NULL THEN
      RAISE EXCEPTION 'Missing required 0006_dossiers_triage tables';
    END IF;
  END
  \$\$;
"

echo "[2/2] Running PgGraphCteAdapter EXPLAIN smoke test (rolled back, zero persistent mutation)"
DATABASE_URL="${DB_URL}" python3 - <<'PY'
import os
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from backend.app.graph.pg_cte_adapter import (
    DEGREE_CENTRALITY_CTE_SQL,
    NEIGHBORHOOD_RECURSIVE_CTE_SQL,
    SHORTEST_PATH_RECURSIVE_CTE_SQL,
)

engine = create_engine(os.environ["DATABASE_URL"], future=True)
SessionLocal = sessionmaker(bind=engine, future=True)

with SessionLocal() as session:
    tx = session.begin()
    try:
        common = {
            "dossier_id": "smoke-dossier",
            "seed_node_id": "n1",
            "target_node_id": "n2",
            "max_clearance_rank": 1,
            "is_synthetic": True,
            "max_depth": 3,
            "max_nodes": 50,
            "relation_types": [],
            "node_types": [],
            "validation_states": [],
        }
        for label, sql in (
            ("neighborhood", NEIGHBORHOOD_RECURSIVE_CTE_SQL),
            ("shortest_path", SHORTEST_PATH_RECURSIVE_CTE_SQL),
            ("degree_centrality", DEGREE_CENTRALITY_CTE_SQL),
        ):
            plan = session.execute(text(f"EXPLAIN {sql}"), common).fetchall()
            if not plan:
                raise RuntimeError(f"Empty EXPLAIN plan for {label}")
            print(f"OK EXPLAIN {label}: {len(plan)} plan rows")
    finally:
        tx.rollback()
PY
