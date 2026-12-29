#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness de integração real PostgreSQL 16 para a Fase 5.3.
#
# Valida, numa base efémera isolada (sinse_dossiers_pg16_*):
#   1. Migrações 0001..0004 via backend/alembic.ini + snapshot do catálogo public.
#   2. Cadeia linear promovida 0005_audit_events_append_only -> 0006_dossiers_triage
#      a partir de backend/alembic/versions/ (head único, sem duplicados em versions_candidate/).
#   3. Alinhamento dos 8 modelos ORM (backend/app/models.py) com o schema real PG16
#      (colunas, 17 FKs ON DELETE RESTRICT, 10 índices, 3 UNIQUEs compostos, 0 ARRAY/TEXT[]).
#   4. Operações reais via SqlAlchemyDossierTriageRepository (CRUD, triagem, promoção,
#      descarte com envelope DISCARDED_RETENTION_POLICY e anti-canary, grafo, eventos
#      temporais, compartimentos e paginação estrita default=25 / max=100).
#   5. Restrições nativas PostgreSQL 16 (FKs, ON DELETE RESTRICT, is_synthetic,
#      integridade intra-dossier, anti-loop, relação proibida).
#   6. Auditoria transaccional na mesma sessão + falha real via trigger BEFORE INSERT
#      em audit_events comprovando rollback integral e erro 503 AUDIT_LOG_FAILED.
#   7. Execução do teste PG16 em backend/tests/test_dossiers_triage_phase5_3.py.
#   8. Downgrade 0005 -> 0004 sem resíduos (diff de catálogo idêntico ao snapshot pré-0005).
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Executa EXCLUSIVAMENTE em base efémera criada e destruída por este script.
#   - Exige APP_ENV em {staging, test, ci}, CONFIRM_EPHEMERAL_DB=true e URL descartável.
#   - Sai com código 2 (BLOCKED) caso binários ou pacotes Python obrigatórios faltem.

APP_ENV_NORM="${APP_ENV:-}"
APP_ENV_NORM="${APP_ENV_NORM,,}"
APP_ENV_NORM="${APP_ENV_NORM//[[:space:]]/}"
case "${APP_ENV_NORM}" in
  staging|test|ci)
    ;;
  "")
    echo "FAIL: Recusado — APP_ENV não definido (valores permitidos: staging, test, ci)." >&2
    exit 1
    ;;
  *)
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar criação/destruição de DB efémera." >&2
  exit 1
fi

MISSING_ITEMS=()
for bin in psql python3 alembic; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    MISSING_ITEMS+=("bin:${bin}")
  fi
done

if command -v python3 >/dev/null 2>&1; then
  for mod in sqlalchemy psycopg alembic; do
    if ! python3 -c "import ${mod}" >/dev/null 2>&1; then
      MISSING_ITEMS+=("py:${mod}")
    fi
  done
fi

if [[ "${#MISSING_ITEMS[@]}" -gt 0 ]]; then
  echo "BLOCKED: Pré-requisitos em falta para integração Fase 5.3 PG16: ${MISSING_ITEMS[*]}" >&2
  exit 2
fi

if [[ -z "${EPHEMERAL_ADMIN_DATABASE_URL:-}" ]]; then
  echo "FAIL: EPHEMERAL_ADMIN_DATABASE_URL é obrigatória." >&2
  exit 1
fi

validate_disposable_db_url() {
  local raw_url="$1"
  local allow_nonlocal="$2"
  python3 - "${raw_url}" "${allow_nonlocal}" <<'PY'
import ipaddress
import re
import sys
from urllib.parse import urlparse

raw_url, allow_nonlocal = sys.argv[1], sys.argv[2] == "true"
parsed = urlparse(raw_url)
if parsed.scheme not in {"postgresql", "postgresql+psycopg"}:
    sys.stderr.write("FAIL: Esquema de DB inválido (exigido postgresql ou postgresql+psycopg).\n")
    sys.exit(1)
db_name = (parsed.path or "").lstrip("/")
if not db_name:
    sys.stderr.write("FAIL: URL de DB efémera sem nome de base de dados.\n")
    sys.exit(1)
if re.search(r"(^|[_-])(prod|production|live|operational)([_-]|$)", db_name, re.IGNORECASE):
    sys.stderr.write(f"FAIL: Recusado — nome de DB '{db_name}' parece operacional/produção.\n")
    sys.exit(1)
host = (parsed.hostname or "").strip().lower()
if not host:
    sys.stderr.write("FAIL: URL de DB efémera sem hostname.\n")
    sys.exit(1)
is_local = host == "localhost"
if not is_local:
    try:
        is_local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_local = False
if not is_local and not allow_nonlocal:
    sys.stderr.write(
        "FAIL: Recusado — host de DB efémera não é loopback (defina CONFIRM_NONLOCAL_EPHEMERAL_HOST=true se descartável).\n"
    )
    sys.exit(1)
print(db_name)
PY
}

ADMIN_DB_NAME="$(validate_disposable_db_url "${EPHEMERAL_ADMIN_DATABASE_URL}" "${CONFIRM_NONLOCAL_EPHEMERAL_HOST:-false}")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROMOTED_AUDIT_FILE="${REPO_ROOT}/backend/alembic/versions/0005_audit_events_append_only.py"
PROMOTED_DOSSIERS_FILE="${REPO_ROOT}/backend/alembic/versions/0006_dossiers_triage.py"

for promoted in "${PROMOTED_AUDIT_FILE}" "${PROMOTED_DOSSIERS_FILE}"; do
  if [[ ! -f "${promoted}" ]]; then
    echo "FAIL: Migração promovida não encontrada: ${promoted}" >&2
    exit 1
  fi
done
for leftover in "0005_audit_events_append_only.py" "0005_dossiers_triage.py" "0006_dossiers_triage.py"; do
  if [[ -f "${REPO_ROOT}/backend/alembic/versions_candidate/${leftover}" ]]; then
    echo "FAIL: ${leftover} não deve permanecer duplicado em backend/alembic/versions_candidate/." >&2
    exit 1
  fi
done

RUN_TS="$(date -u +%Y%m%d%H%M%S)"
DB_TEST="sinse_dossiers_pg16_${RUN_TS}_$$"
if [[ ! "${DB_TEST}" =~ ^sinse_dossiers_pg16_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de base efémera inválido." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${DB_TEST}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
DB_CREATED=0
CLEANUP_DONE=0

build_db_url() {
  local base_url="$1"
  local db_name="$2"
  local scheme="$3"
  python3 - "${base_url}" "${db_name}" "${scheme}" <<'PY'
import sys
from urllib.parse import quote, urlparse, urlunparse
parsed = urlparse(sys.argv[1])
host = parsed.hostname or "127.0.0.1"
if ":" in host and not host.startswith("["):
    host = f"[{host}]"
port = f":{parsed.port}" if parsed.port else ""
if parsed.username is not None:
    pw = quote(parsed.password or "", safe="")
    userinfo = f"{quote(parsed.username, safe='')}:{pw}@" if parsed.password is not None else f"{quote(parsed.username, safe='')}@"
else:
    userinfo = ""
print(urlunparse((sys.argv[3], f"{userinfo}{host}{port}", f"/{sys.argv[2]}", "", parsed.query, "")))
PY
}

drop_ephemeral_db() {
  local db_name="$1"
  PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 -v target_db="${db_name}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
  PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
    -c "DROP DATABASE IF EXISTS \"${db_name}\";" >/dev/null 2>&1 || true
}

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e
  if [[ "${DB_CREATED}" -eq 1 && "${DB_TEST}" =~ ^sinse_dossiers_pg16_[0-9]+_[0-9]+$ ]]; then
    drop_ephemeral_db "${DB_TEST}"
  fi
  rm -rf "${TMP_DIR}"
  exit "${exit_code}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

snapshot_catalog() {
  local target_url="$1"
  local out_file="$2"
  PGCONNECT_TIMEOUT=5 psql "${target_url}" -v ON_ERROR_STOP=1 -tA <<'SQL' > "${out_file}"
SELECT 'table:' || tablename FROM pg_tables WHERE schemaname = 'public'
UNION ALL
SELECT 'index:' || indexname FROM pg_indexes WHERE schemaname = 'public'
UNION ALL
SELECT 'constraint:' || conname || '@' || conrelid::regclass::text
  FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
 WHERE n.nspname = 'public'
UNION ALL
SELECT 'trigger:' || tgname || '@' || tgrelid::regclass::text
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal
UNION ALL
SELECT 'function:' || p.proname
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE n.nspname = 'public'
ORDER BY 1;
SQL
}

# =============================================================================
# 1. Criar base efémera, aplicar 0001..0004 e snapshot do catálogo
# =============================================================================
PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DB_TEST}\";" >/dev/null
DB_CREATED=1
TEST_PSQL="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_TEST}" "postgresql")"
TEST_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_TEST}" "postgresql+psycopg")"

CUR_DB="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB}" != "${DB_TEST}" ]]; then
  echo "FAIL: Isolamento violado (${CUR_DB} != ${DB_TEST})" >&2
  exit 1
fi

PG_VER="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SHOW server_version_num;" | tr -d '[:space:]')"
if [[ "${PG_VER}" -lt 130000 ]]; then
  echo "FAIL: PostgreSQL ${PG_VER} < 130000" >&2
  exit 1
fi
echo "PASS: PostgreSQL server_version_num=${PG_VER} (db=${DB_TEST})"

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${TEST_SA}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
REV_BASE="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_BASE}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Revisão base inesperada: '${REV_BASE}'" >&2
  exit 1
fi
echo "PASS: Base efémera em alembic_version = ${REV_BASE}"

snapshot_catalog "${TEST_PSQL}" "${TMP_DIR}/catalog_before.txt"

# =============================================================================
# 2. Aplicar cadeia promovida 0005 -> 0006 a partir de versions/
# =============================================================================
PROMOTED_INI="${TMP_DIR}/alembic_promoted.ini"
cat > "${PROMOTED_INI}" <<EOF
[alembic]
script_location = ${REPO_ROOT}/backend/alembic
version_path_separator = os
version_locations = ${REPO_ROOT}/backend/alembic/versions
prepend_sys_path = ${REPO_ROOT}/backend
sqlalchemy.url =

[loggers]
keys = root,sqlalchemy,alembic

[handlers]
keys = console

[formatters]
keys = generic

[logger_root]
level = WARN
handlers = console

[logger_sqlalchemy]
level = WARN
handlers =
qualname = sqlalchemy.engine

[logger_alembic]
level = INFO
handlers =
qualname = alembic

[handler_console]
class = StreamHandler
args = (sys.stderr,)
level = NOTSET
formatter = generic

[formatter_generic]
format = %(levelname)-5.5s [%(name)s] %(message)s
datefmt = %H:%M:%S
EOF

HEADS_OUT="$(DATABASE_URL="${TEST_SA}" alembic -c "${PROMOTED_INI}" heads | awk 'NF {print $1}')"
if [[ "${HEADS_OUT}" != "0006_dossiers_triage" && "${HEADS_OUT}" != "0007_media_assets_persistence" && "${HEADS_OUT}" != "0008_role_permission_bootstrap" && "${HEADS_OUT}" != "0009_watchlists_outbox_persistence" ]]; then
  echo "FAIL: Grafo Alembic activo não possui head único esperado ('0006_dossiers_triage', '0007_media_assets_persistence', '0008_role_permission_bootstrap' ou '0009_watchlists_outbox_persistence') (obtido: '${HEADS_OUT}')" >&2
  exit 1
fi
echo "PASS: Grafo Alembic activo linear com head único = ${HEADS_OUT}"

DATABASE_URL="${TEST_SA}" alembic -c "${PROMOTED_INI}" upgrade 0006_dossiers_triage
REV_0006="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_0006}" != "0006_dossiers_triage" ]]; then
  echo "FAIL: Upgrade promovido falhou (alembic_version='${REV_0006}')" >&2
  exit 1
fi
echo "PASS: Cadeia promovida aplicada (0004 -> 0005_audit_events_append_only -> 0006_dossiers_triage)"

PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_bad_outcome_blocked BOOLEAN := FALSE;
  v_upd_blocked BOOLEAN := FALSE;
  v_del_blocked BOOLEAN := FALSE;
  v_event_id UUID;
BEGIN
  BEGIN
    BEGIN
      INSERT INTO public.audit_events (id, timestamp, event, actor, outcome, ip_address, detail)
      VALUES (gen_random_uuid(), now(), 'pg16.invalid_outcome', 'pg16', 'INVALID', '127.0.0.1', '{}');
    EXCEPTION WHEN check_violation THEN
      v_bad_outcome_blocked := TRUE;
    END;
    IF NOT v_bad_outcome_blocked THEN
      RAISE EXCEPTION 'FAIL: chk_audit_events_outcome nao bloqueou outcome INVALID';
    END IF;

    INSERT INTO public.audit_events (id, timestamp, event, actor, outcome, ip_address, detail)
    VALUES (gen_random_uuid(), now(), 'pg16.append_only', 'pg16', 'INFO', '127.0.0.1', '{}')
    RETURNING id INTO v_event_id;

    BEGIN
      UPDATE public.audit_events SET outcome = 'DENIED' WHERE id = v_event_id;
    EXCEPTION WHEN OTHERS THEN
      IF SQLERRM LIKE '%append-only%' THEN
        v_upd_blocked := TRUE;
      END IF;
    END;

    BEGIN
      DELETE FROM public.audit_events WHERE id = v_event_id;
    EXCEPTION WHEN OTHERS THEN
      IF SQLERRM LIKE '%append-only%' THEN
        v_del_blocked := TRUE;
      END IF;
    END;

    IF NOT v_upd_blocked OR NOT v_del_blocked THEN
      RAISE EXCEPTION 'FAIL: trg_audit_events_append_only falhou (upd=%, del=%)', v_upd_blocked, v_del_blocked;
    END IF;

    RAISE EXCEPTION 'PG16_ROLLBACK_OK' USING ERRCODE = 'P0001';
  EXCEPTION WHEN SQLSTATE 'P0001' THEN
    IF SQLERRM <> 'PG16_ROLLBACK_OK' THEN
      RAISE;
    END IF;
  END;
END $$;
SQL
echo "PASS: public.audit_events chk_audit_events_outcome + trg_audit_events_append_only activos"

# =============================================================================
# 3. Validar 8 modelos ORM, Adapter real, FKs RESTRICT, is_synthetic,
#    paginação 25/100 e rollback real 503 AUDIT_LOG_FAILED no PostgreSQL 16
# =============================================================================
REPO_ROOT="${REPO_ROOT}" TEST_SA_URL="${TEST_SA}" python3 - <<'PY'
from __future__ import annotations

import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

repo_root = Path(os.environ["REPO_ROOT"])
sys.path.insert(0, str(repo_root / "backend"))

import sqlalchemy as sa
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.dossiers import EvidenceBucket, ValidationState
from app.dossiers_triage_ports import (
    AUDIT_LOG_FAILED_CODE,
    DISCARDED_RETENTION_POLICY_REASON,
    DossierArtifactCreateInput,
    DossierCompartmentAssignInput,
    DossierCreateInput,
    DossierEdgeCreateInput,
    DossierNodeCreateInput,
    DossierRepositoryPort,
    DossierTemporalEventCreateInput,
    DossierTriageAuditError,
    DossierTriageConflictError,
    DossierTriageNotFoundError,
    DossierTriageValidationError,
    DossierUpdateInput,
    SyntheticIsolationError,
    TriageDiscardInput,
    TriageItemCreateInput,
    TriagePromoteInput,
    TriageRepositoryPort,
    TriageStatus,
    CrossDossierReferenceError,
    compute_canonical_payload_sha256,
)
from app.dossiers_triage_repository import SqlAlchemyDossierTriageRepository
from app.models import (
    AuditEvent,
    Dossier,
    DossierArtifactModel,
    DossierEdge,
    DossierNode,
    DossierNodeArtifact,
    DossierRequiredCompartment,
    DossierTemporalEvent,
    Role,
    TriageItem,
    User,
)

engine = sa.create_engine(os.environ["TEST_SA_URL"], future=True)

# ---------------------------------------------------------------------------
# A. Alinhamento estrito dos 8 modelos ORM com o schema real criado pela 0005
# ---------------------------------------------------------------------------
orm_models = [
    Dossier,
    TriageItem,
    DossierArtifactModel,
    DossierNode,
    DossierNodeArtifact,
    DossierEdge,
    DossierTemporalEvent,
    DossierRequiredCompartment,
]
expected_tables = [
    "dossiers",
    "triage_items",
    "dossier_artifacts",
    "dossier_nodes",
    "dossier_node_artifacts",
    "dossier_edges",
    "dossier_temporal_events",
    "dossier_required_compartments",
]
assert [m.__tablename__ for m in orm_models] == expected_tables, "Ordem/lista de tabelas ORM divergente"

with engine.connect() as conn:
    for model in orm_models:
        tbl = model.__tablename__
        db_cols = {
            row[0]
            for row in conn.execute(
                sa.text(
                    "SELECT column_name FROM information_schema.columns "
                    "WHERE table_schema = 'public' AND table_name = :t"
                ),
                {"t": tbl},
            )
        }
        orm_cols = {col.name for col in model.__table__.columns}
        assert db_cols == orm_cols, f"Colunas divergentes em {tbl}: orm={sorted(orm_cols)} db={sorted(db_cols)}"

        # Proibir ARRAY / TEXT[]
        arr_cols = conn.execute(
            sa.text(
                "SELECT column_name, data_type FROM information_schema.columns "
                "WHERE table_schema = 'public' AND table_name = :t AND data_type = 'ARRAY'"
            ),
            {"t": tbl},
        ).all()
        assert not arr_cols, f"Coluna ARRAY proibida em {tbl}: {arr_cols}"

    fk_rows = conn.execute(
        sa.text(
            "SELECT c.conname, c.confdeltype "
            "FROM pg_constraint c "
            "JOIN pg_class cl ON cl.oid = c.conrelid "
            "JOIN pg_namespace n ON n.oid = cl.relnamespace "
            "WHERE n.nspname = 'public' AND c.contype = 'f' AND cl.relname = ANY(:tbls)"
        ),
        {"tbls": expected_tables},
    ).all()
    assert len(fk_rows) == 17, f"Esperadas 17 FKs nas tabelas 0005, obtidas {len(fk_rows)}"
    non_restrict = [r for r in fk_rows if r[1] != "r"]
    assert not non_restrict, f"FKs sem ON DELETE RESTRICT: {non_restrict}"

    idx_count = conn.execute(
        sa.text(
            "SELECT count(*) FROM pg_indexes "
            "WHERE schemaname = 'public' AND indexname LIKE 'ix_%' "
            "AND tablename = ANY(:tbls)"
        ),
        {"tbls": expected_tables},
    ).scalar_one()
    assert idx_count == 10, f"Esperados 10 índices ix_* em 0005, obtidos {idx_count}"

print("PASS: 8 modelos ORM alinhados com PG16 (colunas exactas, 17 FKs RESTRICT, 10 índices, 0 ARRAY)")

# ---------------------------------------------------------------------------
# B. Seed mínimo de utilizadores de teste (reutilizando role existente)
# ---------------------------------------------------------------------------
user_op_id = uuid.uuid4()
user_aud_id = uuid.uuid4()
with Session(engine) as s:
    role_id = s.scalar(sa.select(Role.id).order_by(Role.id.asc()).limit(1))
    if role_id is None:
        role_id = "pg16_phase53_role"
        s.add(Role(id=role_id, label="PG16 Phase 5.3 Test Role"))
        s.flush()
    s.add(
        User(
            id=user_op_id,
            identifier="pg16.phase53.op@sinse.local",
            role_id=role_id,
            password_hash="not-for-auth-hash",
            password_salt="not-for-auth-salt",
            active=True,
        )
    )
    s.add(
        User(
            id=user_aud_id,
            identifier="pg16.phase53.aud@sinse.local",
            role_id=role_id,
            password_hash="not-for-auth-hash",
            password_salt="not-for-auth-salt",
            active=True,
        )
    )
    s.commit()

tick = datetime(2026, 12, 26, 10, 0, 0, tzinfo=timezone.utc)


def next_clock() -> datetime:
    global tick
    val = tick
    tick = tick + timedelta(seconds=1)
    return val


# ---------------------------------------------------------------------------
# C. Track A: CRUD real, Triagem, Promoção, Descarte, Grafo, Temporal, Paginação
# ---------------------------------------------------------------------------
with Session(engine) as s:
    repo = SqlAlchemyDossierTriageRepository(s, clock=next_clock)
    assert isinstance(repo, DossierRepositoryPort)
    assert isinstance(repo, TriageRepositoryPort)

    # Dossiers operacionais + sintético
    d1 = repo.create_dossier(
        DossierCreateInput(
            dossier_id="PG16-DOS-OP-1",
            title="Dossier Operacional PG16 1",
            classification_rank=2,
            validation_state=ValidationState.VERIFIED,
            correlation_id="CORR-PG16-1",
            created_by_user_id=str(user_op_id),
            is_synthetic=False,
        ),
        actor="analista.pg16",
        ip_address="127.0.0.1",
    )
    assert d1.classification_level == "RESERVADO"

    repo.create_dossier(
        DossierCreateInput(
            dossier_id="PG16-DOS-OP-2",
            title="Dossier Operacional PG16 2",
            classification_rank=4,
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="CORR-PG16-2",
            created_by_user_id=str(user_op_id),
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.create_dossier(
        DossierCreateInput(
            dossier_id="PG16-DOS-SYN-1",
            title="Dossier Sintetico PG16",
            classification_rank=1,
            validation_state=ValidationState.DISPUTED,
            correlation_id="CORR-PG16-SYN",
            created_by_user_id=str(user_op_id),
            is_synthetic=True,
        ),
        actor="analista.pg16",
    )

    got = repo.get_dossier("PG16-DOS-OP-1")
    assert got is not None and got.title == "Dossier Operacional PG16 1"

    upd = repo.update_dossier(
        "PG16-DOS-OP-1",
        DossierUpdateInput(title="Dossier Operacional Actualizado", classification_rank=3),
        actor="analista.pg16",
    )
    assert upd is not None and upd.classification_level == "SECRETO"

    # Triagem: promote + discard com envelope DISCARDED_RETENTION_POLICY
    raw_canary = {"canary": "CANARY_PG16_SECRET_999", "detail": "sensitive"}
    repo.enqueue_triage_item(
        TriageItemCreateInput(
            item_id="PG16-TRI-PROM-1",
            provider_id="gleif_entities",
            source_id="src-gleif",
            correlation_id="CORR-T1",
            query_hash="b" * 64,
            classification_rank=2,
            payload_json={"entity": "ACME"},
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.enqueue_triage_item(
        TriageItemCreateInput(
            item_id="PG16-TRI-DISC-1",
            provider_id="osm_nominatim",
            source_id="src-osm",
            correlation_id="CORR-T2",
            query_hash="c" * 64,
            classification_rank=1,
            payload_json=raw_canary,
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )

    # Promoção sintético <-> operacional bloqueada
    try:
        repo.promote_triage_item(
            TriagePromoteInput(
                item_id="PG16-TRI-PROM-1",
                promoted_dossier_id="PG16-DOS-SYN-1",
                decision_by_user_id=str(user_aud_id),
                decision_reason="mismatch",
            ),
            actor="auditor.pg16",
        )
        raise AssertionError("Promoção cross-synthetic deveria falhar")
    except SyntheticIsolationError:
        pass

    promoted = repo.promote_triage_item(
        TriagePromoteInput(
            item_id="PG16-TRI-PROM-1",
            promoted_dossier_id="PG16-DOS-OP-1",
            decision_by_user_id=str(user_aud_id),
            decision_reason="verificado",
        ),
        actor="auditor.pg16",
    )
    assert promoted.triage_status == TriageStatus.PROMOTED
    assert promoted.promoted_dossier_id == "PG16-DOS-OP-1"

    discarded = repo.discard_triage_item(
        TriageDiscardInput(
            item_id="PG16-TRI-DISC-1",
            decision_by_user_id=str(user_aud_id),
            decision_reason="politica retencao",
        ),
        actor="auditor.pg16",
    )
    assert discarded.triage_status == TriageStatus.DISCARDED
    assert discarded.payload_json["redacted"] is True
    assert discarded.payload_json["reason"] == DISCARDED_RETENTION_POLICY_REASON
    assert discarded.payload_json["original_sha256"] == compute_canonical_payload_sha256(raw_canary)
    assert "CANARY_PG16_SECRET_999" not in str(discarded.payload_json)

    # Grafo, artefactos, eventos temporais e compartimento
    repo.attach_artifact(
        DossierArtifactCreateInput(
            artifact_id="PG16-ART-OP-1",
            dossier_id="PG16-DOS-OP-1",
            source_triage_item_id="PG16-TRI-PROM-1",
            source="src-gleif",
            artifact_type="doc",
            bucket=EvidenceBucket.FACT_CONFIRMED,
            classification_rank=2,
            provenance_date_utc="2026-12-26T09:00:00Z",
            validation_state=ValidationState.VERIFIED,
            correlation_id="CORR-A1",
            summary="Oficio confirmado",
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.attach_artifact(
        DossierArtifactCreateInput(
            artifact_id="PG16-ART-OP-2",
            dossier_id="PG16-DOS-OP-2",
            source="src-gleif",
            artifact_type="doc",
            bucket=EvidenceBucket.METADATA,
            classification_rank=4,
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="CORR-A2",
            summary="Outro dossier",
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.attach_artifact(
        DossierArtifactCreateInput(
            artifact_id="PG16-ART-SYN-1",
            dossier_id="PG16-DOS-SYN-1",
            source="src-sim",
            artifact_type="doc",
            bucket=EvidenceBucket.UNVERIFIED_CONTENT,
            classification_rank=1,
            validation_state=ValidationState.DISPUTED,
            correlation_id="CORR-AS1",
            summary="Sintetico",
            is_synthetic=True,
        ),
        actor="analista.pg16",
    )
    repo.create_node(
        DossierNodeCreateInput(
            node_id="PG16-NOD-1A",
            dossier_id="PG16-DOS-OP-1",
            label="Entidade A",
            node_type="entidade",
            source="src-gleif",
            classification_rank=2,
            validation_state=ValidationState.VERIFIED,
            correlation_id="CORR-N1A",
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.create_node(
        DossierNodeCreateInput(
            node_id="PG16-NOD-1B",
            dossier_id="PG16-DOS-OP-1",
            label="Entidade B",
            node_type="processo",
            source="src-gleif",
            classification_rank=2,
            validation_state=ValidationState.VERIFIED,
            correlation_id="CORR-N1B",
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )
    repo.create_node(
        DossierNodeCreateInput(
            node_id="PG16-NOD-2A",
            dossier_id="PG16-DOS-OP-2",
            label="Entidade 2A",
            node_type="entidade",
            source="src-gleif",
            classification_rank=4,
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="CORR-N2A",
            is_synthetic=False,
        ),
        actor="analista.pg16",
    )

    # Rejeições via Adapter (cross-dossier & synthetic)
    for exc_type, kwargs in (
        (CrossDossierReferenceError, dict(node_id="PG16-NOD-1A", artifact_id="PG16-ART-OP-2", dossier_id="PG16-DOS-OP-1", is_synthetic=False)),
        (SyntheticIsolationError, dict(node_id="PG16-NOD-1A", artifact_id="PG16-ART-SYN-1", dossier_id="PG16-DOS-OP-1", is_synthetic=False)),
    ):
        try:
            repo.link_node_artifact(actor="analista.pg16", **kwargs)
            raise AssertionError(f"Esperada excepção {exc_type.__name__}")
        except exc_type:
            pass

    repo.link_node_artifact(
        node_id="PG16-NOD-1A",
        artifact_id="PG16-ART-OP-1",
        dossier_id="PG16-DOS-OP-1",
        is_synthetic=False,
        actor="analista.pg16",
    )

    # Self-loop e relação proibida
    for bad_target, bad_rel in (("PG16-NOD-1A", "documento_vinculado"), ("PG16-NOD-1B", "suspicion")):
        try:
            repo.create_edge(
                DossierEdgeCreateInput(
                    edge_id="PG16-EDG-BAD",
                    dossier_id="PG16-DOS-OP-1",
                    source_node_id="PG16-NOD-1A",
                    target_node_id=bad_target,
                    relation_type=bad_rel,
                    explicit_basis="Oficio validado",
                    evidence_artifact_id="PG16-ART-OP-1",
                    source="src-gleif",
                    classification_rank=2,
                    validation_state=ValidationState.VERIFIED,
                ),
                actor="analista.pg16",
            )
            raise AssertionError("Aresta inválida deveria falhar")
        except DossierTriageValidationError:
            pass

    edge = repo.create_edge(
        DossierEdgeCreateInput(
            edge_id="PG16-EDG-OK",
            dossier_id="PG16-DOS-OP-1",
            source_node_id="PG16-NOD-1A",
            target_node_id="PG16-NOD-1B",
            relation_type="Documento_Vinculado",
            explicit_basis="Oficio n. 42/2026",
            evidence_artifact_id="PG16-ART-OP-1",
            source="src-gleif",
            classification_rank=2,
            validation_state=ValidationState.VERIFIED,
        ),
        actor="analista.pg16",
    )
    assert edge.relation_type == "documento_vinculado"

    ev = repo.create_temporal_event(
        DossierTemporalEventCreateInput(
            event_id="PG16-EVT-1",
            dossier_id="PG16-DOS-OP-1",
            node_id=None,
            artifact_id="PG16-ART-OP-1",
            occurred_at_utc=None,
            label="Sem data comprovada",
            source="src-gleif",
            bucket=EvidenceBucket.METADATA,
            classification_rank=2,
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="CORR-E1",
        ),
        actor="analista.pg16",
    )
    assert ev.occurred_at_utc is None and ev.node_id is None

    comp = repo.assign_required_compartment(
        DossierCompartmentAssignInput(
            dossier_id="PG16-DOS-OP-1",
            compartment_code="op_alpha",
            assigned_by_user_id=str(user_op_id),
        ),
        actor="analista.pg16",
    )
    assert comp.compartment_code == "OP_ALPHA"

    detail = repo.get_dossier_detail("PG16-DOS-OP-1")
    assert detail is not None
    # promote_triage_item materializa atomicamente 1 artefacto, 1 nó (+link) e 1 evento
    # UNVERIFIED_CONTENT/UNVERIFIED derivados de PG16-TRI-PROM-1, além dos registos manuais.
    promoted_art_id = "art:tri:PG16-TRI-PROM-1"
    promoted_node_id = "nod:tri:PG16-TRI-PROM-1"
    promoted_event_id = "evt:tri:PG16-TRI-PROM-1"
    artifacts_by_id = {a.artifact_id: a for a in detail.artifacts}
    nodes_by_id = {n.node_id: n for n in detail.nodes}
    events_by_id = {e.event_id: e for e in detail.temporal_events}
    assert len(detail.artifacts) == 2
    assert set(artifacts_by_id) == {promoted_art_id, "PG16-ART-OP-1"}
    assert artifacts_by_id[promoted_art_id].source_triage_item_id == "PG16-TRI-PROM-1"
    assert artifacts_by_id[promoted_art_id].bucket == EvidenceBucket.UNVERIFIED_CONTENT
    assert artifacts_by_id[promoted_art_id].validation_state == ValidationState.UNVERIFIED
    assert len(detail.nodes) == 3
    assert set(nodes_by_id) == {promoted_node_id, "PG16-NOD-1A", "PG16-NOD-1B"}
    assert nodes_by_id["PG16-NOD-1A"].artifact_ids == ("PG16-ART-OP-1",)
    assert nodes_by_id[promoted_node_id].artifact_ids == (promoted_art_id,)
    assert len(detail.edges) == 1
    assert len(detail.temporal_events) == 2
    assert set(events_by_id) == {promoted_event_id, "PG16-EVT-1"}
    assert events_by_id[promoted_event_id].bucket == EvidenceBucket.UNVERIFIED_CONTENT
    assert events_by_id[promoted_event_id].validation_state == ValidationState.UNVERIFIED
    assert len(detail.required_compartments) == 1

    # Paginação real default=25 / max=100 (criar mais 25 dossiers operacionais => total 27 operacionais)
    for i in range(25):
        repo.create_dossier(
            DossierCreateInput(
                dossier_id=f"PG16-DOS-PAGE-{i:02d}",
                title=f"Paginacao {i:02d}",
                classification_rank=1,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id=f"CORR-PG-{i:02d}",
                created_by_user_id=str(user_op_id),
                is_synthetic=False,
            ),
            actor="analista.pg16",
        )
    p1 = repo.list_dossiers(is_synthetic=False)
    assert p1.limit == 25 and p1.offset == 0 and p1.total == 27 and len(p1.items) == 25
    p2 = repo.list_dossiers(is_synthetic=False, offset=25)
    assert p2.limit == 25 and p2.offset == 25 and p2.total == 27 and len(p2.items) == 2
    p_all = repo.list_dossiers(is_synthetic=False, limit=100)
    assert len(p_all.items) == 27 and p_all.total == 27
    p_syn = repo.list_dossiers(is_synthetic=True)
    assert p_syn.total == 1 and p_syn.items[0].dossier_id == "PG16-DOS-SYN-1"

    try:
        repo.list_dossiers(limit=101)
        raise AssertionError("limit=101 deveria falhar")
    except DossierTriageValidationError:
        pass
    try:
        repo.list_triage_items(limit=0)
        raise AssertionError("limit=0 deveria falhar")
    except DossierTriageValidationError:
        pass

    t_page = repo.list_triage_items(status=TriageStatus.DISCARDED, is_synthetic=False)
    assert t_page.total == 1 and t_page.limit == 25 and t_page.items[0].item_id == "PG16-TRI-DISC-1"

    # Canary não pode vazar em audit_events
    canary_hits = s.scalar(
        sa.select(sa.func.count())
        .select_from(AuditEvent)
        .where(AuditEvent.detail.like("%CANARY_PG16_SECRET_999%"))
    )
    assert canary_hits == 0, f"Canary vazou em audit_events ({canary_hits})"

print("PASS: Track A — CRUD, triagem, promoção, descarte anti-canary, grafo, temporal e paginação 25/100 em PG16")

# ---------------------------------------------------------------------------
# D. Track B: Constraints nativas PG16 (ON DELETE RESTRICT, FKs compostas,
#    is_synthetic e integridade intra-dossier) + rollback real 503 AUDIT_LOG_FAILED
# ---------------------------------------------------------------------------
with engine.begin() as conn:
    # 1. ON DELETE RESTRICT nativo no PG16
    for sql_stmt, label in (
        ("DELETE FROM dossiers WHERE dossier_id = 'PG16-DOS-OP-1'", "delete dossier referenciado"),
        ("DELETE FROM dossier_nodes WHERE node_id = 'PG16-NOD-1A'", "delete node referenciado"),
        ("DELETE FROM triage_items WHERE item_id = 'PG16-TRI-PROM-1'", "delete triage_item referenciado"),
        ("DELETE FROM users WHERE id = :uid", "delete user referenciado"),
    ):
        sp = conn.begin_nested()
        try:
            conn.execute(sa.text(sql_stmt), {"uid": user_op_id})
            raise AssertionError(f"PG16 deveria bloquear ({label}) com ON DELETE RESTRICT")
        except IntegrityError:
            sp.rollback()

    # 2. FK composta is_synthetic e intra-dossier directamente no PG16
    sp = conn.begin_nested()
    try:
        conn.execute(
            sa.text(
                "INSERT INTO dossier_node_artifacts (node_id, artifact_id, dossier_id, is_synthetic) "
                "VALUES ('PG16-NOD-1A', 'PG16-ART-OP-2', 'PG16-DOS-OP-1', false)"
            )
        )
        raise AssertionError("PG16 deveria bloquear link nó-artefacto cross-dossier")
    except IntegrityError:
        sp.rollback()

    sp = conn.begin_nested()
    try:
        conn.execute(
            sa.text(
                "INSERT INTO dossier_node_artifacts (node_id, artifact_id, dossier_id, is_synthetic) "
                "VALUES ('PG16-NOD-1A', 'PG16-ART-SYN-1', 'PG16-DOS-OP-1', false)"
            )
        )
        raise AssertionError("PG16 deveria bloquear link nó-artefacto sintético<->operacional")
    except IntegrityError:
        sp.rollback()

# 3. Falha real no audit_events via trigger BEFORE INSERT -> rollback integral + 503 AUDIT_LOG_FAILED
with engine.begin() as conn:
    conn.execute(
        sa.text(
            """
            CREATE OR REPLACE FUNCTION public.fn_phase53_block_audit_insert()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              RAISE EXCEPTION 'forced audit_events insert failure (phase 5.3 test)'
                USING ERRCODE = 'P0001';
            END;
            $$;
            CREATE TRIGGER trg_phase53_block_audit_insert
            BEFORE INSERT ON public.audit_events
            FOR EACH ROW EXECUTE FUNCTION public.fn_phase53_block_audit_insert();
            """
        )
    )

try:
    with Session(engine) as s:
        repo_fail = SqlAlchemyDossierTriageRepository(s, clock=next_clock)
        # create_dossier deve reverter tudo e lançar 503 AUDIT_LOG_FAILED
        try:
            repo_fail.create_dossier(
                DossierCreateInput(
                    dossier_id="PG16-DOS-ROLLBACK-1",
                    title="Nao deve persistir",
                    classification_rank=1,
                    validation_state=ValidationState.VERIFIED,
                    correlation_id="CORR-RB-1",
                    created_by_user_id=str(user_op_id),
                    is_synthetic=False,
                ),
                actor="analista.pg16",
            )
            raise AssertionError("Deveria levantar DossierTriageAuditError(503)")
        except DossierTriageAuditError as exc:
            assert exc.status_code == 503, f"Esperado 503, obtido {exc.status_code}"
            assert exc.code == AUDIT_LOG_FAILED_CODE, f"Esperado {AUDIT_LOG_FAILED_CODE}, obtido {exc.code}"

    # Nova sessão confirma ausência de dados parciais persistidos
    with Session(engine) as s_check:
        assert s_check.get(Dossier, "PG16-DOS-ROLLBACK-1") is None, "Dossier parcial persistido após falha de auditoria!"

    # Testar rollback em discard_triage_item após falha real no trigger de auditoria
    # Primeiro remover trigger temporariamente para inserir item QUARANTINED
    with engine.begin() as conn:
        conn.execute(sa.text("DROP TRIGGER IF EXISTS trg_phase53_block_audit_insert ON public.audit_events"))
    with Session(engine) as s_seed:
        repo_seed = SqlAlchemyDossierTriageRepository(s_seed, clock=next_clock)
        repo_seed.enqueue_triage_item(
            TriageItemCreateInput(
                item_id="PG16-TRI-RB-1",
                provider_id="rdap_network",
                source_id="src-rdap",
                correlation_id="CORR-TRB-1",
                query_hash="d" * 64,
                classification_rank=1,
                payload_json={"preserved": True},
                is_synthetic=False,
            ),
            actor="analista.pg16",
        )
    with engine.begin() as conn:
        conn.execute(
            sa.text(
                "CREATE TRIGGER trg_phase53_block_audit_insert "
                "BEFORE INSERT ON public.audit_events "
                "FOR EACH ROW EXECUTE FUNCTION public.fn_phase53_block_audit_insert()"
            )
        )
    with Session(engine) as s_disc:
        repo_disc = SqlAlchemyDossierTriageRepository(s_disc, clock=next_clock)
        try:
            repo_disc.discard_triage_item(
                TriageDiscardInput(
                    item_id="PG16-TRI-RB-1",
                    decision_by_user_id=str(user_aud_id),
                    decision_reason="must rollback",
                ),
                actor="auditor.pg16",
            )
            raise AssertionError("discard_triage_item deveria levantar DossierTriageAuditError(503)")
        except DossierTriageAuditError as exc:
            assert exc.status_code == 503 and exc.code == AUDIT_LOG_FAILED_CODE

    with Session(engine) as s_verify:
        row = s_verify.get(TriageItem, "PG16-TRI-RB-1")
        assert row is not None
        assert row.triage_status == "QUARANTINED", f"Estado indevido após rollback: {row.triage_status}"
        assert row.payload_json == {"preserved": True}, f"Payload modificado após rollback: {row.payload_json}"
finally:
    with engine.begin() as conn:
        conn.execute(sa.text("DROP TRIGGER IF EXISTS trg_phase53_block_audit_insert ON public.audit_events"))
        conn.execute(sa.text("DROP FUNCTION IF EXISTS public.fn_phase53_block_audit_insert()"))

print("PASS: Track B — ON DELETE RESTRICT, FKs compostas e rollback real 503 AUDIT_LOG_FAILED em PG16")
engine.dispose()
PY

# Executar também o teste de activação PG16 em test_dossiers_triage_phase5_3.py com gate anti-skip estrito
(
  cd "${REPO_ROOT}"
  APP_ENV=ci \
  ENABLE_PG16_TESTS=true \
  EPHEMERAL_DATABASE_URL="${TEST_SA}" \
  EPHEMERAL_ADMIN_DATABASE_URL="${EPHEMERAL_ADMIN_DATABASE_URL}" \
  python3 - <<'PY'
import sys
import unittest

TARGET = "backend.tests.test_dossiers_triage_phase5_3.Phase53LivePostgresIntegrationPlaceholder.test_sqlalchemy_models_import_cleanly"
suite = unittest.TestLoader().loadTestsFromName(TARGET)
result = unittest.TextTestRunner(verbosity=2).run(suite)
if (
    not result.wasSuccessful()
    or result.testsRun != 1
    or result.skipped
    or result.errors
    or result.failures
):
    sys.stderr.write(
        f"FAIL: Gate anti-skip Phase 5.3 falhou (testsRun={result.testsRun}, "
        f"skipped={len(result.skipped)}, failures={len(result.failures)}, errors={len(result.errors)}).\n"
    )
    sys.exit(1)
PY
)
echo "PASS: test_dossiers_triage_phase5_3 PG16 activation verified (0 skips)"

# =============================================================================
# 4. Downgrade 0005 -> 0004 (sem resíduos) e confirmação da head 0004
# =============================================================================
DATABASE_URL="${TEST_SA}" alembic -c "${PROMOTED_INI}" downgrade 0004_abac_clearance
REV_AFTER="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_AFTER}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Downgrade 0005->0004 falhou (alembic_version='${REV_AFTER}')" >&2
  exit 1
fi

snapshot_catalog "${TEST_PSQL}" "${TMP_DIR}/catalog_after.txt"
if ! diff -u "${TMP_DIR}/catalog_before.txt" "${TMP_DIR}/catalog_after.txt" >&2; then
  echo "FAIL: Downgrade 0005->0004 deixou resíduos no catálogo public" >&2
  exit 1
fi
echo "PASS: Downgrade 0005->0004 limpo (0 resíduos; alembic_version = ${REV_AFTER})"
