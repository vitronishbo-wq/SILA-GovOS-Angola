#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Dry-run efémero PostgreSQL 16 da cadeia promovida 0005_audit_events_append_only -> 0006_dossiers_triage.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Cria UMA base efémera isolada (sinse_mig_0005_dryrun_*).
#   - Aplica 0001..0004 via backend/alembic.ini.
#   - Faz snapshot do catálogo public em 0004_abac_clearance.
#   - Aplica a cadeia linear promovida 0005_audit_events_append_only -> 0006_dossiers_triage
#     a partir de backend/alembic/versions/ (sem duplicados em versions_candidate/).
#   - Garante head único (0006_dossiers_triage), zero merge heads e valida
#     chk_audit_events_outcome + trg_audit_events_append_only (UPDATE/DELETE bloqueados).
#   - Valida catálogo (8 tabelas, 10 índices, UNIQUEs compostas, FKs RESTRICT, zero TEXT[]),
#     todos os testes positivos/negativos de CHECKs, segregação is_synthetic,
#     integridade intra-dossier, ciclo de vida e anonimização DISCARDED, anti-loop,
#     relações proibidas e ON DELETE RESTRICT.
#   - Reverte via alembic downgrade 0004_abac_clearance (sem CASCADE) e prova
#     igualdade exacta de catálogo public + integridade do trigger 0003.
#   - Sai com código 2 (BLOCKED) listando binários/pacotes em falta se ausentes.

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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para dry-run 0005 (permitidos: staging, test, ci)." >&2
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
  echo "BLOCKED: Pré-requisitos em falta para dry-run 0006_dossiers_triage: ${MISSING_ITEMS[*]}" >&2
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
DB_DRYRUN="sinse_mig_0005_dryrun_${RUN_TS}_$$"
if [[ ! "${DB_DRYRUN}" =~ ^sinse_mig_0005_dryrun_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de base efémera inválido." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${DB_DRYRUN}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
DB_DRYRUN_CREATED=0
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
  if [[ "${DB_DRYRUN_CREATED}" -eq 1 && "${DB_DRYRUN}" =~ ^sinse_mig_0005_dryrun_[0-9]+_[0-9]+$ ]]; then
    drop_ephemeral_db "${DB_DRYRUN}"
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

verify_append_only_trigger() {
  local target_url="$1"
  local label="$2"
  PGCONNECT_TIMEOUT=5 psql "${target_url}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_rec_id UUID := gen_random_uuid();
  v_ver_id UUID := gen_random_uuid();
  v_blocked_upd BOOLEAN := FALSE;
  v_blocked_del BOOLEAN := FALSE;
BEGIN
  INSERT INTO metadata_records (
    id, record_key, version, entity_type, entity_ref, provenance, source_ref,
    tags_json, attributes_json, archived, created_by, updated_by
  ) VALUES (
    v_rec_id, 'COMPAT-0005-' || substr(v_rec_id::text, 1, 8), 1, 'processo', 'ENT-0005', 'compat', 'src-1',
    '[]', '{}', FALSE, 'compat', 'compat'
  );
  INSERT INTO metadata_versions (
    id, record_id, version, change_type, snapshot_json, changed_by
  ) VALUES (
    v_ver_id, v_rec_id, 1, 'create', '{}', 'compat'
  );

  BEGIN
    UPDATE metadata_versions SET change_type = 'tamper' WHERE id = v_ver_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN
      v_blocked_upd := TRUE;
    END IF;
  END;

  BEGIN
    DELETE FROM metadata_versions WHERE id = v_ver_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN
      v_blocked_del := TRUE;
    END IF;
  END;

  IF NOT v_blocked_upd OR NOT v_blocked_del THEN
    RAISE EXCEPTION 'Trigger append-only falhou (upd=%, del=%)', v_blocked_upd, v_blocked_del;
  END IF;
END $$;
SQL
  echo "PASS: ${label} trigger trg_metadata_versions_append_only bloqueia UPDATE e DELETE"
}

# =============================================================================
# 1. Criar DB efémera e aplicar 0001..0004 via alembic.ini activo
# =============================================================================
PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DB_DRYRUN}\";" >/dev/null
DB_DRYRUN_CREATED=1
DRYRUN_PSQL="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_DRYRUN}" "postgresql")"
DRYRUN_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_DRYRUN}" "postgresql+psycopg")"

CUR_DB="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB}" != "${DB_DRYRUN}" ]]; then
  echo "FAIL: Isolamento violado (${CUR_DB} != ${DB_DRYRUN})" >&2
  exit 1
fi

PG_VER="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SHOW server_version_num;" | tr -d '[:space:]')"
if [[ "${PG_VER}" -lt 130000 ]]; then
  echo "FAIL: PostgreSQL ${PG_VER} < 130000 (isfinite/gen_random_uuid exigem PG 13+)" >&2
  exit 1
fi
echo "PASS: PostgreSQL server_version_num=${PG_VER} (>= 130000)"

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${DRYRUN_SA}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
REV_0004="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_0004}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Revisão base inesperada: '${REV_0004}' (esperada '0004_abac_clearance')" >&2
  exit 1
fi
echo "PASS: Base efémera em alembic_version = ${REV_0004}"

snapshot_catalog "${DRYRUN_PSQL}" "${TMP_DIR}/catalog_before.txt"

# =============================================================================
# 2. Gerar alembic_promoted.ini temporário apontando apenas para versions/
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

# Validar head único linear (0006_dossiers_triage ou descendente aprovado 0007/0008/0009)
HEADS_OUT="$(DATABASE_URL="${DRYRUN_SA}" alembic -c "${PROMOTED_INI}" heads | awk 'NF {print $1}')"
if [[ "${HEADS_OUT}" != "0006_dossiers_triage" && "${HEADS_OUT}" != "0007_media_assets_persistence" && "${HEADS_OUT}" != "0008_role_permission_bootstrap" && "${HEADS_OUT}" != "0009_watchlists_outbox_persistence" ]]; then
  echo "FAIL: Grafo Alembic activo não possui head único esperado ('0006_dossiers_triage', '0007_media_assets_persistence', '0008_role_permission_bootstrap' ou '0009_watchlists_outbox_persistence') (obtido: '${HEADS_OUT}')" >&2
  exit 1
fi
echo "PASS: Grafo Alembic activo linear com head único = ${HEADS_OUT}"

# Upgrade 0004 -> 0005_audit_events_append_only -> 0006_dossiers_triage
DATABASE_URL="${DRYRUN_SA}" alembic -c "${PROMOTED_INI}" upgrade 0006_dossiers_triage
REV_0006="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_0006}" != "0006_dossiers_triage" ]]; then
  echo "FAIL: Upgrade promovido falhou (revisão='${REV_0006}')" >&2
  exit 1
fi
echo "PASS: Upgrade linear 0004 -> 0005_audit_events_append_only -> 0006_dossiers_triage"

# Validar chk_audit_events_outcome e trg_audit_events_append_only sem deixar resíduos em audit_events
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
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
      VALUES (gen_random_uuid(), now(), 'dryrun.invalid_outcome', 'dryrun', 'INVALID', '127.0.0.1', '{}');
    EXCEPTION WHEN check_violation THEN
      v_bad_outcome_blocked := TRUE;
    END;
    IF NOT v_bad_outcome_blocked THEN
      RAISE EXCEPTION 'FAIL: chk_audit_events_outcome nao bloqueou outcome INVALID';
    END IF;

    INSERT INTO public.audit_events (id, timestamp, event, actor, outcome, ip_address, detail)
    VALUES (gen_random_uuid(), now(), 'dryrun.append_only', 'dryrun', 'INFO', '127.0.0.1', '{}')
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

    RAISE EXCEPTION 'DRYRUN_ROLLBACK_OK' USING ERRCODE = 'P0001';
  EXCEPTION WHEN SQLSTATE 'P0001' THEN
    IF SQLERRM <> 'DRYRUN_ROLLBACK_OK' THEN
      RAISE;
    END IF;
  END;
END $$;
SQL
echo "PASS: public.audit_events chk_audit_events_outcome + trg_audit_events_append_only activos"

# =============================================================================
# 3. Validar catálogo: 8 tabelas, 10 índices, UNIQUEs compostas, FKs RESTRICT, zero TEXT[]
# =============================================================================
TABLES_0005=(
  dossiers
  triage_items
  dossier_artifacts
  dossier_nodes
  dossier_node_artifacts
  dossier_edges
  dossier_temporal_events
  dossier_required_compartments
)
for tbl in "${TABLES_0005[@]}"; do
  exists="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -v t="public.${tbl}" -tA <<< "SELECT to_regclass(:'t') IS NOT NULL;" | tr -d '[:space:]')"
  if [[ "${exists}" != "t" ]]; then
    echo "FAIL: Tabela 0005 ausente: ${tbl}" >&2
    exit 1
  fi
done
echo "PASS: Todas as 8 tabelas da 0005 presentes"

INDEXES_0005=(
  ix_dossiers_rank_archived
  ix_triage_status_ingested
  ix_triage_correlation
  ix_artifacts_dossier_bucket
  ix_artifacts_dossier_rank
  ix_nodes_dossier_type
  ix_edges_dossier_src_tgt
  ix_edges_evidence_artifact
  ix_temporal_dossier_occurred
  ix_dossier_req_comp_code
)
for idx in "${INDEXES_0005[@]}"; do
  exists="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -v i="public.${idx}" -tA <<< "SELECT to_regclass(:'i') IS NOT NULL;" | tr -d '[:space:]')"
  if [[ "${exists}" != "t" ]]; then
    echo "FAIL: Índice 0005 ausente: ${idx}" >&2
    exit 1
  fi
done
echo "PASS: Todos os 10 índices da 0005 presentes"

NON_RESTRICT_FKS="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tA <<'SQL' | tr -d '[:space:]'
SELECT count(*)
  FROM pg_constraint c
  JOIN pg_class cl ON cl.oid = c.conrelid
  JOIN pg_namespace n ON n.oid = cl.relnamespace
 WHERE n.nspname = 'public'
   AND c.contype = 'f'
   AND cl.relname IN (
     'dossiers','triage_items','dossier_artifacts','dossier_nodes',
     'dossier_node_artifacts','dossier_edges','dossier_temporal_events',
     'dossier_required_compartments'
   )
   AND c.confdeltype <> 'r';
SQL
)"
if [[ "${NON_RESTRICT_FKS}" != "0" ]]; then
  echo "FAIL: Encontradas ${NON_RESTRICT_FKS} FKs na 0005 que não são ON DELETE RESTRICT" >&2
  exit 1
fi
TOTAL_FKS="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tA <<'SQL' | tr -d '[:space:]'
SELECT count(*)
  FROM pg_constraint c
  JOIN pg_class cl ON cl.oid = c.conrelid
  JOIN pg_namespace n ON n.oid = cl.relnamespace
 WHERE n.nspname = 'public'
   AND c.contype = 'f'
   AND cl.relname IN (
     'dossiers','triage_items','dossier_artifacts','dossier_nodes',
     'dossier_node_artifacts','dossier_edges','dossier_temporal_events',
     'dossier_required_compartments'
   );
SQL
)"
if [[ "${TOTAL_FKS}" != "17" ]]; then
  echo "FAIL: Número inesperado de FKs na 0005: ${TOTAL_FKS} (esperado 17)" >&2
  exit 1
fi
echo "PASS: Todas as 17 FKs da 0005 usam ON DELETE RESTRICT"

ARRAY_COLS="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tA <<'SQL' | tr -d '[:space:]'
SELECT count(*)
  FROM information_schema.columns
 WHERE table_schema = 'public'
   AND table_name IN (
     'dossiers','triage_items','dossier_artifacts','dossier_nodes',
     'dossier_node_artifacts','dossier_edges','dossier_temporal_events',
     'dossier_required_compartments'
   )
   AND data_type = 'ARRAY';
SQL
)"
if [[ "${ARRAY_COLS}" != "0" ]]; then
  echo "FAIL: Colunas ARRAY (TEXT[] ou similar) proibidas detectadas na 0005: ${ARRAY_COLS}" >&2
  exit 1
fi
echo "PASS: Zero colunas ARRAY nas 8 tabelas da 0005"

for uq in uq_dossiers_id_synthetic uq_dossier_artifacts_id_dossier_synthetic uq_dossier_nodes_id_dossier_synthetic; do
  uq_cnt="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -v u="${uq}" -tA <<< "SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'public' AND c.contype = 'u' AND c.conname = :'u';" | tr -d '[:space:]')"
  if [[ "${uq_cnt}" != "1" ]]; then
    echo "FAIL: Constraint UNIQUE obrigatória ausente: ${uq}" >&2
    exit 1
  fi
done
echo "PASS: Todas as 3 constraints UNIQUE compostas (is_synthetic) presentes"

# =============================================================================
# 4. Testes positivos e negativos de integridade (CHECK, FK composta, RESTRICT)
# =============================================================================
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL'
DO $$
DECLARE
  v_user UUID := gen_random_uuid();
  v_now TIMESTAMPTZ := now();
  v_sha TEXT := repeat('a', 64);
  v_bad_sha TEXT := repeat('G', 64);
  v_valid_redacted JSONB := jsonb_build_object(
    'redacted', true,
    'reason', 'DISCARDED_RETENTION_POLICY',
    'redacted_at_utc', '2026-12-26T10:00:00Z',
    'original_sha256', repeat('b', 64)
  );
  v_caught BOOLEAN;
BEGIN
  INSERT INTO roles (id, label) VALUES ('analyst', 'Analista') ON CONFLICT DO NOTHING;
  INSERT INTO users (id, identifier, role_id, password_hash, password_salt, active)
  VALUES (v_user, 'dryrun0005.user@sinse.local', 'analyst', repeat('a', 64), repeat('b', 32), TRUE);

  -- Baseline válido: 1 dossier operacional + 1 dossier sintético + 1 outro dossier operacional
  INSERT INTO dossiers (dossier_id, title, classification_rank, validation_state, correlation_id, is_synthetic, created_by_user_id, created_at_utc, updated_at_utc)
  VALUES
    ('DOS-OP-1', 'Dossier Operacional 1', 1, 'VERIFIED', 'CORR-OP-1', FALSE, v_user, v_now, v_now),
    ('DOS-OP-2', 'Dossier Operacional 2', 4, 'UNVERIFIED', 'CORR-OP-2', FALSE, v_user, v_now, v_now),
    ('DOS-SYN-1', 'Dossier Sintetico 1', 2, 'DISPUTED', 'CORR-SYN-1', TRUE, v_user, v_now, v_now);
  RAISE NOTICE 'PASS: dossiers rank validos (1, 2, 4) inseridos';

  -- Dossiers: classification_rank 0 e 5 devem falhar
  v_caught := FALSE;
  BEGIN
    INSERT INTO dossiers (dossier_id, title, classification_rank, validation_state, correlation_id, is_synthetic, created_by_user_id)
    VALUES ('DOS-BAD-0', 'Bad Rank 0', 0, 'VERIFIED', 'CORR-BAD', FALSE, v_user);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: classification_rank=0 em dossiers deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossiers (dossier_id, title, classification_rank, validation_state, correlation_id, is_synthetic, created_by_user_id)
    VALUES ('DOS-BAD-5', 'Bad Rank 5', 5, 'VERIFIED', 'CORR-BAD', FALSE, v_user);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: classification_rank=5 em dossiers deveria falhar'; END IF;
  RAISE NOTICE 'PASS: classification_rank invalido (0, 5) bloqueado';

  -- Dossiers: timestamp infinity e ordem temporal inválida
  v_caught := FALSE;
  BEGIN
    INSERT INTO dossiers (dossier_id, title, classification_rank, validation_state, correlation_id, is_synthetic, created_by_user_id, created_at_utc, updated_at_utc)
    VALUES ('DOS-BAD-TS', 'Bad TS', 1, 'VERIFIED', 'CORR-BAD', FALSE, v_user, v_now, v_now - interval '1 second');
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: updated_at_utc < created_at_utc deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossiers (dossier_id, title, classification_rank, validation_state, correlation_id, is_synthetic, created_by_user_id, archived_at_utc)
    VALUES ('DOS-BAD-INF', 'Bad INF', 1, 'VERIFIED', 'CORR-BAD', FALSE, v_user, 'infinity'::timestamptz);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: archived_at_utc=infinity deveria falhar'; END IF;
  RAISE NOTICE 'PASS: checks temporais (isfinite e ordering) em dossiers';

  -- triage_items: positivos QUARANTINED, PROMOTED (mesma flag is_synthetic), DISCARDED (redigido)
  INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, ingested_at_utc)
  VALUES ('TRI-Q-1', 'prov1', 'src1', 'CORR-T1', v_sha, 'QUARANTINED', 1, FALSE, '{"raw":true}'::jsonb, v_now);

  INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, promoted_dossier_id, decision_by_user_id, decision_reason, ingested_at_utc, decided_at_utc)
  VALUES ('TRI-P-OP', 'prov1', 'src1', 'CORR-T2', v_sha, 'PROMOTED', 2, FALSE, '{"ok":true}'::jsonb, 'DOS-OP-1', v_user, 'verificado', v_now, v_now);

  INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, decision_reason, ingested_at_utc, decided_at_utc)
  VALUES ('TRI-D-OK', 'prov1', 'src1', 'CORR-T3', v_sha, 'DISCARDED', 1, FALSE, v_valid_redacted, v_user, 'retencao', v_now, v_now);
  RAISE NOTICE 'PASS: triage_items estados validos (QUARANTINED, PROMOTED, DISCARDED redigido)';

  -- triage_items: query_hash inválido
  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json)
    VALUES ('TRI-BAD-HASH', 'prov1', 'src1', 'CORR-TH', v_bad_sha, 'QUARANTINED', 1, FALSE, '{}'::jsonb);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: query_hash invalido deveria falhar'; END IF;
  RAISE NOTICE 'PASS: query_hash nao-hex64-minusculo bloqueado';

  -- triage_items: promoção cruzada sintético -> operacional e operacional -> sintético
  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, promoted_dossier_id, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-X-SYN', 'prov1', 'src1', 'CORR-XS', v_sha, 'PROMOTED', 1, TRUE, '{}'::jsonb, 'DOS-OP-1', v_user, v_now, v_now);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: promocao sintetico->operacional deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, promoted_dossier_id, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-X-OP', 'prov1', 'src1', 'CORR-XO', v_sha, 'PROMOTED', 1, FALSE, '{}'::jsonb, 'DOS-SYN-1', v_user, v_now, v_now);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: promocao operacional->sintetico deveria falhar'; END IF;
  RAISE NOTICE 'PASS: segregacao is_synthetic em triage_items.promoted_dossier_id';

  -- triage_items: incoerências de ciclo de vida
  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, promoted_dossier_id)
    VALUES ('TRI-BAD-LC1', 'prov1', 'src1', 'CORR-LC1', v_sha, 'QUARANTINED', 1, FALSE, '{}'::jsonb, 'DOS-OP-1');
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: QUARANTINED com promoted_dossier_id deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-LC2', 'prov1', 'src1', 'CORR-LC2', v_sha, 'PROMOTED', 1, FALSE, '{}'::jsonb, v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: PROMOTED sem promoted_dossier_id deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, promoted_dossier_id, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-LC3', 'prov1', 'src1', 'CORR-LC3', v_sha, 'DISCARDED', 1, FALSE, v_valid_redacted, 'DOS-OP-1', v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com promoted_dossier_id deveria falhar'; END IF;
  RAISE NOTICE 'PASS: coerencia de ciclo de vida em triage_items (QUARANTINED/PROMOTED/DISCARDED)';

  -- triage_items: DISCARDED com payload_json inválido (inclui string "true", nao-booleano "abc", original_sha256 null, redacted_at_utc vazio, chave em falta)
  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D1', 'prov1', 'src1', 'CORR-D1', v_sha, 'DISCARDED', 1, FALSE, jsonb_build_object('redacted', false, 'reason', 'DISCARDED_RETENTION_POLICY', 'redacted_at_utc', '2026-12-26T10:00:00Z', 'original_sha256', v_sha), v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com redacted=false deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D2', 'prov1', 'src1', 'CORR-D2', v_sha, 'DISCARDED', 1, FALSE, jsonb_build_object('redacted', 'true', 'reason', 'DISCARDED_RETENTION_POLICY', 'redacted_at_utc', '2026-12-26T10:00:00Z', 'original_sha256', v_sha), v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com redacted="true" string deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D3', 'prov1', 'src1', 'CORR-D3', v_sha, 'DISCARDED', 1, FALSE, jsonb_build_object('redacted', 'abc', 'reason', 'DISCARDED_RETENTION_POLICY', 'redacted_at_utc', '2026-12-26T10:00:00Z', 'original_sha256', v_sha), v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com redacted="abc" deveria gerar check_violation'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D4', 'prov1', 'src1', 'CORR-D4', v_sha, 'DISCARDED', 1, FALSE, jsonb_build_object('redacted', true, 'reason', 'DISCARDED_RETENTION_POLICY', 'redacted_at_utc', '2026-12-26T10:00:00Z', 'original_sha256', NULL), v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com original_sha256=null deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D5', 'prov1', 'src1', 'CORR-D5', v_sha, 'DISCARDED', 1, FALSE, jsonb_build_object('redacted', true, 'reason', 'DISCARDED_RETENTION_POLICY', 'redacted_at_utc', '   ', 'original_sha256', v_sha), v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com redacted_at_utc vazio deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO triage_items (item_id, provider_id, source_id, correlation_id, query_hash, triage_status, classification_rank, is_synthetic, payload_json, decision_by_user_id, ingested_at_utc, decided_at_utc)
    VALUES ('TRI-BAD-D6', 'prov1', 'src1', 'CORR-D6', v_sha, 'DISCARDED', 1, FALSE, '{"redacted":true,"reason":"DISCARDED_RETENTION_POLICY"}'::jsonb, v_user, v_now, v_now);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DISCARDED com chaves em falta deveria falhar'; END IF;
  RAISE NOTICE 'PASS: anonimizacao DISCARDED bloqueia envelopes invalidos/nulos/nao-booleanos';

  -- Artifacts e Nodes válidos (op1, op2, syn1)
  INSERT INTO dossier_artifacts (artifact_id, dossier_id, source_triage_item_id, source, artifact_type, bucket, classification_rank, provenance_date_utc, validation_state, correlation_id, is_synthetic, summary)
  VALUES
    ('ART-OP-1', 'DOS-OP-1', 'TRI-P-OP', 'src1', 'doc', 'FACT_CONFIRMED', 1, v_now, 'VERIFIED', 'CORR-A1', FALSE, 'Artefacto operacional 1'),
    ('ART-OP-2', 'DOS-OP-2', NULL, 'src1', 'doc', 'METADATA', 2, NULL, 'UNVERIFIED', 'CORR-A2', FALSE, 'Artefacto operacional 2'),
    ('ART-SYN-1', 'DOS-SYN-1', NULL, 'src1', 'doc', 'UNVERIFIED_CONTENT', 2, NULL, 'DISPUTED', 'CORR-AS1', TRUE, 'Artefacto sintetico 1');

  INSERT INTO dossier_nodes (node_id, dossier_id, label, node_type, source, classification_rank, validation_state, correlation_id, is_synthetic)
  VALUES
    ('NOD-OP-1A', 'DOS-OP-1', 'No 1A', 'entidade', 'src1', 1, 'VERIFIED', 'CORR-N1A', FALSE),
    ('NOD-OP-1B', 'DOS-OP-1', 'No 1B', 'processo', 'src1', 1, 'VERIFIED', 'CORR-N1B', FALSE),
    ('NOD-OP-2A', 'DOS-OP-2', 'No 2A', 'entidade', 'src1', 2, 'UNVERIFIED', 'CORR-N2A', FALSE),
    ('NOD-SYN-1A', 'DOS-SYN-1', 'No SYN', 'entidade', 'src1', 2, 'DISPUTED', 'CORR-NS1', TRUE);

  -- Segregação sintético <-> operacional em artifact e node
  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_artifacts (artifact_id, dossier_id, source, artifact_type, bucket, classification_rank, validation_state, correlation_id, is_synthetic, summary)
    VALUES ('ART-MIX', 'DOS-OP-1', 'src1', 'doc', 'METADATA', 1, 'VERIFIED', 'CORR-MIX', TRUE, 'Mismatch');
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: artifact sintetico em dossier operacional deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_nodes (node_id, dossier_id, label, node_type, source, classification_rank, validation_state, correlation_id, is_synthetic)
    VALUES ('NOD-MIX', 'DOS-SYN-1', 'Mix', 'entidade', 'src1', 1, 'VERIFIED', 'CORR-MIX', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: node operacional em dossier sintetico deveria falhar'; END IF;
  RAISE NOTICE 'PASS: segregacao is_synthetic em dossier_artifacts e dossier_nodes';

  -- dossier_node_artifacts: positivo + cross-dossier + mismatch sintético
  INSERT INTO dossier_node_artifacts (node_id, artifact_id, dossier_id, is_synthetic)
  VALUES ('NOD-OP-1A', 'ART-OP-1', 'DOS-OP-1', FALSE);

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_node_artifacts (node_id, artifact_id, dossier_id, is_synthetic)
    VALUES ('NOD-OP-1A', 'ART-OP-2', 'DOS-OP-1', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: node_artifact cross-dossier deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_node_artifacts (node_id, artifact_id, dossier_id, is_synthetic)
    VALUES ('NOD-OP-1B', 'ART-SYN-1', 'DOS-OP-1', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: node_artifact mismatch sintetico deveria falhar'; END IF;
  RAISE NOTICE 'PASS: dossier_node_artifacts integridade intra-dossier e is_synthetic';

  -- dossier_edges: positivo + anti-loop + relation_type proibido + explicit_basis curto + cross-dossier + mismatch sintético
  INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
  VALUES ('EDG-OP-1', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1B', 'documento_vinculado', 'Oficio n. 10/2026', 'ART-OP-1', 'src1', 1, 'VERIFIED', FALSE);

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-LOOP', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1A', 'documento_vinculado', 'Base valida', 'ART-OP-1', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: self-loop em dossier_edges deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-BAD-REL', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1B', '  Suspicion  ', 'Base valida', 'ART-OP-1', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: relation_type proibido deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-BAD-BASIS', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1B', 'documento_vinculado', 'abc', 'ART-OP-1', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: explicit_basis curto deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-X-NODE', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-2A', 'documento_vinculado', 'Base valida', 'ART-OP-1', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: edge com target_node de outro dossier deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-X-ART', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1B', 'documento_vinculado', 'Base valida', 'ART-OP-2', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: edge com evidence_artifact de outro dossier deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_edges (edge_id, dossier_id, source_node_id, target_node_id, relation_type, explicit_basis, evidence_artifact_id, source, classification_rank, validation_state, is_synthetic)
    VALUES ('EDG-MIX-SYN', 'DOS-OP-1', 'NOD-OP-1A', 'NOD-OP-1B', 'documento_vinculado', 'Base valida', 'ART-SYN-1', 'src1', 1, 'VERIFIED', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: edge com evidence_artifact sintetico em dossier operacional deveria falhar'; END IF;
  RAISE NOTICE 'PASS: dossier_edges anti-loop, relation_type, explicit_basis, cross-dossier e is_synthetic';

  -- dossier_temporal_events: positivo com node_id NULL + positivo com node_id válido + cross-dossier + mismatch sintético
  INSERT INTO dossier_temporal_events (event_id, dossier_id, node_id, artifact_id, occurred_at_utc, label, source, bucket, classification_rank, validation_state, correlation_id, is_synthetic)
  VALUES
    ('EVT-OP-NULL', 'DOS-OP-1', NULL, 'ART-OP-1', NULL, 'Evento sem data comprovada', 'src1', 'METADATA', 1, 'UNVERIFIED', 'CORR-E1', FALSE),
    ('EVT-OP-1', 'DOS-OP-1', 'NOD-OP-1A', 'ART-OP-1', v_now, 'Evento datado', 'src1', 'FACT_CONFIRMED', 1, 'VERIFIED', 'CORR-E2', FALSE);

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_temporal_events (event_id, dossier_id, node_id, artifact_id, label, source, bucket, classification_rank, validation_state, correlation_id, is_synthetic)
    VALUES ('EVT-X-NODE', 'DOS-OP-1', 'NOD-OP-2A', 'ART-OP-1', 'Cross node', 'src1', 'METADATA', 1, 'VERIFIED', 'CORR-EX', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: temporal_event com node de outro dossier deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_temporal_events (event_id, dossier_id, node_id, artifact_id, label, source, bucket, classification_rank, validation_state, correlation_id, is_synthetic)
    VALUES ('EVT-MIX-SYN', 'DOS-OP-1', 'NOD-SYN-1A', 'ART-OP-1', 'Mix syn', 'src1', 'METADATA', 1, 'VERIFIED', 'CORR-EM', FALSE);
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: temporal_event com node sintetico em dossier operacional deveria falhar'; END IF;
  RAISE NOTICE 'PASS: dossier_temporal_events MATCH SIMPLE (node_id NULL), cross-dossier e is_synthetic';

  -- dossier_required_compartments: positivo + regex inválida
  INSERT INTO dossier_required_compartments (dossier_id, compartment_code, assigned_by_user_id)
  VALUES ('DOS-OP-1', 'OP_ALPHA-1', v_user);

  v_caught := FALSE;
  BEGIN
    INSERT INTO dossier_required_compartments (dossier_id, compartment_code, assigned_by_user_id)
    VALUES ('DOS-OP-1', 'invalid lower', v_user);
  EXCEPTION WHEN check_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: compartment_code invalido deveria falhar'; END IF;
  RAISE NOTICE 'PASS: dossier_required_compartments regex alinhada com 0004';

  -- ON DELETE RESTRICT bloqueia eliminação de registos referenciados
  v_caught := FALSE;
  BEGIN DELETE FROM users WHERE id = v_user;
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DELETE user referenciado deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN DELETE FROM dossiers WHERE dossier_id = 'DOS-OP-1';
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DELETE dossier referenciado deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN DELETE FROM dossier_artifacts WHERE artifact_id = 'ART-OP-1';
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DELETE artifact referenciado deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN DELETE FROM dossier_nodes WHERE node_id = 'NOD-OP-1A';
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DELETE node referenciado deveria falhar'; END IF;

  v_caught := FALSE;
  BEGIN DELETE FROM triage_items WHERE item_id = 'TRI-P-OP';
  EXCEPTION WHEN foreign_key_violation THEN v_caught := TRUE; END;
  IF NOT v_caught THEN RAISE EXCEPTION 'FAIL: DELETE triage_item referenciado deveria falhar'; END IF;
  RAISE NOTICE 'PASS: ON DELETE RESTRICT activo em user/dossier/artifact/node/triage_item';
END $$;
SQL
echo "PASS: Todos os testes positivos e negativos de integridade da 0005 passaram"

# =============================================================================
# 5. Downgrade 0005 -> 0004 (sem CASCADE) + diff de catálogo + trigger 0003
# =============================================================================
DATABASE_URL="${DRYRUN_SA}" alembic -c "${PROMOTED_INI}" downgrade 0004_abac_clearance
REV_AFTER_DOWN="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_AFTER_DOWN}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Downgrade 0005->0004 falhou (revisão='${REV_AFTER_DOWN}')" >&2
  exit 1
fi

for obj in "${TABLES_0005[@]}" "${INDEXES_0005[@]}"; do
  obj_exists="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -v o="public.${obj}" -tA <<< "SELECT to_regclass(:'o') IS NOT NULL;" | tr -d '[:space:]')"
  if [[ "${obj_exists}" != "f" ]]; then
    echo "FAIL: Downgrade 0005->0004 incompleto — objecto ainda existe: ${obj}" >&2
    exit 1
  fi
done

snapshot_catalog "${DRYRUN_PSQL}" "${TMP_DIR}/catalog_after.txt"
if ! diff -u "${TMP_DIR}/catalog_before.txt" "${TMP_DIR}/catalog_after.txt" >&2; then
  echo "FAIL: Downgrade 0005->0004 deixou resíduos no catálogo public" >&2
  exit 1
fi
echo "PASS: Catálogo public idêntico ao snapshot pré-0005 (0 resíduos)"

verify_append_only_trigger "${DRYRUN_PSQL}" "pós-downgrade 0005->0004"

# Confirma libertação de ON DELETE RESTRICT sobre users após downgrade
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DELETE FROM users WHERE identifier = 'dryrun0005.user@sinse.local';
SQL
echo "PASS: Round-trip 0004 -> 0005 -> 0004 concluído sem resíduos e com 0001..0004 íntegras."
