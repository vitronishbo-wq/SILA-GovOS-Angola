#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Verificação de compatibilidade 0001..0003 + dry-run reversível de 0004.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Cria DUAS bases efémeras separadas:
#       DB A (sinse_mig_compat_*): valida 0001..0003 intactas + trigger append-only + round-trip.
#       DB B (sinse_mig_0004_dryrun_*): aplica 0001..0003, faz snapshot do catálogo,
#         testa rascunho 0004, reverte DDL EXPLICITAMENTE e prova igualdade de catálogo +
#         integridade funcional pós-reversão (ON DELETE RESTRICT libertado e trigger 0003 activo).
#   - NUNCA aplica 0004 em base operacional nem assume que SQL ROLLBACK reverte DDL.
#   - APP_ENV deve ser explicitamente staging, test ou ci (recusa production/prod/live/vazio/outro).
#   - Garante limpeza via EXIT, INT, TERM e HUP com guarda de reentrância.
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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para dry-run de migrações (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar criação/destruição de DBs efémeras." >&2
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
  echo "BLOCKED: Pré-requisitos em falta para migrações 0001..0003 + dry-run 0004: ${MISSING_ITEMS[*]}" >&2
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
DRAFT_SQL="${REPO_ROOT}/schemas/migrations_draft/0004_abac_clearance.sql"
if [[ ! -f "${DRAFT_SQL}" ]]; then
  echo "FAIL: Ficheiro de rascunho não encontrado: ${DRAFT_SQL}" >&2
  exit 1
fi

RUN_TS="$(date -u +%Y%m%d%H%M%S)"
DB_COMPAT="sinse_mig_compat_${RUN_TS}_$$"
DB_DRYRUN="sinse_mig_0004_dryrun_${RUN_TS}_$$"

if [[ ! "${DB_COMPAT}" =~ ^sinse_mig_compat_[0-9]+_[0-9]+$ || ! "${DB_DRYRUN}" =~ ^sinse_mig_0004_dryrun_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nomes de bases efémeras inválidos." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${DB_COMPAT}" || "${ADMIN_DB_NAME}" == "${DB_DRYRUN}" ]]; then
  echo "FAIL: Bases efémeras não podem coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
DB_COMPAT_CREATED=0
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
  if [[ "${DB_DRYRUN_CREATED}" -eq 1 && "${DB_DRYRUN}" =~ ^sinse_mig_0004_dryrun_[0-9]+_[0-9]+$ ]]; then
    drop_ephemeral_db "${DB_DRYRUN}"
  fi
  if [[ "${DB_COMPAT_CREATED}" -eq 1 && "${DB_COMPAT}" =~ ^sinse_mig_compat_[0-9]+_[0-9]+$ ]]; then
    drop_ephemeral_db "${DB_COMPAT}"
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
# DB A — Compatibilidade estrita de 0001..0003 (sem 0004)
# =============================================================================
PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DB_COMPAT}\";" >/dev/null
DB_COMPAT_CREATED=1
COMPAT_PSQL="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_COMPAT}" "postgresql")"
COMPAT_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_COMPAT}" "postgresql+psycopg")"

CUR_DB_A="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB_A}" != "${DB_COMPAT}" ]]; then
  echo "FAIL: Isolamento violado em DB A (${CUR_DB_A} != ${DB_COMPAT})" >&2
  exit 1
fi

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${COMPAT_SA}" alembic -c alembic.ini upgrade 0003_metadata_ver_append_only
)

HEAD_REV="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${HEAD_REV}" != "0003_metadata_ver_append_only" ]]; then
  echo "FAIL: Revisão Alembic inesperada em DB A: '${HEAD_REV}' (esperada '0003_metadata_ver_append_only')" >&2
  exit 1
fi
echo "PASS: DB A alembic_version = ${HEAD_REV}"

# Verifica exactamente as 8 tabelas oficiais e ausência de subject_clearances
for tbl in roles role_permissions users sessions audit_events metadata_records metadata_versions task_jobs; do
  exists="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -v t="public.${tbl}" -tA <<< "SELECT to_regclass(:'t') IS NOT NULL;" | tr -d '[:space:]')"
  if [[ "${exists}" != "t" ]]; then
    echo "FAIL: Tabela obrigatória ausente em DB A: ${tbl}" >&2
    exit 1
  fi
done
sc_exists="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT to_regclass('public.subject_clearances') IS NOT NULL;" | tr -d '[:space:]')"
if [[ "${sc_exists}" != "f" ]]; then
  echo "FAIL: subject_clearances não deve existir em DB A (0001..0003)" >&2
  exit 1
fi
echo "PASS: DB A contém as 8 tabelas 0001..0003 e não contém subject_clearances"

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
    v_rec_id, 'COMPAT-IMMUT-' || substr(v_rec_id::text, 1, 8), 1, 'entidade', 'ENT-COMPAT', 'compat', 'src-1',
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

verify_append_only_trigger "${COMPAT_PSQL}" "DB A (pré round-trip)"

# Round-trip downgrade 0003 -> 0002 -> 0003 verificando remoção e restauração real do trigger
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${COMPAT_SA}" alembic -c alembic.ini downgrade 0002_metadata_crosslink_jobs
)
TRG_ON_0002="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc \
  "SELECT count(*) FROM pg_trigger WHERE tgname = 'trg_metadata_versions_append_only' AND NOT tgisinternal;" | tr -d '[:space:]')"
if [[ "${TRG_ON_0002}" != "0" ]]; then
  echo "FAIL: Downgrade 0003->0002 não removeu trg_metadata_versions_append_only (count=${TRG_ON_0002})" >&2
  exit 1
fi
echo "PASS: DB A downgrade 0003 -> 0002 removeu trg_metadata_versions_append_only"

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${COMPAT_SA}" alembic -c alembic.ini upgrade 0003_metadata_ver_append_only
)
HEAD_REV_AFTER="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${HEAD_REV_AFTER}" != "0003_metadata_ver_append_only" ]]; then
  echo "FAIL: Round-trip downgrade/upgrade falhou (revisão=${HEAD_REV_AFTER})" >&2
  exit 1
fi
verify_append_only_trigger "${COMPAT_PSQL}" "DB A (pós round-trip 0002->0003)"

# Round-trip real da revisão promovida 0004 via Alembic (0003 -> 0004 -> 0003)
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${COMPAT_SA}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
HEAD_REV_0004="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${HEAD_REV_0004}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Promoção Alembic 0004 falhou (revisão=${HEAD_REV_0004})" >&2
  exit 1
fi
sc_exists_0004="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT to_regclass('public.subject_clearances') IS NOT NULL;" | tr -d '[:space:]')"
if [[ "${sc_exists_0004}" != "t" ]]; then
  echo "FAIL: subject_clearances ausente após alembic upgrade 0004_abac_clearance" >&2
  exit 1
fi
echo "PASS: DB A Alembic upgrade aplicou 0004_abac_clearance (subject_clearances criada)"

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${COMPAT_SA}" alembic -c alembic.ini downgrade 0003_metadata_ver_append_only
)
REV_AFTER_0004_DOWN="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
sc_exists_down="$(PGCONNECT_TIMEOUT=5 psql "${COMPAT_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT to_regclass('public.subject_clearances') IS NOT NULL;" | tr -d '[:space:]')"
if [[ "${REV_AFTER_0004_DOWN}" != "0003_metadata_ver_append_only" || "${sc_exists_down}" != "f" ]]; then
  echo "FAIL: Downgrade Alembic 0004->0003 falhou (revisão=${REV_AFTER_0004_DOWN}, subject_clearances=${sc_exists_down})" >&2
  exit 1
fi
verify_append_only_trigger "${COMPAT_PSQL}" "DB A (pós round-trip 0004->0003)"
echo "PASS: DB A Alembic round-trip 0003->0004->0003 concluído sem resíduos"

# =============================================================================
# DB B — Dry-run isolado e reversão DDL explícita com comparação de catálogo
# =============================================================================
PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DB_DRYRUN}\";" >/dev/null
DB_DRYRUN_CREATED=1
DRYRUN_PSQL="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_DRYRUN}" "postgresql")"
DRYRUN_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${DB_DRYRUN}" "postgresql+psycopg")"

CUR_DB_B="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB_B}" != "${DB_DRYRUN}" ]]; then
  echo "FAIL: Isolamento violado em DB B (${CUR_DB_B} != ${DB_DRYRUN})" >&2
  exit 1
fi

(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${DRYRUN_SA}" alembic -c alembic.ini upgrade 0003_metadata_ver_append_only
)

PG_VER="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SHOW server_version_num;" | tr -d '[:space:]')"
if [[ "${PG_VER}" -lt 130000 ]]; then
  echo "FAIL: PostgreSQL ${PG_VER} < 130000 (gen_random_uuid/isfinite nativos exigem PG 13+)" >&2
  exit 1
fi
echo "PASS: DB B PostgreSQL server_version_num=${PG_VER} (>= 130000)"

# Snapshot de catálogo ANTES do rascunho 0004
snapshot_catalog "${DRYRUN_PSQL}" "${TMP_DIR}/catalog_before.txt"

PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -f "${DRAFT_SQL}" >/dev/null
echo "PASS: DB B rascunho 0004_abac_clearance.sql aplicado com sucesso (apenas DB efémera)"

# Testa todos os constraints positivos e negativos do rascunho 0004
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_user UUID := gen_random_uuid();
  v_grantor UUID := gen_random_uuid();
  v_now TIMESTAMPTZ := now();
  v_fail_count INT := 0;
BEGIN
  INSERT INTO roles (id, label) VALUES ('analyst', 'Analista') ON CONFLICT DO NOTHING;
  INSERT INTO users (id, identifier, role_id, password_hash, password_salt, active)
  VALUES
    (v_user, 'dryrun.user@sinse.local', 'analyst', repeat('a', 64), repeat('b', 32), TRUE),
    (v_grantor, 'dryrun.grantor@sinse.local', 'analyst', repeat('a', 64), repeat('b', 32), TRUE);

  -- Caso positivo válido
  INSERT INTO subject_clearances (
    user_id, clearance_rank, compartment_code, is_break_glass,
    granted_by_user_id, reason_ref, granted_at_utc, expires_at_utc
  ) VALUES (
    v_user, 2, 'OP_ALPHA', FALSE,
    v_grantor, 'REF-DRYRUN-001', v_now, v_now + interval '1 hour'
  );

  -- 1. Self-grant proibido
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref)
    VALUES (v_user, 2, v_user, 'SELF-GRANT');
    RAISE EXCEPTION 'self-grant deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 2. Rank inválido (5)
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref)
    VALUES (v_user, 5, v_grantor, 'RANK-INVALIDO');
    RAISE EXCEPTION 'rank 5 deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 3. Rank inválido (0)
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref)
    VALUES (v_user, 0, v_grantor, 'RANK-ZERO');
    RAISE EXCEPTION 'rank 0 deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 4. Break-glass sem expiração
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, is_break_glass, granted_by_user_id, reason_ref)
    VALUES (v_user, 3, TRUE, v_grantor, 'BG-SEM-EXP');
    RAISE EXCEPTION 'break-glass sem expiração deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 5. reason_ref curto (< 4 chars)
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref)
    VALUES (v_user, 2, v_grantor, 'abc');
    RAISE EXCEPTION 'reason_ref curto deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 6. Expiração invertida
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref, granted_at_utc, expires_at_utc)
    VALUES (v_user, 2, v_grantor, 'EXP-INVERTIDA', v_now, v_now - interval '1 minute');
    RAISE EXCEPTION 'expires_at invertido deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 7. Revogação invertida
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref, granted_at_utc, revoked_at_utc)
    VALUES (v_user, 2, v_grantor, 'REV-INVERTIDA', v_now, v_now - interval '1 minute');
    RAISE EXCEPTION 'revoked_at invertido deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 8. Timestamp 'infinity'
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, granted_by_user_id, reason_ref, granted_at_utc, expires_at_utc)
    VALUES (v_user, 2, v_grantor, 'INF-TIMESTAMP', v_now, 'infinity'::timestamptz);
    RAISE EXCEPTION 'timestamp infinity deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  -- 9. compartment_code inválido
  BEGIN
    INSERT INTO subject_clearances (user_id, clearance_rank, compartment_code, granted_by_user_id, reason_ref)
    VALUES (v_user, 2, 'invalid lower', v_grantor, 'COMP-INVALIDO');
    RAISE EXCEPTION 'compartment_code inválido deveria falhar';
  EXCEPTION WHEN check_violation THEN v_fail_count := v_fail_count + 1; END;

  IF v_fail_count <> 9 THEN
    RAISE EXCEPTION 'Esperados 9 bloqueios CHECK, obtidos %', v_fail_count;
  END IF;
END $$;
SQL
echo "PASS: DB B todos os 9 testes negativos CHECK + inserção válida em subject_clearances"

# Reversão DDL EXPLÍCITA sem CASCADE (não assume que SQL ROLLBACK reverte DDL)
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DROP INDEX IF EXISTS ix_subject_clearances_granted_by;
DROP INDEX IF EXISTS ix_subject_clearances_active_user;
DROP TABLE IF EXISTS subject_clearances;
SQL

for obj in subject_clearances ix_subject_clearances_active_user ix_subject_clearances_granted_by; do
  obj_exists="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -v o="public.${obj}" -tA <<< "SELECT to_regclass(:'o') IS NOT NULL;" | tr -d '[:space:]')"
  if [[ "${obj_exists}" != "f" ]]; then
    echo "FAIL: Reversão DDL incompleta — objecto ainda existe: ${obj}" >&2
    exit 1
  fi
done

# Snapshot de catálogo DEPOIS da reversão: igualdade estrita com o estado 0001..0003
snapshot_catalog "${DRYRUN_PSQL}" "${TMP_DIR}/catalog_after.txt"
if ! diff -u "${TMP_DIR}/catalog_before.txt" "${TMP_DIR}/catalog_after.txt" >&2; then
  echo "FAIL: Reversão DDL deixou objectos residuais/alterados no catálogo public" >&2
  exit 1
fi
echo "PASS: DB B catálogo public idêntico ao snapshot pré-0004 (0 resíduos)"

# Integridade funcional pós-reversão: FKs RESTRICT libertadas + trigger 0003 activo
PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DELETE FROM users WHERE identifier IN ('dryrun.user@sinse.local', 'dryrun.grantor@sinse.local');
SQL
verify_append_only_trigger "${DRYRUN_PSQL}" "DB B (pós-reversão 0004)"

REV_AFTER_DROP="$(PGCONNECT_TIMEOUT=5 psql "${DRYRUN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_AFTER_DROP}" != "0003_metadata_ver_append_only" ]]; then
  echo "FAIL: alembic_version adulterada após reversão 0004: ${REV_AFTER_DROP}" >&2
  exit 1
fi
echo "PASS: DB B reversão DDL explícita e integridade funcional confirmadas (0001..0003 intactas)."
echo "PASS: Compatibilidade 0001..0003 e dry-run reversível 0004 concluídos."
