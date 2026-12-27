#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Teste isolado PG16 de role restrita (REVOKE UPDATE/DELETE/TRUNCATE)
# em public.audit_events e public.metadata_versions.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Não promove nem move migrações de versions_candidate/ para versions/.
#   - Não altera backend/alembic.ini, flags, CI nem qualquer base operacional/Neon.
#   - Cria UMA base efémera (sinse_append_role_*) e UMA role restrita efémera
#     (sinse_ro_append_*, sem SUPERUSER/CREATEDB/CREATEROLE/BYPASSRLS).
#   - Aplica 0001..0004 via backend/alembic.ini e a cadeia candidata
#     0005_audit_events_append_only -> 0005_dossiers_triage via alembic_0005.ini temporário.
#   - Revoga UPDATE/DELETE/TRUNCATE de PUBLIC e da role restrita em
#     public.audit_events e public.metadata_versions.
#   - Conecta como a role restrita e prova:
#       * SELECT e INSERT funcionam nas duas tabelas (com seed metadata_records);
#       * UPDATE, DELETE e TRUNCATE falham com SQLSTATE 42501 (insufficient_privilege);
#       * has_table_privilege confirma SELECT=t, INSERT=t, UPDATE=f, DELETE=f, TRUNCATE=f.
#   - Valida também os triggers append-only como owner (defesa em profundidade).
#   - Sai com código 2 (BLOCKED) listando binários/pacotes em falta se ausentes.
#   - Remove DB efémera, role efémera e directório temporário no trap de saída.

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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para teste de role append-only (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar criação/destruição de DB e role efémeras." >&2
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
  echo "BLOCKED: Pré-requisitos em falta para teste de role append-only PG16: ${MISSING_ITEMS[*]}" >&2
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
CANDIDATE_AUDIT_FILE="${REPO_ROOT}/backend/alembic/versions_candidate/0005_audit_events_append_only.py"
CANDIDATE_DOSSIERS_FILE="${REPO_ROOT}/backend/alembic/versions_candidate/0005_dossiers_triage.py"
for cand in "${CANDIDATE_AUDIT_FILE}" "${CANDIDATE_DOSSIERS_FILE}"; do
  if [[ ! -f "${cand}" ]]; then
    echo "FAIL: Migração candidata não encontrada: ${cand}" >&2
    exit 1
  fi
done
for promoted in "0005_audit_events_append_only.py" "0005_dossiers_triage.py"; do
  if [[ -f "${REPO_ROOT}/backend/alembic/versions/${promoted}" ]]; then
    echo "FAIL: ${promoted} não deve estar em backend/alembic/versions/ nesta fase." >&2
    exit 1
  fi
done

RUN_TS="$(date -u +%Y%m%d%H%M%S)"
DB_TEST="sinse_append_role_${RUN_TS}_$$"
ROLE_RESTRICTED="sinse_ro_append_${RUN_TS}_$$"
if [[ ! "${DB_TEST}" =~ ^sinse_append_role_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de base efémera inválido." >&2
  exit 1
fi
if [[ ! "${ROLE_RESTRICTED}" =~ ^sinse_ro_append_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de role efémera inválido." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${DB_TEST}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
DB_CREATED=0
ROLE_CREATED=0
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

get_host_port() {
  python3 - "$1" <<'PY'
import sys
from urllib.parse import urlparse
p = urlparse(sys.argv[1])
host = p.hostname or "127.0.0.1"
port = str(p.port or 5432)
print(f"{host}\t{port}")
PY
}

drop_ephemeral_resources() {
  if [[ "${DB_CREATED}" -eq 1 && "${DB_TEST}" =~ ^sinse_append_role_[0-9]+_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 -v target_db="${DB_TEST}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP DATABASE IF EXISTS \"${DB_TEST}\";" >/dev/null 2>&1 || true
  fi
  if [[ "${ROLE_CREATED}" -eq 1 && "${ROLE_RESTRICTED}" =~ ^sinse_ro_append_[0-9]+_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP ROLE IF EXISTS \"${ROLE_RESTRICTED}\";" >/dev/null 2>&1 || true
  fi
}

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e
  drop_ephemeral_resources
  rm -rf "${TMP_DIR}"
  exit "${exit_code}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

# 1. Criar base efémera e validar isolamento / versão PG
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
echo "PASS: Base efémera isolada ${DB_TEST} (server_version_num=${PG_VER})"

# 2. Upgrade 0001..0004 e depois 0005_audit_events_append_only -> 0005_dossiers_triage
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${TEST_SA}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
CANDIDATE_INI="${TMP_DIR}/alembic_0005.ini"
cat > "${CANDIDATE_INI}" <<EOF
[alembic]
script_location = ${REPO_ROOT}/backend/alembic
version_path_separator = os
version_locations = ${REPO_ROOT}/backend/alembic/versions:${REPO_ROOT}/backend/alembic/versions_candidate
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

DATABASE_URL="${TEST_SA}" alembic -c "${CANDIDATE_INI}" upgrade 0005_dossiers_triage
REV_HEAD="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_HEAD}" != "0005_dossiers_triage" ]]; then
  echo "FAIL: Revisão inesperada após upgrade candidato: '${REV_HEAD}'" >&2
  exit 1
fi
echo "PASS: Cadeia 0001..0004 -> 0005_audit_events_append_only -> 0005_dossiers_triage aplicada"

# 3. Criar role restrita sem privilégios elevados e aplicar REVOKE UPDATE/DELETE/TRUNCATE
ROLE_PW="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 <<SQL >/dev/null
CREATE ROLE "${ROLE_RESTRICTED}"
  WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD '${ROLE_PW}';
SQL
ROLE_CREATED=1

PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 <<SQL >/dev/null
REVOKE ALL ON DATABASE "${DB_TEST}" FROM PUBLIC;
GRANT CONNECT ON DATABASE "${DB_TEST}" TO "${ROLE_RESTRICTED}";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO "${ROLE_RESTRICTED}";
REVOKE ALL ON TABLE public.audit_events, public.metadata_versions, public.metadata_records FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events, public.metadata_versions FROM "${ROLE_RESTRICTED}";
GRANT SELECT, INSERT ON TABLE public.audit_events, public.metadata_versions, public.metadata_records TO "${ROLE_RESTRICTED}";
SQL
echo "PASS: Role restrita ${ROLE_RESTRICTED} criada com REVOKE UPDATE, DELETE, TRUNCATE em audit_events e metadata_versions"

# 4. Conectar como a role restrita e provar SQLSTATE 42501 em UPDATE/DELETE/TRUNCATE
IFS=$'\t' read -r PG_HOST_VAL PG_PORT_VAL < <(get_host_port "${ADMIN_PSQL_URL}")
PGCONNECT_TIMEOUT=5 PGPASSWORD="${ROLE_PW}" psql \
  -h "${PG_HOST_VAL}" -p "${PG_PORT_VAL}" -U "${ROLE_RESTRICTED}" -d "${DB_TEST}" \
  -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_audit_id UUID := gen_random_uuid();
  v_rec_id UUID := gen_random_uuid();
  v_ver_id UUID := gen_random_uuid();
  v_cnt INT;
  v_sqlstate TEXT;
BEGIN
  -- Garantir privilégios efectivos via catálogo (sem bypass)
  IF NOT has_table_privilege(current_user, 'public.audit_events', 'SELECT')
     OR NOT has_table_privilege(current_user, 'public.audit_events', 'INSERT')
     OR has_table_privilege(current_user, 'public.audit_events', 'UPDATE')
     OR has_table_privilege(current_user, 'public.audit_events', 'DELETE')
     OR has_table_privilege(current_user, 'public.audit_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'FAIL: Matriz de privilégios inválida em public.audit_events para %', current_user;
  END IF;

  IF NOT has_table_privilege(current_user, 'public.metadata_versions', 'SELECT')
     OR NOT has_table_privilege(current_user, 'public.metadata_versions', 'INSERT')
     OR has_table_privilege(current_user, 'public.metadata_versions', 'UPDATE')
     OR has_table_privilege(current_user, 'public.metadata_versions', 'DELETE')
     OR has_table_privilege(current_user, 'public.metadata_versions', 'TRUNCATE') THEN
    RAISE EXCEPTION 'FAIL: Matriz de privilégios inválida em public.metadata_versions para %', current_user;
  END IF;

  -- SELECT + INSERT permitidos em public.audit_events
  INSERT INTO public.audit_events (id, timestamp, event, actor, outcome, ip_address, detail)
  VALUES (v_audit_id, now(), 'role.append_only.probe', current_user, 'INFO', '127.0.0.1', '{}');
  SELECT count(*) INTO v_cnt FROM public.audit_events WHERE id = v_audit_id;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: INSERT/SELECT em public.audit_events falhou para role restrita';
  END IF;

  -- SELECT + INSERT permitidos em public.metadata_versions (com metadata_records pai)
  INSERT INTO public.metadata_records (
    id, record_key, version, entity_type, entity_ref, provenance, source_ref,
    tags_json, attributes_json, archived, created_by, updated_by
  ) VALUES (
    v_rec_id, 'ROLE-PROBE-' || substr(v_rec_id::text, 1, 8), 1, 'processo', 'ENT-ROLE', 'role-probe', 'src-role',
    '[]', '{}', FALSE, current_user, current_user
  );
  INSERT INTO public.metadata_versions (id, record_id, version, change_type, snapshot_json, changed_by)
  VALUES (v_ver_id, v_rec_id, 1, 'create', '{}', current_user);
  SELECT count(*) INTO v_cnt FROM public.metadata_versions WHERE id = v_ver_id;
  IF v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: INSERT/SELECT em public.metadata_versions falhou para role restrita';
  END IF;

  -- UPDATE em public.audit_events DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    UPDATE public.audit_events SET detail = '{"tamper":true}' WHERE id = v_audit_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: UPDATE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- DELETE em public.audit_events DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.audit_events WHERE id = v_audit_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: DELETE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- TRUNCATE em public.audit_events DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    TRUNCATE TABLE public.audit_events;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: TRUNCATE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- UPDATE em public.metadata_versions DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    UPDATE public.metadata_versions SET change_type = 'tamper' WHERE id = v_ver_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: UPDATE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- DELETE em public.metadata_versions DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.metadata_versions WHERE id = v_ver_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: DELETE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- TRUNCATE em public.metadata_versions DEVE falhar com 42501 (insufficient_privilege)
  v_sqlstate := NULL;
  BEGIN
    TRUNCATE TABLE public.metadata_versions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: TRUNCATE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;
END $$;
SQL
echo "PASS: Role restrita bloqueada com SQLSTATE 42501 em UPDATE/DELETE/TRUNCATE (audit_events e metadata_versions) com SELECT/INSERT activos"

# 5. Defesa em profundidade: triggers bloqueiam UPDATE/DELETE mesmo como owner
PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_audit_id UUID;
  v_ver_id UUID;
  v_blocked INT := 0;
BEGIN
  SELECT id INTO v_audit_id FROM public.audit_events LIMIT 1;
  SELECT id INTO v_ver_id FROM public.metadata_versions LIMIT 1;

  BEGIN
    UPDATE public.audit_events SET detail = '{"owner_tamper":true}' WHERE id = v_audit_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN v_blocked := v_blocked + 1; END IF;
  END;

  BEGIN
    DELETE FROM public.audit_events WHERE id = v_audit_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN v_blocked := v_blocked + 1; END IF;
  END;

  BEGIN
    UPDATE public.metadata_versions SET change_type = 'owner_tamper' WHERE id = v_ver_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN v_blocked := v_blocked + 1; END IF;
  END;

  BEGIN
    DELETE FROM public.metadata_versions WHERE id = v_ver_id;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM LIKE '%append-only%' THEN v_blocked := v_blocked + 1; END IF;
  END;

  IF v_blocked <> 4 THEN
    RAISE EXCEPTION 'FAIL: Triggers append-only bloquearam apenas %/4 tentativas do owner', v_blocked;
  END IF;
END $$;
SQL
echo "PASS: Triggers trg_audit_events_append_only e trg_metadata_versions_append_only bloqueiam UPDATE/DELETE mesmo como owner (4/4)"
echo "PASS: verify_append_only_role_pg16.sh concluído — limpeza efémera executada no trap"
