#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Teste isolado PG16 de role restrita (REVOKE UPDATE/DELETE/TRUNCATE)
# em public.audit_events, public.metadata_versions e public.metadata_records.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Executa cadeia linear promovida (0001..0004 -> 0005 -> 0006) em versions/.
#   - Não altera backend/alembic.ini, flags, CI nem qualquer base operacional/Neon.
#   - TCP loopback obrigatório (127.0.0.0/8 e ::1), ZERO excepções: rejeita sockets Unix,
#     hostnames (incluindo localhost), redireccionamentos e parâmetros query não suportados.
#   - Preserva exclusivamente sslmode, sslrootcert, sslcert, sslkey e channel_binding.
#   - Exige PostgreSQL 16+ (server_version_num >= 160000).
#   - Credenciais administrativas e da role restrita isoladas em ficheiros .pgpass 0600
#     (zero senhas em argv ou DATABASE_URL) com cleanup fail-closed.
#   - Valida destino efectivo (inet_server_addr()/inet_server_port()) idêntico à URL
#     em admin, owner e role restrita (rejeita sockets Unix / NULL).
#   - Valida pg_roles, pg_auth_members, pg_has_role (memberships indirectas),
#     pg_class.relowner, PUBLIC (aclexplode), ACLs por tabela e por coluna nas 3 tabelas.
#   - Aplica 0001..0004 via backend/alembic.ini, verifica head único via alembic heads
#     e aplica 0005_audit_events_append_only -> 0006_dossiers_triage via versions/.
#   - Conecta como a role restrita e prova:
#       * SELECT e INSERT funcionam nas 3 tabelas (com IF NOT FOUND);
#       * UPDATE, DELETE e TRUNCATE falham com SQLSTATE 42501 nas 3 tabelas (9/9).
#   - Verifica pg_trigger.tgenabled = 'O' e prova bloqueio pelos triggers como owner
#     com SQLSTATE P0001 (separado de 42501).
#   - Propaga falhas de cleanup (DB, role, ficheiros .pgpass, directório temporário)
#     e bloqueia PASS se houver qualquer resíduo.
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
  EPHEMERAL_URL_TO_CHECK="${raw_url}" python3 - <<'PY'
import ipaddress
import os
import re
import sys
from urllib.parse import parse_qs, urlparse

ALLOWED_QUERY_PARAMS = {
    "sslmode",
    "sslrootcert",
    "sslcert",
    "sslkey",
    "channel_binding",
}
ALLOWED_SSLMODES = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
ALLOWED_CHANNEL_BINDINGS = {"disable", "prefer", "require"}

raw_url = os.environ.get("EPHEMERAL_URL_TO_CHECK", "")
parsed = urlparse(raw_url)
if parsed.scheme not in {"postgresql", "postgresql+psycopg"}:
    sys.stderr.write("FAIL: Esquema de DB inválido (exigido postgresql ou postgresql+psycopg).\n")
    sys.exit(1)
if parsed.params or parsed.fragment:
    sys.stderr.write("FAIL: Recusado — URL de DB efémera não deve conter params ou fragmento.\n")
    sys.exit(1)

db_name = (parsed.path or "").lstrip("/")
if not db_name or "/" in db_name:
    sys.stderr.write("FAIL: URL de DB efémera sem nome válido de base de dados.\n")
    sys.exit(1)
if re.search(r"(^|[_-])(prod|production|live|operational)([_-]|$)", db_name, re.IGNORECASE):
    sys.stderr.write(f"FAIL: Recusado — nome de DB '{db_name}' parece operacional/produção.\n")
    sys.exit(1)

# Rejeitar sockets Unix, hostnames e quaisquer parâmetros query fora da allowlist TLS
raw_host = (parsed.hostname or "").strip()
if not raw_host or raw_host.startswith("/"):
    sys.stderr.write("FAIL: Recusado — socket Unix ou host ausente; exigido IP TCP loopback (127.0.0.0/8 ou ::1).\n")
    sys.exit(1)
try:
    ip_obj = ipaddress.ip_address(raw_host)
except ValueError:
    sys.stderr.write(f"FAIL: Recusado — host '{raw_host}' não é literal IP TCP loopback (127.0.0.0/8 ou ::1).\n")
    sys.exit(1)

if isinstance(ip_obj, ipaddress.IPv4Address):
    is_strict_loopback = ip_obj in ipaddress.IPv4Network("127.0.0.0/8")
elif isinstance(ip_obj, ipaddress.IPv6Address):
    is_strict_loopback = ip_obj == ipaddress.IPv6Address("::1")
else:
    is_strict_loopback = False

if not is_strict_loopback:
    sys.stderr.write(f"FAIL: Recusado — IP '{ip_obj}' fora de TCP loopback obrigatório (127.0.0.0/8 ou ::1).\n")
    sys.exit(1)

try:
    port = parsed.port
except ValueError:
    sys.stderr.write("FAIL: Porto inválido na URL de DB efémera.\n")
    sys.exit(1)
if port is not None and not (1 <= port <= 65535):
    sys.stderr.write(f"FAIL: Porto '{port}' fora do intervalo válido (1..65535).\n")
    sys.exit(1)

qs = parse_qs(parsed.query, keep_blank_values=True)
for key, values in qs.items():
    k = key.strip().lower()
    if k not in ALLOWED_QUERY_PARAMS:
        sys.stderr.write(f"FAIL: Recusado — parâmetro query '{k}' não suportado ou proibido na URL.\n")
        sys.exit(1)
    if len(values) != 1:
        sys.stderr.write(f"FAIL: Recusado — parâmetro query '{k}' duplicado na URL.\n")
        sys.exit(1)
    val = values[0]
    if not val or any(ord(ch) < 32 or ch == "\t" for ch in val):
        sys.stderr.write(f"FAIL: Recusado — valor inválido ou vazio para parâmetro query '{k}'.\n")
        sys.exit(1)
    if k == "sslmode" and val not in ALLOWED_SSLMODES:
        sys.stderr.write(f"FAIL: Recusado — sslmode='{val}' inválido.\n")
        sys.exit(1)
    if k == "channel_binding" and val not in ALLOWED_CHANNEL_BINDINGS:
        sys.stderr.write(f"FAIL: Recusado — channel_binding='{val}' inválido.\n")
        sys.exit(1)

if not parsed.username:
    sys.stderr.write("FAIL: Recusado — username explícito obrigatório em EPHEMERAL_ADMIN_DATABASE_URL.\n")
    sys.exit(1)
if any(ord(ch) < 32 or ch == "\t" for ch in parsed.username):
    sys.stderr.write("FAIL: Recusado — caracteres de controlo no username.\n")
    sys.exit(1)

print(db_name)
PY
}

ADMIN_DB_NAME="$(validate_disposable_db_url "${EPHEMERAL_ADMIN_DATABASE_URL}")"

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

TMP_DIR="$(mktemp -d)"
ADMIN_PGPASS_FILE="${TMP_DIR}/pgpass_admin"
ROLE_PGPASS_FILE="${TMP_DIR}/pgpass_append_role"
DB_CREATED=0
ROLE_CREATED=0
CLEANUP_VERIFIED=0
CLEANUP_FAILED=0
CLEANUP_DONE=0

write_pgpass_entries() {
  local target_file="$1"
  python3 -c '
import os
import sys

target_file = sys.argv[1]
raw_lines = [line for line in sys.stdin.read().splitlines() if line]
if not raw_lines:
    sys.stderr.write("FAIL: Nenhuma entrada .pgpass recebida em stdin.\n")
    sys.exit(1)

def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace(":", "\\:")

encoded_lines = []
for raw in raw_lines:
    parts = raw.split("\t")
    if len(parts) != 5 or any(p == "" for p in parts):
        sys.stderr.write("FAIL: Entrada .pgpass inválida.\n")
        sys.exit(1)
    encoded_lines.append(":".join(_esc(p) for p in parts))

payload = ("\n".join(encoded_lines) + "\n").encode("utf-8")
fd = os.open(target_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(fd, payload)
finally:
    os.close(fd)
os.chmod(target_file, 0o600)
' "${target_file}"
}

prepare_admin_credentials_and_meta() {
  local admin_pgpass="$1"
  local test_db="$2"
  python3 - "${admin_pgpass}" "${test_db}" <<'PY'
import ipaddress
import os
import sys
from urllib.parse import parse_qs, quote, urlencode, urlparse, urlunparse

admin_pgpass, test_db = sys.argv[1:3]
parsed = urlparse(os.environ["EPHEMERAL_ADMIN_DATABASE_URL"])
host = str(ipaddress.ip_address((parsed.hostname or "").strip()))
port = str(parsed.port or 5432)
admin_db = (parsed.path or "").lstrip("/")
user = parsed.username or ""
pw = parsed.password or ""

def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace(":", "\\:")

entries = [
    ":".join(_esc(v) for v in (host, port, admin_db, user, pw)),
    ":".join(_esc(v) for v in (host, port, test_db, user, pw)),
]
fd = os.open(admin_pgpass, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    os.write(fd, ("\n".join(entries) + "\n").encode("utf-8"))
finally:
    os.close(fd)
os.chmod(admin_pgpass, 0o600)

qs = parse_qs(parsed.query, keep_blank_values=True)
tls = {}
for k in ("sslmode", "sslrootcert", "sslcert", "sslkey", "channel_binding"):
    # Case-insensitive lookup
    val = ""
    for rk, rvs in qs.items():
        if rk.strip().lower() == k and rvs:
            val = rvs[0]
            break
    tls[k] = val

host_url = f"[{host}]" if ":" in host else host
query_out = urlencode({k: v for k, v in tls.items() if v})
test_sa_url = urlunparse(("postgresql+psycopg", f"{quote(user, safe='')}@{host_url}:{port}", f"/{test_db}", "", query_out, ""))

print("\n".join((
    host,
    port,
    admin_db,
    user,
    tls["sslmode"],
    tls["sslrootcert"],
    tls["sslcert"],
    tls["sslkey"],
    tls["channel_binding"],
    test_sa_url,
)))
PY
}

# Parse URL + gravar ficheiro administrativo 0600 (sem senha em argv nem em TEST_SA)
# Usar mapfile -t para evitar colapso de campos vazios por IFS=$'\t'
mapfile -t _ADMIN_META < <(prepare_admin_credentials_and_meta "${ADMIN_PGPASS_FILE}" "${DB_TEST}")
if [[ "${#_ADMIN_META[@]}" -ne 10 ]]; then
  echo "FAIL: Falha ao extrair metadados da URL administrativa (esperados 10 campos, obtidos ${#_ADMIN_META[@]})." >&2
  exit 1
fi
PG_HOST_VAL="${_ADMIN_META[0]}"
PG_PORT_VAL="${_ADMIN_META[1]}"
ADMIN_DB_PARSED="${_ADMIN_META[2]}"
ADMIN_USER_VAL="${_ADMIN_META[3]}"
PG_SSLMODE_VAL="${_ADMIN_META[4]}"
PG_SSLROOTCERT_VAL="${_ADMIN_META[5]}"
PG_SSLCERT_VAL="${_ADMIN_META[6]}"
PG_SSLKEY_VAL="${_ADMIN_META[7]}"
PG_CHANNEL_BINDING_VAL="${_ADMIN_META[8]}"
TEST_SA="${_ADMIN_META[9]}"
unset _ADMIN_META

# Remover URL original com credenciais do ambiente dos processos filhos
unset EPHEMERAL_ADMIN_DATABASE_URL

build_tls_env_args() {
  local pgpass_file="$1"
  TLS_ENV_ARGS=("PGCONNECT_TIMEOUT=5" "PGPASSFILE=${pgpass_file}")
  if [[ -n "${PG_SSLMODE_VAL}" ]]; then
    TLS_ENV_ARGS+=("PGSSLMODE=${PG_SSLMODE_VAL}")
  fi
  if [[ -n "${PG_SSLROOTCERT_VAL}" ]]; then
    TLS_ENV_ARGS+=("PGSSLROOTCERT=${PG_SSLROOTCERT_VAL}")
  fi
  if [[ -n "${PG_SSLCERT_VAL}" ]]; then
    TLS_ENV_ARGS+=("PGSSLCERT=${PG_SSLCERT_VAL}")
  fi
  if [[ -n "${PG_SSLKEY_VAL}" ]]; then
    TLS_ENV_ARGS+=("PGSSLKEY=${PG_SSLKEY_VAL}")
  fi
  if [[ -n "${PG_CHANNEL_BINDING_VAL}" ]]; then
    TLS_ENV_ARGS+=("PGCHANNELBINDING=${PG_CHANNEL_BINDING_VAL}")
  fi
}

run_psql_as() {
  local pgpass_file="$1"
  local user="$2"
  local db_name="$3"
  shift 3
  local TLS_ENV_ARGS=()
  build_tls_env_args "${pgpass_file}"
  env "${TLS_ENV_ARGS[@]}" psql -w \
    -h "${PG_HOST_VAL}" -p "${PG_PORT_VAL}" -U "${user}" -d "${db_name}" \
    "$@"
}

ALLOW_GH_ACTIONS_DOCKER_BRIDGE="false"
if [[ "${APP_ENV_NORM}" == "ci" && "${GITHUB_ACTIONS:-false}" == "true" ]]; then
  ALLOW_GH_ACTIONS_DOCKER_BRIDGE="true"
fi
PINNED_SERVER_ADDR=""

verify_effective_loopback_session() {
  local pgpass_file="$1"
  local user="$2"
  local db_name="$3"
  local label="$4"
  local observed_addr

  observed_addr="$(run_psql_as "${pgpass_file}" "${user}" "${db_name}" \
    -v ON_ERROR_STOP=1 \
    -v expected_host="${PG_HOST_VAL}" \
    -v expected_port="${PG_PORT_VAL}" \
    -v allow_ci_bridge="${ALLOW_GH_ACTIONS_DOCKER_BRIDGE}" \
    -v pinned_addr="${PINNED_SERVER_ADDR}" -tA <<'SQL' | tail -n 1 | tr -d '[:space:]'
SELECT set_config('sinse.expected_host', :'expected_host', false);
SELECT set_config('sinse.expected_port', :'expected_port', false);
SELECT set_config('sinse.allow_ci_bridge', :'allow_ci_bridge', false);
SELECT set_config('sinse.pinned_addr', :'pinned_addr', false);
DO $$
DECLARE
  v_addr INET := inet_server_addr();
  v_port INT := inet_server_port();
  v_exp_addr INET := current_setting('sinse.expected_host')::inet;
  v_exp_port INT := current_setting('sinse.expected_port')::int;
  v_allow_bridge BOOLEAN := current_setting('sinse.allow_ci_bridge') = 'true';
  v_pinned TEXT := current_setting('sinse.pinned_addr');
  v_is_loopback BOOLEAN;
  v_is_ci_bridge BOOLEAN;
BEGIN
  IF v_addr IS NULL THEN
    RAISE EXCEPTION 'FAIL: Socket Unix rejeitado — exigido TCP loopback (127.0.0.0/8 ou ::1)';
  END IF;
  v_is_loopback := (v_addr <<= '127.0.0.0/8'::inet OR v_addr = '::1'::inet);
  v_is_ci_bridge := (v_allow_bridge AND v_addr <<= '172.16.0.0/12'::inet);
  IF NOT (v_is_loopback OR v_is_ci_bridge) THEN
    RAISE EXCEPTION 'FAIL: Destino efectivo da sessão não é TCP loopback (inet_server_addr=%)', v_addr;
  END IF;
  IF v_port IS NULL OR v_port < 1 OR v_port > 65535 THEN
    RAISE EXCEPTION 'FAIL: Porto efectivo inválido (inet_server_port=%)', v_port;
  END IF;
  IF v_port IS DISTINCT FROM v_exp_port THEN
    RAISE EXCEPTION 'FAIL: Porto efectivo (%) diverge da URL (%)', v_port, v_exp_port;
  END IF;
  IF v_is_loopback AND v_addr IS DISTINCT FROM v_exp_addr THEN
    RAISE EXCEPTION 'FAIL: Destino efectivo (%:%) diverge da URL (%:%)', v_addr, v_port, v_exp_addr, v_exp_port;
  END IF;
  IF v_pinned <> '' AND v_addr IS DISTINCT FROM v_pinned::inet THEN
    RAISE EXCEPTION 'FAIL: Destino efectivo (%:%) diverge da sessão inicial (%:%)', v_addr, v_port, v_pinned, v_exp_port;
  END IF;
END $$;
SELECT host(inet_server_addr());
SQL
)"

  if [[ -z "${observed_addr}" ]]; then
    echo "FAIL: Não foi possível obter inet_server_addr() da sessão (${label})." >&2
    exit 1
  fi
  if [[ -z "${PINNED_SERVER_ADDR}" ]]; then
    PINNED_SERVER_ADDR="${observed_addr}"
  fi

  if [[ "${observed_addr}" == "${PG_HOST_VAL}" ]]; then
    echo "PASS: Destino efectivo (${label}) validado em TCP loopback idêntico à URL (${PG_HOST_VAL}:${PG_PORT_VAL})"
  else
    echo "PASS: Destino efectivo (${label}) validado via bridge Docker CI (URL=${PG_HOST_VAL}:${PG_PORT_VAL}, inet_server_addr=${observed_addr}:${PG_PORT_VAL})"
  fi
}

drop_ephemeral_resources() {
  local failed=0
  local db_still_exists=""
  local role_still_exists=""

  if [[ "${DB_CREATED}" -eq 1 && "${DB_TEST}" =~ ^sinse_append_role_[0-9]+_[0-9]+$ ]]; then
    if ! run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
      -v ON_ERROR_STOP=1 -v target_db="${DB_TEST}" <<'SQL' >/dev/null; then
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
      echo "FAIL: Cleanup — falha ao terminar ligações activas da DB efémera ${DB_TEST}" >&2
      failed=1
    fi
    if ! run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
      -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${DB_TEST}\";" >/dev/null; then
      echo "FAIL: Cleanup — falha ao remover DB efémera ${DB_TEST}" >&2
      failed=1
    fi
    db_still_exists="$(run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
      -v ON_ERROR_STOP=1 -tAc "SELECT count(*) FROM pg_database WHERE datname = '${DB_TEST}';" | tr -d '[:space:]')" || db_still_exists="ERR"
    if [[ "${db_still_exists}" != "0" ]]; then
      echo "FAIL: Cleanup — DB efémera ${DB_TEST} ainda presente (count=${db_still_exists})" >&2
      failed=1
    else
      DB_CREATED=0
    fi
  fi

  if [[ "${ROLE_CREATED}" -eq 1 && "${ROLE_RESTRICTED}" =~ ^sinse_ro_append_[0-9]+_[0-9]+$ ]]; then
    if ! run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
      -v ON_ERROR_STOP=1 -c "DROP ROLE IF EXISTS \"${ROLE_RESTRICTED}\";" >/dev/null; then
      echo "FAIL: Cleanup — falha ao remover role efémera ${ROLE_RESTRICTED}" >&2
      failed=1
    fi
    role_still_exists="$(run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
      -v ON_ERROR_STOP=1 -tAc "SELECT count(*) FROM pg_roles WHERE rolname = '${ROLE_RESTRICTED}';" | tr -d '[:space:]')" || role_still_exists="ERR"
    if [[ "${role_still_exists}" != "0" ]]; then
      echo "FAIL: Cleanup — role efémera ${ROLE_RESTRICTED} ainda presente (count=${role_still_exists})" >&2
      failed=1
    else
      ROLE_CREATED=0
    fi
  fi

  if [[ "${failed}" -ne 0 ]]; then
    CLEANUP_FAILED=1
    return 1
  fi
  CLEANUP_VERIFIED=1
  return 0
}

remove_secret_files() {
  local failed=0
  for sf in "${ADMIN_PGPASS_FILE}" "${ROLE_PGPASS_FILE}"; do
    if [[ -e "${sf}" ]]; then
      if ! rm -f "${sf}" || [[ -e "${sf}" ]]; then
        echo "FAIL: Cleanup — falha ao remover ficheiro de credenciais ${sf}" >&2
        failed=1
      fi
    fi
  done
  if [[ -e "${TMP_DIR}" ]]; then
    if ! rm -rf "${TMP_DIR}" || [[ -e "${TMP_DIR}" ]]; then
      echo "FAIL: Cleanup — falha ao remover directório temporário ${TMP_DIR}" >&2
      failed=1
    fi
  fi
  if [[ "${failed}" -ne 0 ]]; then
    CLEANUP_FAILED=1
    return 1
  fi
  return 0
}

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e
  if [[ "${CLEANUP_VERIFIED}" -eq 0 ]]; then
    if ! drop_ephemeral_resources; then
      CLEANUP_FAILED=1
    fi
  fi
  if ! remove_secret_files; then
    CLEANUP_FAILED=1
  fi
  if [[ "${CLEANUP_FAILED}" -ne 0 && "${exit_code}" -eq 0 ]]; then
    exit 1
  fi
  exit "${exit_code}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

# 0. Validar destino efectivo da ligação administrativa antes de criar qualquer recurso
verify_effective_loopback_session "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" "admin"

# 1. Criar base efémera e validar isolamento / versão PG 16+
run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" \
  -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${DB_TEST}\";" >/dev/null
DB_CREATED=1

verify_effective_loopback_session "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" "owner-db"

CUR_DB="$(run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" \
  -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB}" != "${DB_TEST}" ]]; then
  echo "FAIL: Isolamento violado (${CUR_DB} != ${DB_TEST})" >&2
  exit 1
fi

PG_VER="$(run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" \
  -v ON_ERROR_STOP=1 -tAc "SHOW server_version_num;" | tr -d '[:space:]')"
if [[ "${PG_VER}" -lt 160000 ]]; then
  echo "FAIL: PostgreSQL ${PG_VER} < 160000 (exigido PG 16+)" >&2
  exit 1
fi
echo "PASS: Base efémera isolada ${DB_TEST} (server_version_num=${PG_VER}, >= 160000)"

# 2. Upgrade 0001..0004, pré-check alembic heads e 0005_audit_events_append_only -> 0006_dossiers_triage
ALEMBIC_ENV_ARGS=()
build_tls_env_args "${ADMIN_PGPASS_FILE}"
ALEMBIC_ENV_ARGS=("${TLS_ENV_ARGS[@]}" "DATABASE_URL=${TEST_SA}")

(
  cd "${REPO_ROOT}/backend"
  env "${ALEMBIC_ENV_ARGS[@]}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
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

HEADS_OUT="$(env "${ALEMBIC_ENV_ARGS[@]}" alembic -c "${PROMOTED_INI}" heads | awk 'NF {print $1}')"
if [[ "${HEADS_OUT}" != "0006_dossiers_triage" && "${HEADS_OUT}" != "0007_media_assets_persistence" && "${HEADS_OUT}" != "0008_role_permission_bootstrap" && "${HEADS_OUT}" != "0009_watchlists_outbox_persistence" ]]; then
  echo "FAIL: Grafo Alembic activo não possui head único esperado ('0006_dossiers_triage', '0007_media_assets_persistence', '0008_role_permission_bootstrap' ou '0009_watchlists_outbox_persistence') (obtido: '${HEADS_OUT}')" >&2
  exit 1
fi
echo "PASS: Grafo Alembic activo linear com head único = ${HEADS_OUT}"

env "${ALEMBIC_ENV_ARGS[@]}" alembic -c "${PROMOTED_INI}" upgrade 0006_dossiers_triage
REV_HEAD="$(run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" \
  -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_HEAD}" != "0006_dossiers_triage" ]]; then
  echo "FAIL: Revisão inesperada após upgrade promovido: '${REV_HEAD}'" >&2
  exit 1
fi
echo "PASS: Cadeia 0001..0004 -> 0005_audit_events_append_only -> 0006_dossiers_triage aplicada"

# 3. Criar role restrita, aplicar REVOKE/GRANT e validar pg_roles / memberships / relowner / PUBLIC / ACL coluna / triggers
ROLE_PW="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${ADMIN_DB_PARSED}" -v ON_ERROR_STOP=1 <<SQL >/dev/null
CREATE ROLE "${ROLE_RESTRICTED}"
  WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD '${ROLE_PW}';
SQL
ROLE_CREATED=1

run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" -v ON_ERROR_STOP=1 <<SQL >/dev/null
REVOKE ALL ON DATABASE "${DB_TEST}" FROM PUBLIC;
GRANT CONNECT ON DATABASE "${DB_TEST}" TO "${ROLE_RESTRICTED}";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO "${ROLE_RESTRICTED}";
REVOKE ALL ON TABLE public.audit_events, public.metadata_versions, public.metadata_records FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events, public.metadata_versions, public.metadata_records FROM "${ROLE_RESTRICTED}";
GRANT SELECT, INSERT ON TABLE public.audit_events, public.metadata_versions, public.metadata_records TO "${ROLE_RESTRICTED}";
SQL

run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" \
  -v ON_ERROR_STOP=1 -v role_name="${ROLE_RESTRICTED}" <<'SQL' >/dev/null
SELECT set_config('sinse.audit_role', :'role_name', false);
DO $$
DECLARE
  v_role_name TEXT := current_setting('sinse.audit_role');
  v_role RECORD;
  v_memberships INT;
  v_indirect_roles INT;
  v_owned_count INT;
  v_tbl_count INT;
  v_public_tbl_acl INT;
  v_public_col_acl INT;
  v_role_col_acl INT;
  v_trg_count INT;
BEGIN
  -- Flags da role restrita em pg_roles
  SELECT oid, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolinherit, rolreplication, rolcanlogin
    INTO v_role
    FROM pg_roles
   WHERE rolname = v_role_name;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'FAIL: Role restrita % ausente em pg_roles', v_role_name;
  END IF;
  IF v_role.rolsuper OR v_role.rolbypassrls OR v_role.rolcreaterole
     OR v_role.rolcreatedb OR v_role.rolinherit OR v_role.rolreplication
     OR NOT v_role.rolcanlogin THEN
    RAISE EXCEPTION 'FAIL: Flags inválidas em pg_roles para % (super=%, bypassrls=%, createrole=%, createdb=%, inherit=%, repl=%, login=%)',
      v_role_name, v_role.rolsuper, v_role.rolbypassrls, v_role.rolcreaterole,
      v_role.rolcreatedb, v_role.rolinherit, v_role.rolreplication, v_role.rolcanlogin;
  END IF;

  -- Zero memberships directas e indirectas (pg_auth_members + pg_has_role)
  SELECT count(*) INTO v_memberships
    FROM pg_auth_members
   WHERE member = v_role.oid;
  IF v_memberships <> 0 THEN
    RAISE EXCEPTION 'FAIL: Role restrita % possui % memberships em pg_auth_members', v_role_name, v_memberships;
  END IF;

  SELECT count(*) INTO v_indirect_roles
    FROM pg_roles r
   WHERE r.oid <> v_role.oid
     AND pg_has_role(v_role.oid, r.oid, 'MEMBER');
  IF v_indirect_roles <> 0 THEN
    RAISE EXCEPTION 'FAIL: Role restrita % pertence directa/indirectamente a % roles via pg_has_role', v_role_name, v_indirect_roles;
  END IF;

  -- As 3 tabelas existem e nenhuma pertence (relowner) à role restrita
  SELECT count(*) INTO v_tbl_count
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'public'
     AND c.relname IN ('audit_events', 'metadata_versions', 'metadata_records')
     AND c.relkind = 'r';
  IF v_tbl_count <> 3 THEN
    RAISE EXCEPTION 'FAIL: Esperadas 3 tabelas em public (obtido %)', v_tbl_count;
  END IF;

  SELECT count(*) INTO v_owned_count
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'public'
     AND c.relname IN ('audit_events', 'metadata_versions', 'metadata_records')
     AND c.relowner = v_role.oid;
  IF v_owned_count <> 0 THEN
    RAISE EXCEPTION 'FAIL: Role restrita % é dona (relowner) de % tabelas testadas', v_role_name, v_owned_count;
  END IF;

  -- PUBLIC não possui privilégios de tabela (aclexplode) nas 3 tabelas
  SELECT count(*) INTO v_public_tbl_acl
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a
   WHERE n.nspname = 'public'
     AND c.relname IN ('audit_events', 'metadata_versions', 'metadata_records')
     AND a.grantee = 0;
  IF v_public_tbl_acl <> 0 THEN
    RAISE EXCEPTION 'FAIL: PUBLIC mantém % ACL(s) de tabela nas 3 tabelas protegidas', v_public_tbl_acl;
  END IF;

  -- PUBLIC e role restrita não possuem ACLs por coluna (aclexplode pg_attribute.attacl)
  SELECT count(*) INTO v_public_col_acl
    FROM pg_attribute att
    JOIN pg_class c ON c.oid = att.attrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL aclexplode(att.attacl) a
   WHERE n.nspname = 'public'
     AND c.relname IN ('audit_events', 'metadata_versions', 'metadata_records')
     AND att.attnum > 0
     AND NOT att.attisdropped
     AND a.grantee = 0;
  IF v_public_col_acl <> 0 THEN
    RAISE EXCEPTION 'FAIL: PUBLIC mantém % ACL(s) por coluna nas 3 tabelas protegidas', v_public_col_acl;
  END IF;

  SELECT count(*) INTO v_role_col_acl
    FROM pg_attribute att
    JOIN pg_class c ON c.oid = att.attrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL aclexplode(att.attacl) a
   WHERE n.nspname = 'public'
     AND c.relname IN ('audit_events', 'metadata_versions', 'metadata_records')
     AND att.attnum > 0
     AND NOT att.attisdropped
     AND a.grantee = v_role.oid;
  IF v_role_col_acl <> 0 THEN
    RAISE EXCEPTION 'FAIL: Role restrita % possui % ACL(s) inesperadas por coluna', v_role_name, v_role_col_acl;
  END IF;

  -- Triggers append-only devem existir e estar activos em origin (tgenabled = 'O')
  SELECT count(*) INTO v_trg_count
    FROM pg_trigger t
    JOIN pg_class c ON c.oid = t.tgrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname = 'public'
     AND NOT t.tgisinternal
     AND t.tgenabled = 'O'
     AND (
       (c.relname = 'audit_events' AND t.tgname = 'trg_audit_events_append_only')
       OR (c.relname = 'metadata_versions' AND t.tgname = 'trg_metadata_versions_append_only')
     );
  IF v_trg_count <> 2 THEN
    RAISE EXCEPTION 'FAIL: Triggers append-only com tgenabled=''O'' incompletos (obtido %/2)', v_trg_count;
  END IF;
END $$;
SQL
echo "PASS: Role restrita ${ROLE_RESTRICTED} validada (pg_roles, pg_auth_members=0, pg_has_role=0, relowner separado, PUBLIC/coluna=0) e triggers tgenabled='O' (2/2)"

# 4. Conectar via ROLE_PGPASS_FILE 0600 e provar ACLs tabela+coluna e SQLSTATE 42501 nas 3 tabelas (9/9)
printf "%s\t%s\t%s\t%s\t%s\n" \
  "${PG_HOST_VAL}" "${PG_PORT_VAL}" "${DB_TEST}" "${ROLE_RESTRICTED}" "${ROLE_PW}" \
  | write_pgpass_entries "${ROLE_PGPASS_FILE}"

verify_effective_loopback_session "${ROLE_PGPASS_FILE}" "${ROLE_RESTRICTED}" "${DB_TEST}" "restricted-role"

run_psql_as "${ROLE_PGPASS_FILE}" "${ROLE_RESTRICTED}" "${DB_TEST}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_tbl TEXT;
  v_col RECORD;
  v_audit_id UUID := gen_random_uuid();
  v_rec_id UUID := gen_random_uuid();
  v_ver_id UUID := gen_random_uuid();
  v_found_id UUID;
  v_cnt INT;
  v_sqlstate TEXT;
BEGIN
  -- Matriz de privilégios efectivos por tabela e por coluna nas 3 tabelas
  FOREACH v_tbl IN ARRAY ARRAY['public.audit_events', 'public.metadata_versions', 'public.metadata_records'] LOOP
    IF NOT has_table_privilege(current_user, v_tbl, 'SELECT')
       OR NOT has_table_privilege(current_user, v_tbl, 'INSERT')
       OR has_table_privilege(current_user, v_tbl, 'UPDATE')
       OR has_table_privilege(current_user, v_tbl, 'DELETE')
       OR has_table_privilege(current_user, v_tbl, 'TRUNCATE') THEN
      RAISE EXCEPTION 'FAIL: Matriz de privilégios inválida em % para %', v_tbl, current_user;
    END IF;

    IF has_any_column_privilege(current_user, v_tbl, 'UPDATE') THEN
      RAISE EXCEPTION 'FAIL: Privilégio UPDATE por coluna concedido em % para %', v_tbl, current_user;
    END IF;

    FOR v_col IN
      SELECT a.attnum, a.attname
        FROM pg_attribute a
       WHERE a.attrelid = v_tbl::regclass
         AND a.attnum > 0
         AND NOT a.attisdropped
    LOOP
      IF NOT has_column_privilege(current_user, v_tbl::regclass, v_col.attnum, 'SELECT')
         OR NOT has_column_privilege(current_user, v_tbl::regclass, v_col.attnum, 'INSERT')
         OR has_column_privilege(current_user, v_tbl::regclass, v_col.attnum, 'UPDATE') THEN
        RAISE EXCEPTION 'FAIL: Matriz por coluna inválida em %.% para %', v_tbl, v_col.attname, current_user;
      END IF;
    END LOOP;
  END LOOP;

  -- SELECT + INSERT permitidos em public.audit_events (com IF NOT FOUND)
  INSERT INTO public.audit_events (id, timestamp, event, actor, outcome, ip_address, detail)
  VALUES (v_audit_id, now(), 'role.append_only.probe', current_user, 'INFO', '127.0.0.1', '{}');
  SELECT id INTO v_found_id FROM public.audit_events WHERE id = v_audit_id;
  IF NOT FOUND OR v_found_id IS DISTINCT FROM v_audit_id THEN
    RAISE EXCEPTION 'FAIL: SELECT em public.audit_events não encontrou registo inserido';
  END IF;
  SELECT count(*) INTO v_cnt FROM public.audit_events WHERE id = v_audit_id;
  IF NOT FOUND OR v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: INSERT/SELECT em public.audit_events falhou para role restrita';
  END IF;

  -- SELECT + INSERT permitidos em public.metadata_records e public.metadata_versions (com IF NOT FOUND)
  INSERT INTO public.metadata_records (
    id, record_key, version, entity_type, entity_ref, provenance, source_ref,
    tags_json, attributes_json, archived, created_by, updated_by
  ) VALUES (
    v_rec_id, 'ROLE-PROBE-' || substr(v_rec_id::text, 1, 8), 1, 'processo', 'ENT-ROLE', 'role-probe', 'src-role',
    '[]', '{}', FALSE, current_user, current_user
  );
  SELECT id INTO v_found_id FROM public.metadata_records WHERE id = v_rec_id;
  IF NOT FOUND OR v_found_id IS DISTINCT FROM v_rec_id THEN
    RAISE EXCEPTION 'FAIL: SELECT em public.metadata_records não encontrou registo inserido';
  END IF;

  INSERT INTO public.metadata_versions (id, record_id, version, change_type, snapshot_json, changed_by)
  VALUES (v_ver_id, v_rec_id, 1, 'create', '{}', current_user);
  SELECT id INTO v_found_id FROM public.metadata_versions WHERE id = v_ver_id;
  IF NOT FOUND OR v_found_id IS DISTINCT FROM v_ver_id THEN
    RAISE EXCEPTION 'FAIL: SELECT em public.metadata_versions não encontrou registo inserido';
  END IF;
  SELECT count(*) INTO v_cnt FROM public.metadata_versions WHERE id = v_ver_id;
  IF NOT FOUND OR v_cnt <> 1 THEN
    RAISE EXCEPTION 'FAIL: INSERT/SELECT em public.metadata_versions falhou para role restrita';
  END IF;

  -- public.audit_events: UPDATE/DELETE/TRUNCATE -> SQLSTATE 42501
  v_sqlstate := NULL;
  BEGIN
    UPDATE public.audit_events SET detail = '{"tamper":true}' WHERE id = v_audit_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: UPDATE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.audit_events WHERE id = v_audit_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: DELETE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    TRUNCATE TABLE public.audit_events;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: TRUNCATE em public.audit_events não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- public.metadata_versions: UPDATE/DELETE/TRUNCATE -> SQLSTATE 42501
  v_sqlstate := NULL;
  BEGIN
    UPDATE public.metadata_versions SET change_type = 'tamper' WHERE id = v_ver_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: UPDATE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.metadata_versions WHERE id = v_ver_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: DELETE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    TRUNCATE TABLE public.metadata_versions;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: TRUNCATE em public.metadata_versions não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  -- public.metadata_records: UPDATE/DELETE/TRUNCATE -> SQLSTATE 42501
  v_sqlstate := NULL;
  BEGIN
    UPDATE public.metadata_records SET provenance = 'tamper' WHERE id = v_rec_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: UPDATE em public.metadata_records não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.metadata_records WHERE id = v_rec_id;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: DELETE em public.metadata_records não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    TRUNCATE TABLE public.metadata_records;
  EXCEPTION WHEN insufficient_privilege THEN
    v_sqlstate := SQLSTATE;
  END;
  IF v_sqlstate IS DISTINCT FROM '42501' THEN
    RAISE EXCEPTION 'FAIL: TRUNCATE em public.metadata_records não foi bloqueado por privilégio (SQLSTATE=%)', v_sqlstate;
  END IF;
END $$;
SQL
echo "PASS: Role restrita bloqueada com SQLSTATE 42501 em UPDATE/DELETE/TRUNCATE nas 3 tabelas (9/9) com SELECT/INSERT e ACLs coluna OK"

# 5. Defesa em profundidade: triggers bloqueiam UPDATE/DELETE como owner com SQLSTATE P0001
run_psql_as "${ADMIN_PGPASS_FILE}" "${ADMIN_USER_VAL}" "${DB_TEST}" -v ON_ERROR_STOP=1 <<'SQL' >/dev/null
DO $$
DECLARE
  v_audit_id UUID;
  v_ver_id UUID;
  v_sqlstate TEXT;
  v_blocked INT := 0;
BEGIN
  SELECT id INTO v_audit_id FROM public.audit_events LIMIT 1;
  IF NOT FOUND OR v_audit_id IS NULL THEN
    RAISE EXCEPTION 'FAIL: public.audit_events sem registo para teste de trigger owner';
  END IF;

  SELECT id INTO v_ver_id FROM public.metadata_versions LIMIT 1;
  IF NOT FOUND OR v_ver_id IS NULL THEN
    RAISE EXCEPTION 'FAIL: public.metadata_versions sem registo para teste de trigger owner';
  END IF;

  v_sqlstate := NULL;
  BEGIN
    UPDATE public.audit_events SET detail = '{"owner_tamper":true}' WHERE id = v_audit_id;
  EXCEPTION WHEN raise_exception THEN
    IF SQLSTATE = 'P0001' AND SQLERRM LIKE '%append-only%' THEN
      v_sqlstate := SQLSTATE;
      v_blocked := v_blocked + 1;
    ELSE
      RAISE;
    END IF;
  END;
  IF v_sqlstate IS DISTINCT FROM 'P0001' THEN
    RAISE EXCEPTION 'FAIL: UPDATE owner em public.audit_events não bloqueado por trigger (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.audit_events WHERE id = v_audit_id;
  EXCEPTION WHEN raise_exception THEN
    IF SQLSTATE = 'P0001' AND SQLERRM LIKE '%append-only%' THEN
      v_sqlstate := SQLSTATE;
      v_blocked := v_blocked + 1;
    ELSE
      RAISE;
    END IF;
  END;
  IF v_sqlstate IS DISTINCT FROM 'P0001' THEN
    RAISE EXCEPTION 'FAIL: DELETE owner em public.audit_events não bloqueado por trigger (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    UPDATE public.metadata_versions SET change_type = 'owner_tamper' WHERE id = v_ver_id;
  EXCEPTION WHEN raise_exception THEN
    IF SQLSTATE = 'P0001' AND SQLERRM LIKE '%append-only%' THEN
      v_sqlstate := SQLSTATE;
      v_blocked := v_blocked + 1;
    ELSE
      RAISE;
    END IF;
  END;
  IF v_sqlstate IS DISTINCT FROM 'P0001' THEN
    RAISE EXCEPTION 'FAIL: UPDATE owner em public.metadata_versions não bloqueado por trigger (SQLSTATE=%)', v_sqlstate;
  END IF;

  v_sqlstate := NULL;
  BEGIN
    DELETE FROM public.metadata_versions WHERE id = v_ver_id;
  EXCEPTION WHEN raise_exception THEN
    IF SQLSTATE = 'P0001' AND SQLERRM LIKE '%append-only%' THEN
      v_sqlstate := SQLSTATE;
      v_blocked := v_blocked + 1;
    ELSE
      RAISE;
    END IF;
  END;
  IF v_sqlstate IS DISTINCT FROM 'P0001' THEN
    RAISE EXCEPTION 'FAIL: DELETE owner em public.metadata_versions não bloqueado por trigger (SQLSTATE=%)', v_sqlstate;
  END IF;

  IF v_blocked <> 4 THEN
    RAISE EXCEPTION 'FAIL: Triggers append-only bloquearam apenas %/4 tentativas do owner com SQLSTATE P0001', v_blocked;
  END IF;
END $$;
SQL
echo "PASS: Triggers trg_audit_events_append_only e trg_metadata_versions_append_only bloqueiam UPDATE/DELETE como owner com SQLSTATE P0001 (4/4)"

# 6. Executar e verificar cleanup explícito (DB, role, ficheiros .pgpass, TMP_DIR) antes de declarar PASS
if ! drop_ephemeral_resources; then
  echo "FAIL: Cleanup efémero falhou — PASS bloqueado devido a recursos residuais." >&2
  exit 1
fi
if ! remove_secret_files; then
  echo "FAIL: Cleanup de credenciais falhou — PASS bloqueado devido a ficheiros residuais." >&2
  exit 1
fi
CLEANUP_DONE=1
echo "PASS: verify_append_only_role_pg16.sh concluído — zero resíduos efémeros (DB, role e ficheiros .pgpass removidos)"
