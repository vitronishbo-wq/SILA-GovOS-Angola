#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness de homologação staging (FastAPI + PostgreSQL).
# Compatível com scripts/verify_connectors_staging.sh (que permanece intacto).
#
# Modos de execução:
#   1) Externo (default): testa uma instância staging já activa (API_URL + DATABASE_URL + credenciais).
#   2) Isolado (--isolated): provisiona DB efémera + role não-proprietária + migrações 0001..0003
#      + roles/permissões oficiais (ROLE_MATRIX) + identidades sintéticas analyst/auditor
#      + uvicorn isolado em 127.0.0.1 com ClearanceProvider sintético restrito às duas
#      identidades efémeras criadas neste run (mantendo CLEARANCE_PROVIDER=UnconfiguredClearanceProvider()
#      intacto como default no código).
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - APP_ENV deve ser explicitamente staging, test ou ci (recusa production/prod/live/vazio/outro).
#   - Requer CONFIRM_STAGING_HOMOLOGATION=true.
#   - Modo --isolated exige adicionalmente CONFIRM_EPHEMERAL_DB=true,
#     ALLOW_SYNTHETIC_STAGING_AUTH=true e EPHEMERAL_ADMIN_DATABASE_URL segura.
#   - Não altera backend/app/main.py, não aplica migração 0004 e não altera bases externas.
#   - Limpeza garantida em EXIT, INT, TERM e HUP com guarda de reentrância.
#   - Sai com código 2 (BLOCKED) listando binários/pacotes em falta quando ausentes.

INCLUDE_LEGACY=0
ISOLATED_MODE=0
for arg in "$@"; do
  case "${arg}" in
    --include-legacy-script)
      INCLUDE_LEGACY=1
      ;;
    --isolated)
      ISOLATED_MODE=1
      ;;
    *)
      echo "FAIL: Argumento desconhecido: ${arg}" >&2
      exit 1
      ;;
  esac
done

# 1. Guarda estrita de ambiente (fail-closed; nunca assume staging se vazio)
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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para homologação (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_STAGING_HOMOLOGATION:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_STAGING_HOMOLOGATION=true para confirmar alvo staging." >&2
  exit 1
fi

if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
    echo "FAIL: Recusado — modo --isolated exige CONFIRM_EPHEMERAL_DB=true." >&2
    exit 1
  fi
  if [[ "${ALLOW_SYNTHETIC_STAGING_AUTH:-false}" != "true" ]]; then
    echo "FAIL: Recusado — modo --isolated exige ALLOW_SYNTHETIC_STAGING_AUTH=true." >&2
    exit 1
  fi
fi

# 2. Verificação de binários e pacotes Python necessários
MISSING_ITEMS=()
if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  REQUIRED_BINS=(curl python3 psql alembic uvicorn)
else
  REQUIRED_BINS=(curl python3 psql)
fi

for bin in "${REQUIRED_BINS[@]}"; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    MISSING_ITEMS+=("bin:${bin}")
  fi
done

if [[ "${ISOLATED_MODE}" -eq 1 ]] && command -v python3 >/dev/null 2>&1; then
  for mod in fastapi sqlalchemy pydantic psycopg alembic uvicorn; do
    if ! python3 -c "import ${mod}" >/dev/null 2>&1; then
      MISSING_ITEMS+=("py:${mod}")
    fi
  done
fi

if [[ "${#MISSING_ITEMS[@]}" -gt 0 ]]; then
  echo "BLOCKED: Pré-requisitos em falta para homologação FastAPI + PostgreSQL: ${MISSING_ITEMS[*]}" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUN_TS="$(date -u +%Y%m%d%H%M%S)"
RUN_TAG="${RUN_TS}-$$"
CORR_ID="homolog-${RUN_TAG}"
RECORD_KEY="HOMOLOG-${RUN_TAG}"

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

build_db_url() {
  local base_url="$1"
  local db_name="$2"
  local user_override="${3:-}"
  local pass_override="${4:-}"
  local scheme_override="${5:-postgresql}"
  python3 - "${base_url}" "${db_name}" "${user_override}" "${pass_override}" "${scheme_override}" <<'PY'
import sys
from urllib.parse import quote, urlparse, urlunparse
parsed = urlparse(sys.argv[1])
db_name, user_ov, pass_ov, scheme = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
host = parsed.hostname or "127.0.0.1"
if ":" in host and not host.startswith("["):
    host = f"[{host}]"
port = f":{parsed.port}" if parsed.port else ""
if user_ov:
    userinfo = f"{quote(user_ov, safe='')}:{quote(pass_ov, safe='')}@"
elif parsed.username is not None:
    pw = quote(parsed.password or "", safe="")
    userinfo = f"{quote(parsed.username, safe='')}:{pw}@" if parsed.password is not None else f"{quote(parsed.username, safe='')}@"
else:
    userinfo = ""
print(urlunparse((scheme, f"{userinfo}{host}{port}", f"/{db_name}", "", parsed.query, "")))
PY
}

# 3. Estado de recursos temporários + limpeza garantida (EXIT/INT/TERM/HUP)
TMP_DIR="$(mktemp -d)"
ANALYST_COOKIES="${TMP_DIR}/analyst.cookies"
AUDITOR_COOKIES="${TMP_DIR}/auditor.cookies"
UVICORN_LOG="${TMP_DIR}/uvicorn.log"
UVICORN_PID=""
DB_CREATED=0
ROLE_CREATED=0
EPHEMERAL_DB=""
EPHEMERAL_ROLE=""
ADMIN_PSQL_URL=""
API_URL=""
CLEANUP_DONE=0

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e

  if [[ -n "${API_URL}" ]]; then
    for cookie_file in "${ANALYST_COOKIES}" "${AUDITOR_COOKIES}"; do
      if [[ -f "${cookie_file}" ]]; then
        curl -sS -o /dev/null --connect-timeout 2 --max-time 5 \
          -b "${cookie_file}" \
          -H "X-Requested-With: SINSE-Client" \
          -X POST "${API_URL}/api/auth/logout" >/dev/null 2>&1 || true
      fi
    done
  fi

  if [[ -n "${UVICORN_PID}" ]] && kill -0 "${UVICORN_PID}" >/dev/null 2>&1; then
    kill -TERM "${UVICORN_PID}" >/dev/null 2>&1 || true
    for _ in $(seq 1 12); do
      if ! kill -0 "${UVICORN_PID}" >/dev/null 2>&1; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "${UVICORN_PID}" >/dev/null 2>&1; then
      kill -KILL "${UVICORN_PID}" >/dev/null 2>&1 || true
    fi
    wait "${UVICORN_PID}" >/dev/null 2>&1 || true
  fi

  if [[ "${DB_CREATED}" -eq 1 && -n "${ADMIN_PSQL_URL}" && "${EPHEMERAL_DB}" =~ ^sinse_homolog_[0-9]+_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -v target_db="${EPHEMERAL_DB}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP DATABASE IF EXISTS \"${EPHEMERAL_DB}\";" >/dev/null 2>&1 || true
  fi

  if [[ "${ROLE_CREATED}" -eq 1 && -n "${ADMIN_PSQL_URL}" && "${EPHEMERAL_ROLE}" =~ ^sinse_hl_app_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP ROLE IF EXISTS \"${EPHEMERAL_ROLE}\";" >/dev/null 2>&1 || true
  fi

  rm -rf "${TMP_DIR}"
  exit "${exit_code}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

expect_status() {
  local label="$1"
  local expected="$2"
  local actual="$3"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL: ${label} (esperado HTTP ${expected}, obtido HTTP ${actual})" >&2
    exit 1
  fi
  echo "PASS: ${label} (HTTP ${actual})"
}

login_with_env() {
  local id_var="$1"
  local pw_var="$2"
  local cookie_out="$3"
  python3 - "${id_var}" "${pw_var}" <<'PY' \
    | curl -sS --connect-timeout 3 --max-time 10 -c "${cookie_out}" -o /dev/null -w "%{http_code}" \
        -H "Content-Type: application/json" \
        -H "X-Requested-With: SINSE-Client" \
        -X POST "${API_URL}/api/auth/login" \
        --data-binary @-
import json, os, sys
print(json.dumps({"identifier": os.environ[sys.argv[1]], "password": os.environ[sys.argv[2]]}))
PY
}

psql_scalar() {
  local sql="$1"
  shift
  local result
  result="$(PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 "$@" -tA <<< "${sql}")"
  printf '%s' "${result}" | tr -d '[:space:]'
}

# 4. Configuração do modo isolado vs externo
if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  if [[ -z "${EPHEMERAL_ADMIN_DATABASE_URL:-}" ]]; then
    echo "FAIL: EPHEMERAL_ADMIN_DATABASE_URL é obrigatória no modo --isolated." >&2
    exit 1
  fi
  ALLOW_NONLOCAL="${CONFIRM_NONLOCAL_EPHEMERAL_HOST:-false}"
  ADMIN_DB_NAME="$(validate_disposable_db_url "${EPHEMERAL_ADMIN_DATABASE_URL}" "${ALLOW_NONLOCAL}")"
  ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
  EPHEMERAL_DB="sinse_homolog_${RUN_TS}_$$"
  EPHEMERAL_ROLE="sinse_hl_app_$$"
  API_PORT="${API_PORT:-18082}"
  API_URL="http://127.0.0.1:${API_PORT}"

  if [[ ! "${EPHEMERAL_DB}" =~ ^sinse_homolog_[0-9]+_[0-9]+$ || ! "${EPHEMERAL_ROLE}" =~ ^sinse_hl_app_[0-9]+$ ]]; then
    echo "FAIL: Identificadores efémeros inválidos." >&2
    exit 1
  fi
  if [[ "${ADMIN_DB_NAME}" == "${EPHEMERAL_DB}" ]]; then
    echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
    exit 1
  fi

  EPHEMERAL_ROLE_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  export ANALYST_IDENTIFIER="homolog.analyst.${RUN_TS}@sinse.local"
  export ANALYST_PASSWORD="Aa1!$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
  export AUDITOR_IDENTIFIER="homolog.auditor.${RUN_TS}@sinse.local"
  export AUDITOR_PASSWORD="Aa1!$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"

  # Criar DB efémera + role dedicada sem ownership
  PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 \
    -c "CREATE DATABASE \"${EPHEMERAL_DB}\";" >/dev/null
  DB_CREATED=1

  PSQL_URL="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "" "" "postgresql")"
  EPHEMERAL_ADMIN_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "" "" "postgresql+psycopg")"

  PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 \
    -v role_name="${EPHEMERAL_ROLE}" \
    -v role_pass="${EPHEMERAL_ROLE_PASS}" <<'SQL' >/dev/null
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'role_name', :'role_pass') \gexec
SQL
  ROLE_CREATED=1

  # Confirmar que estamos na DB efémera antes de migrar/semear
  CUR_DB="$(psql_scalar "SELECT current_database();")"
  if [[ "${CUR_DB}" != "${EPHEMERAL_DB}" ]]; then
    echo "FAIL: Isolamento violado — current_database()='${CUR_DB}' != '${EPHEMERAL_DB}'" >&2
    exit 1
  fi

  (
    cd "${REPO_ROOT}/backend"
    DATABASE_URL="${EPHEMERAL_ADMIN_SA}" alembic -c alembic.ini upgrade head
  )
  APPLIED_REV="$(psql_scalar "SELECT version_num FROM alembic_version;")"
  echo "PASS: [isolado] Migrações Alembic aplicadas em ${EPHEMERAL_DB} (revisão=${APPLIED_REV})"

  # Semear roles/permissões estritamente a partir de ROLE_MATRIX + 2 contas sintéticas
  SEED_IDS="$(PYTHONPATH="${REPO_ROOT}" DATABASE_URL="${EPHEMERAL_ADMIN_SA}" python3 - <<'PY'
import json
import os
import sys
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from backend.app.models import Role, RolePermission, User
from backend.app.security import ROLE_MATRIX, hash_password

db_url = os.environ["DATABASE_URL"]
analyst_id = os.environ["ANALYST_IDENTIFIER"].strip().lower()
analyst_pw = os.environ["ANALYST_PASSWORD"]
auditor_id = os.environ["AUDITOR_IDENTIFIER"].strip().lower()
auditor_pw = os.environ["AUDITOR_PASSWORD"]

engine = create_engine(db_url, pool_pre_ping=True)
Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
with Session() as db:
    for role_id, (label, perms) in ROLE_MATRIX.items():
        if db.get(Role, role_id) is None:
            db.add(Role(id=role_id, label=label))
            db.flush()
        existing_perms = set(
            db.scalars(select(RolePermission.permission).where(RolePermission.role_id == role_id))
        )
        for perm in perms:
            if perm not in existing_perms:
                db.add(RolePermission(role_id=role_id, permission=perm))
    a_hash, a_salt = hash_password(analyst_pw)
    analyst = User(identifier=analyst_id, role_id="analyst", password_hash=a_hash, password_salt=a_salt, active=True)
    au_hash, au_salt = hash_password(auditor_pw)
    auditor = User(identifier=auditor_id, role_id="auditor", password_hash=au_hash, password_salt=au_salt, active=True)
    db.add_all([analyst, auditor])
    db.commit()
    print(json.dumps({"analyst_user_id": str(analyst.id), "auditor_user_id": str(auditor.id)}))
engine.dispose()
PY
)"
  SYNTHETIC_ANALYST_UID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["analyst_user_id"])' "${SEED_IDS}")"
  SYNTHETIC_AUDITOR_UID="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["auditor_user_id"])' "${SEED_IDS}")"

  # Privilégios mínimos à role da aplicação efémera (sem ownership)
  PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 -v role_name="${EPHEMERAL_ROLE}" <<'SQL' >/dev/null
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'role_name') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'role_name') \gexec
SQL

  EPHEMERAL_APP_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "${EPHEMERAL_ROLE}" "${EPHEMERAL_ROLE_PASS}" "postgresql+psycopg")"

  # Wrapper efémero em TMP_DIR com guardas estritas:
  # - Nunca modifica CLEARANCE_PROVIDER default no código do repositório.
  # - Falha fechado se APP_ENV não for staging/test/ci, ALLOW_SYNTHETIC_STAGING_AUTH != true
  #   ou DATABASE_URL não apontar para ^sinse_homolog_[0-9]+_[0-9]+$.
  # - Concede rank 1 (PUBLICO) apenas às 2 identidades sintéticas deste run; qualquer outro
  #   utilizador recebe UNCONFIGURED (fail-closed).
  cat > "${TMP_DIR}/homolog_app.py" <<'PY'
import os
import re
from urllib.parse import urlparse

_env = os.environ.get("APP_ENV", "").strip().lower()
if _env not in {"staging", "test", "ci"}:
    raise RuntimeError("Synthetic staging harness refused: invalid APP_ENV")
if os.environ.get("ALLOW_SYNTHETIC_STAGING_AUTH") != "true":
    raise RuntimeError("Synthetic staging harness refused: ALLOW_SYNTHETIC_STAGING_AUTH != true")
_db_name = (urlparse(os.environ.get("DATABASE_URL", "")).path or "").lstrip("/")
if not re.fullmatch(r"sinse_homolog_[0-9]+_[0-9]+", _db_name):
    raise RuntimeError("Synthetic staging harness refused: non-ephemeral DATABASE_URL")

_ALLOWED_IDS = {
    os.environ["SYNTHETIC_ANALYST_UID"].strip(),
    os.environ["SYNTHETIC_AUDITOR_UID"].strip(),
}

from backend.app import main as app_main
from backend.app.clearance_provider import ClearanceLoadResult, ClearanceProviderStatus


class _IsolatedSyntheticClearanceProvider:
    def status(self):
        return {
            "provider": "isolated-synthetic-staging-harness",
            "state": ClearanceProviderStatus.CONFIGURED.value,
            "reason_code": "SYNTHETIC_STAGING_HARNESS_ONLY",
        }

    def load(self, user_id: str, role_id: str):
        if str(user_id) not in _ALLOWED_IDS:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNCONFIGURED,
                reason_code="SYNTHETIC_HARNESS_DENY_UNKNOWN_SUBJECT",
                clearance_rank=None,
                compartments=(),
                is_technical_admin=None,
            )
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            reason_code="SYNTHETIC_STAGING_HARNESS_ONLY",
            clearance_rank=1,
            compartments=(),
            is_technical_admin=(role_id == "administrator"),
        )

    def load_with_session(self, _db, user_id: str, role_id: str):
        return self.load(user_id, role_id)


app_main.CLEARANCE_PROVIDER = _IsolatedSyntheticClearanceProvider()
app = app_main.app
PY

  PYTHONPATH="${REPO_ROOT}:${TMP_DIR}" \
  APP_ENV="${APP_ENV_NORM}" \
  ALLOW_SYNTHETIC_STAGING_AUTH="true" \
  SYNTHETIC_ANALYST_UID="${SYNTHETIC_ANALYST_UID}" \
  SYNTHETIC_AUDITOR_UID="${SYNTHETIC_AUDITOR_UID}" \
  DATABASE_URL="${EPHEMERAL_APP_SA}" \
  SINSE_ALLOW_MEMORY_REPO="false" \
  SINSE_ENABLE_BOOTSTRAP="false" \
  uvicorn homolog_app:app --host 127.0.0.1 --port "${API_PORT}" --log-level warning >"${UVICORN_LOG}" 2>&1 &
  UVICORN_PID=$!

  for _ in $(seq 1 40); do
    if curl -sS --connect-timeout 2 --max-time 2 "${API_URL}/api/health" >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
  if ! curl -sS --connect-timeout 2 --max-time 2 "${API_URL}/api/health" >/dev/null 2>&1; then
    echo "FAIL: uvicorn isolado não respondeu em ${API_URL}/api/health" >&2
    exit 1
  fi
  echo "PASS: [isolado] uvicorn activo em ${API_URL} sobre ${EPHEMERAL_DB} (identidades sintéticas analyst+auditor semeadas)"
else
  if [[ -z "${DATABASE_URL:-}" ]]; then
    echo "FAIL: DATABASE_URL é obrigatória para provar persistência em audit_events." >&2
    exit 1
  fi
  if [[ -z "${ANALYST_IDENTIFIER:-}" || -z "${ANALYST_PASSWORD:-}" ]]; then
    echo "FAIL: ANALYST_IDENTIFIER e ANALYST_PASSWORD são obrigatórios para testar rotas protegidas." >&2
    exit 1
  fi
  API_URL="${API_URL:-http://127.0.0.1:8000}"
  API_URL="${API_URL%/}"
  PSQL_URL="${DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
fi

if [[ "${INCLUDE_LEGACY}" -eq 1 ]]; then
  echo "INFO: A delegar execução base para scripts/verify_connectors_staging.sh"
  API_URL="${API_URL}" DATABASE_URL="${DATABASE_URL:-${PSQL_URL}}" \
    ANALYST_IDENTIFIER="${ANALYST_IDENTIFIER}" ANALYST_PASSWORD="${ANALYST_PASSWORD}" \
    AUDITOR_IDENTIFIER="${AUDITOR_IDENTIFIER:-}" AUDITOR_PASSWORD="${AUDITOR_PASSWORD:-}" \
    bash "${REPO_ROOT}/scripts/verify_connectors_staging.sh"
fi

# 5. Health + system/status + auth/session (sem sessão)
code="$(curl -sS --connect-timeout 3 --max-time 10 -o "${TMP_DIR}/health.json" -w "%{http_code}" "${API_URL}/api/health")"
expect_status "GET /api/health" "200" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -o "${TMP_DIR}/sys_unauth.json" -w "%{http_code}" "${API_URL}/api/system/status")"
expect_status "GET /api/system/status (sem sessão)" "200" "${code}"
python3 - "${TMP_DIR}/sys_unauth.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("status") == "operational", f"Estado inesperado: {data.get('status')}"
assert data.get("authenticated") is False, "authenticated deve ser False sem sessão"
assert isinstance(data.get("bootstrapRequired"), bool), "bootstrapRequired deve ser booleano"
print("PASS: /api/system/status sem sessão (operational, authenticated=False, sem segredos)")
PY

code="$(curl -sS --connect-timeout 3 --max-time 10 -o "${TMP_DIR}/sess_unauth.json" -w "%{http_code}" "${API_URL}/api/auth/session")"
expect_status "GET /api/auth/session (sem sessão)" "200" "${code}"
python3 - "${TMP_DIR}/sess_unauth.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("authenticated") is False, "Sessão anónima deve devolver authenticated=False"
print("PASS: /api/auth/session sem sessão (authenticated=False)")
PY

# 6. Conectores sem sessão -> 401 e CSRF sem cabeçalho/Origin -> 403
code="$(curl -sS --connect-timeout 3 --max-time 10 -o /dev/null -w "%{http_code}" "${API_URL}/api/connectors/status")"
expect_status "GET /api/connectors/status sem sessão" "401" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-UNAUTH","limit":5}')"
expect_status "POST /api/connectors/consulta_entidade/query sem sessão" "401" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-CSRF","limit":5}')"
expect_status "POST sem Origin/X-Requested-With bloqueado por CSRF" "403" "${code}"

# 7. Perfil auditor -> 403 (sempre executado em modo --isolated)
if [[ -n "${AUDITOR_IDENTIFIER:-}" && -n "${AUDITOR_PASSWORD:-}" ]]; then
  code="$(login_with_env "AUDITOR_IDENTIFIER" "AUDITOR_PASSWORD" "${AUDITOR_COOKIES}")"
  expect_status "Login auditor" "200" "${code}"

  code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${AUDITOR_COOKIES}" -o /dev/null -w "%{http_code}" "${API_URL}/api/connectors/status")"
  expect_status "GET /api/connectors/status com auditor" "403" "${code}"

  code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${AUDITOR_COOKIES}" -o /dev/null -w "%{http_code}" \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: SINSE-Client" \
    -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
    -d '{"query":"REF-AUDITOR","limit":5}')"
  expect_status "POST /api/connectors/consulta_entidade/query com auditor" "403" "${code}"
else
  echo "SKIP: RBAC 403 de auditor (defina AUDITOR_IDENTIFIER e AUDITOR_PASSWORD ou use --isolated)."
fi

# 8. Login analyst/administrator + verificação de sessão autenticada
code="$(login_with_env "ANALYST_IDENTIFIER" "ANALYST_PASSWORD" "${ANALYST_COOKIES}")"
expect_status "Login analyst/administrator" "200" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/sys_auth.json" -w "%{http_code}" "${API_URL}/api/system/status")"
expect_status "GET /api/system/status (autenticado)" "200" "${code}"
python3 - "${TMP_DIR}/sys_auth.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("status") == "operational", f"Estado inesperado: {data.get('status')}"
assert data.get("authenticated") is True, "authenticated deve ser True com sessão válida"
print("PASS: /api/system/status autenticado (operational, authenticated=True)")
PY

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/sess_auth.json" -w "%{http_code}" "${API_URL}/api/auth/session")"
expect_status "GET /api/auth/session (autenticado)" "200" "${code}"
python3 - "${TMP_DIR}/sess_auth.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
assert data.get("authenticated") is True
assert data.get("bootstrapRequired") is False
assert isinstance(data.get("user", {}).get("permissions"), list)
print("PASS: /api/auth/session autenticado (user + session presentes)")
PY

# 9. GET /api/connectors/status e POST /api/connectors/{domain}/query (400/422/200)
# Nota: em modo externo com CLEARANCE_PROVIDER default (UnconfiguredClearanceProvider),
# rotas protegidas falham fechadas com HTTP 403 DENY_INVALID_CLAIMS.
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/conn_status.json" -w "%{http_code}" "${API_URL}/api/connectors/status")"
expect_status "GET /api/connectors/status autenticado" "200" "${code}"
python3 - "${TMP_DIR}/conn_status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
items = data.get("connectors", [])
assert len(items) == 4, f"Esperados 4 domínios, obtidos {len(items)}"
expected = {"consulta_entidade", "registo_fiscal", "registo_automovel", "fontes_abertas"}
allowed_keys = {"domain", "mode", "status", "source_id", "has_secret_ref", "error_code"}
assert {i["domain"] for i in items} == expected, "Conjunto de domínios divergente"
for i in items:
    assert set(i.keys()).issubset(allowed_keys), f"Chaves inesperadas em status: {set(i.keys())}"
    assert isinstance(i["has_secret_ref"], bool), "has_secret_ref deve ser booleano"
print("PASS: Contrato /api/connectors/status (4 domínios, allowlist estrita)")
PY

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/dominio_invalido/query" \
  -d '{"query":"REF-INVALID","limit":5}')"
expect_status "POST domínio inválido" "400" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-LIMIT","limit":99}')"
expect_status "POST limit fora do intervalo" "422" "${code}"

allow_before="$(psql_scalar \
  "SELECT count(*) FROM audit_events WHERE event = 'ACCESS_ALLOWED' AND actor = :'actor' AND detail LIKE :'res_pattern';" \
  -v actor="${ANALYST_IDENTIFIER}" \
  -v res_pattern='%"resource_id":"api:connectors:query"%')"
conn_allow_before="$(psql_scalar \
  "SELECT count(*) FROM audit_events WHERE event = 'ACCESS_ALLOWED' AND actor = :'actor' AND detail LIKE :'res_pattern';" \
  -v actor="${ANALYST_IDENTIFIER}" \
  -v res_pattern='%"resource_id":"connector:consulta_entidade"%')"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/conn_query.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d "{\"query\":\"REF-HOMOLOG-001\",\"limit\":5,\"correlation_id\":\"${CORR_ID}\"}")"
expect_status "POST /api/connectors/consulta_entidade/query válido" "200" "${code}"

python3 - "${TMP_DIR}/conn_query.json" "${CORR_ID}" <<'PY'
import json, sys
from datetime import datetime
env = json.load(open(sys.argv[1], encoding="utf-8"))
expected_keys = {
    "status", "source_id", "contract_version", "fetched_at_utc",
    "correlation_id", "is_synthetic", "payload", "error_code", "latency_ms",
}
assert set(env.keys()) == expected_keys, f"Campos divergentes: {set(env.keys())}"
assert env["contract_version"] == "v1"
assert env["correlation_id"] == sys.argv[2]
parsed = datetime.fromisoformat(env["fetched_at_utc"])
assert parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0
print(f"PASS: Envelope canónico (9 campos, status={env['status']}, correlation_id preservado)")
PY

# 10. Persistência CONNECTOR_QUERY + deduplicação ACCESS_ALLOWED
conn_audit_count="$(psql_scalar \
  "SELECT count(*) FROM audit_events WHERE event = 'CONNECTOR_QUERY' AND detail LIKE :'corr_pattern';" \
  -v corr_pattern="%${CORR_ID}%")"
if [[ "${conn_audit_count}" -lt 1 ]]; then
  echo "FAIL: CONNECTOR_QUERY não persistido em audit_events para ${CORR_ID}" >&2
  exit 1
fi
echo "PASS: Persistência CONNECTOR_QUERY confirmada (count=${conn_audit_count})"

allow_after="$(psql_scalar \
  "SELECT count(*) FROM audit_events WHERE event = 'ACCESS_ALLOWED' AND actor = :'actor' AND detail LIKE :'res_pattern';" \
  -v actor="${ANALYST_IDENTIFIER}" \
  -v res_pattern='%"resource_id":"api:connectors:query"%')"
conn_allow_after="$(psql_scalar \
  "SELECT count(*) FROM audit_events WHERE event = 'ACCESS_ALLOWED' AND actor = :'actor' AND detail LIKE :'res_pattern';" \
  -v actor="${ANALYST_IDENTIFIER}" \
  -v res_pattern='%"resource_id":"connector:consulta_entidade"%')"

route_delta=$(( allow_after - allow_before ))
conn_delta=$(( conn_allow_after - conn_allow_before ))
if [[ "${route_delta}" -ne 1 || "${conn_delta}" -ne 0 ]]; then
  echo "FAIL: Deduplicação ACCESS_ALLOWED falhou (route_delta=${route_delta}, connector_delta=${conn_delta})" >&2
  exit 1
fi
echo "PASS: Deduplicação ACCESS_ALLOWED confirmada (route_delta=1, connector_delta=0)"

# 11. Mutações protegidas (POST -> PATCH -> DELETE -> PUT arquivado 400) + auditoria
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/meta_create.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/metadata" \
  -d "{\"recordKey\":\"${RECORD_KEY}\",\"entityType\":\"processo\",\"entityRef\":\"ENT-HOMOLOG\",\"provenance\":\"homolog-staging\",\"sourceRef\":\"probe-001\",\"tags\":[\"sintetico\"],\"attributes\":{\"canal\":\"homolog\"}}")"
expect_status "POST /api/metadata (criação sintética)" "201" "${code}"

RECORD_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["data"]["id"])' "${TMP_DIR}/meta_create.json")"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/meta_patch.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X PATCH "${API_URL}/api/metadata/${RECORD_ID}" \
  -d '{"provenance":"homolog-staging-v2","tags":["sintetico","revisto"]}')"
expect_status "PATCH /api/metadata/{id} (v2)" "200" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/meta_delete.json" -w "%{http_code}" \
  -H "X-Requested-With: SINSE-Client" \
  -X DELETE "${API_URL}/api/metadata/${RECORD_ID}")"
expect_status "DELETE /api/metadata/{id} (arquivo)" "200" "${code}"

code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${ANALYST_COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X PUT "${API_URL}/api/metadata/${RECORD_ID}" \
  -d '{"provenance":"mutacao-pos-arquivo"}')"
expect_status "PUT /api/metadata/{id} arquivado bloqueado" "400" "${code}"

for ev in METADATA_CREATED METADATA_UPDATED METADATA_ARCHIVED; do
  ev_count="$(psql_scalar \
    "SELECT count(*) FROM audit_events WHERE event = :'ev' AND detail LIKE :'key_pattern';" \
    -v ev="${ev}" \
    -v key_pattern="%${RECORD_KEY}%")"
  if [[ "${ev_count}" -lt 1 ]]; then
    echo "FAIL: Evento ${ev} não encontrado em audit_events para ${RECORD_KEY}" >&2
    exit 1
  fi
  echo "PASS: Persistência ${ev} confirmada (count=${ev_count})"
done

echo "PASS: Homologação FastAPI + PostgreSQL concluída (run=${RUN_TAG}, isolated=${ISOLATED_MODE})."
