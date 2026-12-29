#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Prova isolada de rollback PostgreSQL (HTTP 503 AUDIT_LOG_FAILED).
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Executa EXCLUSIVAMENTE em base de dados efémera criada por este script.
#   - NUNCA altera permissões ou triggers numa base partilhada ou operacional.
#   - APP_ENV deve ser explicitamente staging, test ou ci (recusa production/prod/live/vazio/outro).
#   - Exige CONFIRM_EPHEMERAL_DB=true, ALLOW_SYNTHETIC_STAGING_AUTH=true e EPHEMERAL_ADMIN_DATABASE_URL segura.
#   - Garante limpeza total em EXIT, INT, TERM e HUP com guarda de reentrância.
#   - Verifica ausência de linhas persistidas usando uma NOVA sessão psql independente.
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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para prova efémera (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar criação/destruição de DB efémera." >&2
  exit 1
fi

if [[ "${ALLOW_SYNTHETIC_STAGING_AUTH:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina ALLOW_SYNTHETIC_STAGING_AUTH=true para autorizar clearance sintético no wrapper efémero." >&2
  exit 1
fi

MISSING_ITEMS=()
for bin in psql python3 curl alembic uvicorn; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    MISSING_ITEMS+=("bin:${bin}")
  fi
done

if command -v python3 >/dev/null 2>&1; then
  for mod in fastapi sqlalchemy pydantic psycopg alembic uvicorn; do
    if ! python3 -c "import ${mod}" >/dev/null 2>&1; then
      MISSING_ITEMS+=("py:${mod}")
    fi
  done
fi

if [[ "${#MISSING_ITEMS[@]}" -gt 0 ]]; then
  echo "BLOCKED: Pré-requisitos em falta para prova real 503 rollback: ${MISSING_ITEMS[*]}" >&2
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
RUN_TS="$(date -u +%Y%m%d%H%M%S)"
EPHEMERAL_DB="sinse_rollback_probe_${RUN_TS}_$$"
EPHEMERAL_ROLE="sinse_rb_app_$$"
API_PORT="${API_PORT:-18081}"
API_URL="http://127.0.0.1:${API_PORT}"

if [[ ! "${EPHEMERAL_DB}" =~ ^sinse_rollback_probe_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de base efémera inválido." >&2
  exit 1
fi
if [[ ! "${EPHEMERAL_ROLE}" =~ ^sinse_rb_app_[0-9]+$ ]]; then
  echo "FAIL: Nome de role efémera inválido." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${EPHEMERAL_DB}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
COOKIES="${TMP_DIR}/probe.cookies"
UVICORN_LOG="${TMP_DIR}/uvicorn.log"
UVICORN_PID=""
DB_CREATED=0
ROLE_CREATED=0
CLEANUP_DONE=0
EPHEMERAL_ROLE_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
BOOTSTRAP_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
PROBE_ADMIN_PASS="Aa1!$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
PROBE_ADMIN_ID="rb.probe.${RUN_TS}@sinse.local"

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

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  set +e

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

  if [[ "${DB_CREATED}" -eq 1 && "${EPHEMERAL_DB}" =~ ^sinse_rollback_probe_[0-9]+_[0-9]+$ ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -v target_db="${EPHEMERAL_DB}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid) FROM pg_stat_activity
 WHERE datname = :'target_db' AND pid <> pg_backend_pid();
SQL
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP DATABASE IF EXISTS \"${EPHEMERAL_DB}\";" >/dev/null 2>&1 || true
  fi

  if [[ "${ROLE_CREATED}" -eq 1 && "${EPHEMERAL_ROLE}" =~ ^sinse_rb_app_[0-9]+$ ]]; then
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

psql_admin_exec() {
  local target_url="$1"
  shift
  PGCONNECT_TIMEOUT=5 psql "${target_url}" -v ON_ERROR_STOP=1 "$@"
}

# 1. Criar DB efémera + role dedicada não-proprietária
psql_admin_exec "${ADMIN_PSQL_URL}" -c "CREATE DATABASE \"${EPHEMERAL_DB}\";" >/dev/null
DB_CREATED=1

EPHEMERAL_ADMIN_PSQL="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "" "" "postgresql")"
EPHEMERAL_ADMIN_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "" "" "postgresql+psycopg")"

psql_admin_exec "${ADMIN_PSQL_URL}" \
  -v role_name="${EPHEMERAL_ROLE}" \
  -v role_pass="${EPHEMERAL_ROLE_PASS}" <<'SQL' >/dev/null
SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD %L', :'role_name', :'role_pass') \gexec
SQL
ROLE_CREATED=1

CUR_DB="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT current_database();" | tr -d '[:space:]')"
if [[ "${CUR_DB}" != "${EPHEMERAL_DB}" ]]; then
  echo "FAIL: Isolamento violado — current_database()='${CUR_DB}' != '${EPHEMERAL_DB}'" >&2
  exit 1
fi

# 2. Aplicar migrações oficiais até head apenas na DB efémera
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${EPHEMERAL_ADMIN_SA}" alembic -c alembic.ini upgrade head
)
APPLIED_REV="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
echo "PASS: Migrações Alembic aplicadas em ${EPHEMERAL_DB} (revisão=${APPLIED_REV})"

# 2b. Semear roles e permissões oficiais a partir de ROLE_MATRIX (0001 cria tabelas vazias)
PYTHONPATH="${REPO_ROOT}" DATABASE_URL="${EPHEMERAL_ADMIN_SA}" python3 - <<'PY'
import os
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from backend.app.models import Role, RolePermission
from backend.app.security import ROLE_MATRIX

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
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
    db.commit()
engine.dispose()
PY

# 3. Privilégios mínimos à role efémera (sem ownership — permite testar REVOKE INSERT)
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" -v role_name="${EPHEMERAL_ROLE}" <<'SQL' >/dev/null
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'role_name') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'role_name') \gexec
SQL

EPHEMERAL_APP_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "${EPHEMERAL_ROLE}" "${EPHEMERAL_ROLE_PASS}" "postgresql+psycopg")"

# 4. Wrapper efémero isolado (guardas fail-closed + clearance restrito ao utilizador efémero)
cat > "${TMP_DIR}/probe_app.py" <<'PY'
import os
import re
import uuid
from urllib.parse import urlparse

_env = os.environ.get("APP_ENV", "").strip().lower()
if _env not in {"staging", "test", "ci"}:
    raise RuntimeError("Rollback probe refused: invalid APP_ENV")
if os.environ.get("ALLOW_SYNTHETIC_STAGING_AUTH") != "true":
    raise RuntimeError("Rollback probe refused: ALLOW_SYNTHETIC_STAGING_AUTH != true")
_db_name = (urlparse(os.environ.get("DATABASE_URL", "")).path or "").lstrip("/")
if not re.fullmatch(r"sinse_rollback_probe_[0-9]+_[0-9]+", _db_name):
    raise RuntimeError("Rollback probe refused: non-ephemeral DATABASE_URL")

_ALLOWED_IDENTIFIER = os.environ["PROBE_ADMIN_ID"].strip().lower()

from backend.app import main as app_main
from backend.app.clearance_provider import ClearanceLoadResult, ClearanceProviderStatus
from backend.app.models import User


class _EphemeralProbeClearanceProvider:
    def status(self):
        return {
            "provider": "ephemeral-rollback-probe",
            "state": ClearanceProviderStatus.CONFIGURED.value,
            "reason_code": "EPHEMERAL_PROBE_ONLY",
        }

    def load(self, _user_id: str, _role_id: str):
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.UNCONFIGURED,
            reason_code="EPHEMERAL_PROBE_SESSION_REQUIRED",
            clearance_rank=None,
            compartments=(),
            is_technical_admin=None,
        )

    def load_with_session(self, db, user_id: str, role_id: str):
        if db is None:
            return self.load(user_id, role_id)
        try:
            user_pk = uuid.UUID(str(user_id))
        except (ValueError, TypeError):
            return self.load(user_id, role_id)
        user = db.get(User, user_pk)
        if not user or user.identifier.strip().lower() != _ALLOWED_IDENTIFIER:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNCONFIGURED,
                reason_code="EPHEMERAL_PROBE_DENY_UNKNOWN_SUBJECT",
                clearance_rank=None,
                compartments=(),
                is_technical_admin=None,
            )
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            reason_code="EPHEMERAL_PROBE_ONLY",
            clearance_rank=1,
            compartments=(),
            is_technical_admin=(role_id == "administrator"),
        )


app_main.CLEARANCE_PROVIDER = _EphemeralProbeClearanceProvider()
app = app_main.app
PY

PYTHONPATH="${REPO_ROOT}:${TMP_DIR}" \
APP_ENV="${APP_ENV_NORM}" \
ALLOW_SYNTHETIC_STAGING_AUTH="true" \
PROBE_ADMIN_ID="${PROBE_ADMIN_ID}" \
DATABASE_URL="${EPHEMERAL_APP_SA}" \
SINSE_ALLOW_MEMORY_REPO="false" \
SINSE_ENABLE_BOOTSTRAP="true" \
SINSE_BOOTSTRAP_TOKEN="${BOOTSTRAP_TOKEN}" \
uvicorn probe_app:app --host 127.0.0.1 --port "${API_PORT}" --log-level warning >"${UVICORN_LOG}" 2>&1 &
UVICORN_PID=$!

for _ in $(seq 1 40); do
  if curl -sS --connect-timeout 2 --max-time 2 "${API_URL}/api/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

if ! curl -sS --connect-timeout 2 --max-time 2 "${API_URL}/api/health" >/dev/null 2>&1; then
  echo "FAIL: uvicorn efémero não respondeu em ${API_URL}/api/health" >&2
  exit 1
fi
echo "PASS: uvicorn isolado activo em ${API_URL} sobre ${EPHEMERAL_DB}"

# 5. Bootstrap de utilizador efémero + baseline POST /api/metadata -> 201
code="$(python3 - "${PROBE_ADMIN_ID}" "${PROBE_ADMIN_PASS}" "${BOOTSTRAP_TOKEN}" <<'PY' \
  | curl -sS --connect-timeout 3 --max-time 10 -c "${COOKIES}" -o /dev/null -w "%{http_code}" \
      -H "Content-Type: application/json" \
      -H "X-Requested-With: SINSE-Client" \
      -X POST "${API_URL}/api/auth/bootstrap" \
      --data-binary @-
import json, sys
print(json.dumps({
    "identifier": sys.argv[1],
    "password": sys.argv[2],
    "bootstrapToken": sys.argv[3],
}))
PY
)"
if [[ "${code}" != "201" ]]; then
  echo "FAIL: Bootstrap efémero falhou (HTTP ${code})" >&2
  if [[ -f "${UVICORN_LOG}" ]]; then
    echo "--- uvicorn log (últimas 25 linhas) ---" >&2
    tail -n 25 "${UVICORN_LOG}" >&2 || true
  fi
  exit 1
fi

BASELINE_KEY="RB-BASELINE-${RUN_TS}"
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/metadata" \
  -d "{\"recordKey\":\"${BASELINE_KEY}\",\"entityType\":\"processo\",\"entityRef\":\"ENT-BASE\",\"provenance\":\"rb-probe\",\"sourceRef\":\"baseline-1\"}")"
if [[ "${code}" != "201" ]]; then
  echo "FAIL: Baseline POST /api/metadata falhou (esperado 201, obtido ${code})" >&2
  exit 1
fi
echo "PASS: Baseline POST /api/metadata (HTTP 201)"

# Snapshot base de contagens via nova sessão psql independente
base_counts="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc \
  "SELECT (SELECT count(*) FROM metadata_records), (SELECT count(*) FROM metadata_versions), (SELECT count(*) FROM task_jobs);")"
IFS='|' read -r REC_BASE VER_BASE JOBS_BASE <<< "${base_counts// /}"

# 6. Fase A — REVOKE INSERT em audit_events APENAS na DB efémera para a role efémera
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" \
  -c "REVOKE INSERT ON TABLE audit_events FROM \"${EPHEMERAL_ROLE}\";" >/dev/null

PROBE_KEY_A="RB-REVOKE-${RUN_TS}"
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${COOKIES}" -o "${TMP_DIR}/resp_503_a.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/metadata" \
  -d "{\"recordKey\":\"${PROBE_KEY_A}\",\"entityType\":\"processo\",\"entityRef\":\"ENT-RB-A\",\"provenance\":\"rb-probe\",\"sourceRef\":\"revoke-test\"}")"
if [[ "${code}" != "503" ]]; then
  echo "FAIL: Fase A REVOKE — esperado HTTP 503, obtido HTTP ${code}" >&2
  exit 1
fi
python3 - "${TMP_DIR}/resp_503_a.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert body.get("code") == "AUDIT_LOG_FAILED", f"Código inesperado: {body}"
print("PASS: Fase A (REVOKE INSERT) devolveu HTTP 503 AUDIT_LOG_FAILED")
PY

row_a="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -v key="${PROBE_KEY_A}" -v key_like="%${PROBE_KEY_A}%" -tA <<< \
  "SELECT (SELECT count(*) FROM metadata_records), (SELECT count(*) FROM metadata_versions), (SELECT count(*) FROM metadata_records WHERE record_key = :'key'), (SELECT count(*) FROM metadata_versions WHERE snapshot_json LIKE :'key_like'), (SELECT count(*) FROM audit_events WHERE detail LIKE :'key_like');")"
IFS='|' read -r rec_tot_a ver_tot_a rec_a ver_a aud_a <<< "${row_a// /}"
if [[ "${rec_tot_a}" != "${REC_BASE}" || "${ver_tot_a}" != "${VER_BASE}" || "${rec_a}" != "0" || "${ver_a}" != "0" || "${aud_a}" != "0" ]]; then
  echo "FAIL: Fase A — divergência após 503 (rec_tot=${rec_tot_a}/${REC_BASE}, ver_tot=${ver_tot_a}/${VER_BASE}, rec_a=${rec_a}, ver_a=${ver_a}, aud_a=${aud_a})" >&2
  exit 1
fi
echo "PASS: Fase A — sessão psql independente confirmou 0 novas linhas (records=${rec_tot_a}, versions=${ver_tot_a}, probe=0)"

# 7. Fase B — Rollback mid-transaction em POST /api/metadata
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" \
  -c "GRANT INSERT ON TABLE audit_events TO \"${EPHEMERAL_ROLE}\";" >/dev/null
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" <<'SQL' >/dev/null
CREATE OR REPLACE FUNCTION sinse_ephemeral_fail_commit_audit()
RETURNS trigger AS $$
BEGIN
  IF NEW.event IN ('METADATA_CREATED', 'CROSSLINK_EXECUTED') THEN
    RAISE EXCEPTION 'ephemeral audit commit failure injected for %', NEW.event;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
CREATE TRIGGER trg_sinse_ephemeral_fail_audit
BEFORE INSERT ON audit_events
FOR EACH ROW EXECUTE FUNCTION sinse_ephemeral_fail_commit_audit();
SQL

PROBE_KEY_B="RB-COMMIT-${RUN_TS}"
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${COOKIES}" -o "${TMP_DIR}/resp_503_b.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/metadata" \
  -d "{\"recordKey\":\"${PROBE_KEY_B}\",\"entityType\":\"processo\",\"entityRef\":\"ENT-RB-B\",\"provenance\":\"rb-probe\",\"sourceRef\":\"commit-test\"}")"
if [[ "${code}" != "503" ]]; then
  echo "FAIL: Fase B (POST /api/metadata commit rollback) — esperado HTTP 503, obtido HTTP ${code}" >&2
  exit 1
fi
python3 - "${TMP_DIR}/resp_503_b.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert body.get("code") == "AUDIT_LOG_FAILED", f"Código inesperado: {body}"
print("PASS: Fase B (mid-transaction POST /api/metadata) devolveu HTTP 503 AUDIT_LOG_FAILED")
PY

row_b="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -v key="${PROBE_KEY_B}" -v key_like="%${PROBE_KEY_B}%" -tA <<< \
  "SELECT (SELECT count(*) FROM metadata_records), (SELECT count(*) FROM metadata_versions), (SELECT count(*) FROM metadata_records WHERE record_key = :'key'), (SELECT count(*) FROM metadata_versions WHERE snapshot_json LIKE :'key_like'), (SELECT count(*) FROM audit_events WHERE event = 'METADATA_CREATED' AND detail LIKE :'key_like');")"
IFS='|' read -r rec_tot_b ver_tot_b rec_b ver_b aud_b <<< "${row_b// /}"
if [[ "${rec_tot_b}" != "${REC_BASE}" || "${ver_tot_b}" != "${VER_BASE}" || "${rec_b}" != "0" || "${ver_b}" != "0" || "${aud_b}" != "0" ]]; then
  echo "FAIL: Fase B — linhas persistidas após rollback (rec_tot=${rec_tot_b}/${REC_BASE}, ver_tot=${ver_tot_b}/${VER_BASE}, rec_b=${rec_b}, ver_b=${ver_b}, aud_b=${aud_b})" >&2
  exit 1
fi
echo "PASS: Fase B — sessão psql independente confirmou rollback total (records=${rec_tot_b}, versions=${ver_tot_b}, METADATA_CREATED=0)"

# 8. Fase C — Rollback mid-transaction em POST /api/cross-link/query
code="$(curl -sS --connect-timeout 3 --max-time 10 -b "${COOKIES}" -o "${TMP_DIR}/resp_503_c.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/cross-link/query" \
  -d '{"keys":[],"minScore":0.35}')"
if [[ "${code}" != "503" ]]; then
  echo "FAIL: Fase C (POST /api/cross-link/query commit rollback) — esperado HTTP 503, obtido HTTP ${code}" >&2
  exit 1
fi
python3 - "${TMP_DIR}/resp_503_c.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert body.get("code") == "AUDIT_LOG_FAILED", f"Código inesperado: {body}"
print("PASS: Fase C (mid-transaction POST /api/cross-link/query) devolveu HTTP 503 AUDIT_LOG_FAILED")
PY

row_c="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc \
  "SELECT (SELECT count(*) FROM task_jobs), (SELECT count(*) FROM audit_events WHERE event = 'CROSSLINK_EXECUTED');")"
IFS='|' read -r jobs_after cross_aud <<< "${row_c// /}"
if [[ "${jobs_after}" != "${JOBS_BASE}" || "${cross_aud}" != "0" ]]; then
  echo "FAIL: Fase C — task_jobs/audit persistidos após rollback (before=${JOBS_BASE}, after=${jobs_after}, crosslink_audit=${cross_aud})" >&2
  exit 1
fi
echo "PASS: Fase C — sessão psql independente confirmou rollback total (task_jobs=${jobs_after}, CROSSLINK_EXECUTED=0)"
echo "PASS: Prova completa de rollback 503 concluída (limpeza automática da DB efémera em curso)."
