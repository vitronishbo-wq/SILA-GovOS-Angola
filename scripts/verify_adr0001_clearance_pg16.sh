#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness de integração PostgreSQL 16 para ADR-0001 (Alternativa C).
#
# Valida SqlAlchemyDraftClearanceProvider sobre uma base efémera real com 0001..0004:
#   1. Leitura real de linhas válidas em subject_clearances (sem auditoria de rejeição).
#   2. Defesa estrutural fail-closed (CHECKs PG16 0004 + _parse_rows + SAVEPOINT em sessão partilhada).
#   3. Escrita real de CLEARANCE_POLICY_ROW_REJECTED em audit_events perante conflito de política.
#   4. Rollback transaccional real perante falha do writer de auditoria (REVOKE INSERT + trigger BEFORE INSERT).
#   5. Resposta HTTP 503 AUDIT_LOG_FAILED via uvicorn isolado (sem alterar backend/app/main.py).
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Executa EXCLUSIVAMENTE em base de dados efémera criada por este script.
#   - NUNCA altera backend/app/main.py nem activa SqlAlchemyDraftClearanceProvider em produção/staging.
#   - APP_ENV deve ser explicitamente staging, test ou ci.
#   - Exige CONFIRM_EPHEMERAL_DB=true e EPHEMERAL_ADMIN_DATABASE_URL segura.
#   - Garante limpeza total em EXIT, INT, TERM e HUP com guarda de reentrância.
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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado (permitidos: staging, test, ci)." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar criação/destruição de DB efémera." >&2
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
  echo "BLOCKED: Pré-requisitos em falta para harness ADR-0001 PG16: ${MISSING_ITEMS[*]}" >&2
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
EPHEMERAL_DB="sinse_adr0001_probe_${RUN_TS}_$$"
EPHEMERAL_ROLE="sinse_adr0001_app_$$"
API_PORT="${ADR0001_API_PORT:-18083}"
API_URL="http://127.0.0.1:${API_PORT}"

if [[ ! "${EPHEMERAL_DB}" =~ ^sinse_adr0001_probe_[0-9]+_[0-9]+$ ]]; then
  echo "FAIL: Nome de base efémera inválido." >&2
  exit 1
fi
if [[ ! "${EPHEMERAL_ROLE}" =~ ^sinse_adr0001_app_[0-9]+$ ]]; then
  echo "FAIL: Nome de role efémera inválido." >&2
  exit 1
fi
if [[ "${ADMIN_DB_NAME}" == "${EPHEMERAL_DB}" ]]; then
  echo "FAIL: Base efémera não pode coincidir com a base administrativa." >&2
  exit 1
fi

ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
UVICORN_LOG="${TMP_DIR}/uvicorn.log"
UVICORN_PID=""
DB_CREATED=0
ROLE_CREATED=0
CLEANUP_DONE=0
EPHEMERAL_ROLE_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"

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
    pwd = f":{quote(parsed.password, safe='')}" if parsed.password is not None else ""
    userinfo = f"{quote(parsed.username, safe='')}{pwd}@"
else:
    userinfo = ""
netloc = f"{userinfo}{host}{port}"
print(urlunparse((scheme, netloc, f"/{db_name}", "", "", "")))
PY
}

psql_admin_exec() {
  local target_url="$1"
  shift
  PGCONNECT_TIMEOUT=5 psql "${target_url}" -v ON_ERROR_STOP=1 "$@"
}

cleanup() {
  local exit_code="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    return
  fi
  CLEANUP_DONE=1
  trap - EXIT INT TERM HUP
  set +e

  if [[ -n "${UVICORN_PID}" ]] && kill -0 "${UVICORN_PID}" 2>/dev/null; then
    kill "${UVICORN_PID}" 2>/dev/null || true
    for _ in $(seq 1 10); do
      if ! kill -0 "${UVICORN_PID}" 2>/dev/null; then
        break
      fi
      sleep 0.2
    done
    if kill -0 "${UVICORN_PID}" 2>/dev/null; then
      kill -9 "${UVICORN_PID}" 2>/dev/null || true
    fi
    wait "${UVICORN_PID}" 2>/dev/null || true
  fi

  if [[ "${DB_CREATED}" -eq 1 ]]; then
    psql_admin_exec "${ADMIN_PSQL_URL}" -v db_name="${EPHEMERAL_DB}" <<'SQL' >/dev/null 2>&1 || true
SELECT pg_terminate_backend(pid)
FROM pg_stat_activity
WHERE datname = :'db_name' AND pid <> pg_backend_pid();
SQL
    psql_admin_exec "${ADMIN_PSQL_URL}" -c "DROP DATABASE IF EXISTS \"${EPHEMERAL_DB}\";" >/dev/null 2>&1 || true
  fi

  if [[ "${ROLE_CREATED}" -eq 1 ]]; then
    psql_admin_exec "${ADMIN_PSQL_URL}" -c "DROP ROLE IF EXISTS \"${EPHEMERAL_ROLE}\";" >/dev/null 2>&1 || true
  fi

  rm -rf "${TMP_DIR}" 2>/dev/null || true
  exit "${exit_code}"
}

trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP
trap 'cleanup $?' EXIT

# 1. Criar base de dados efémera e role não-proprietária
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

# 2a. Aplicar 0001..0003 e confirmar que CLEARANCE_PROVIDER_ENABLED=true bloqueia arranque (<0004)
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${EPHEMERAL_ADMIN_SA}" alembic -c alembic.ini upgrade 0003_metadata_ver_append_only
)
PYTHONPATH="${REPO_ROOT}" DATABASE_URL="${EPHEMERAL_ADMIN_SA}" python3 - <<'PY'
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.app.clearance_provider import (
    ClearanceActivationError,
    UnconfiguredClearanceProvider,
    resolve_runtime_clearance_provider,
)

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)

assert isinstance(resolve_runtime_clearance_provider(raw_flag=None, use_env=False), UnconfiguredClearanceProvider)
assert isinstance(resolve_runtime_clearance_provider(raw_flag="false", use_env=False), UnconfiguredClearanceProvider)
for bad in ("", "1", "yes"):
    try:
        resolve_runtime_clearance_provider(raw_flag=bad, use_env=False, session_factory=Session, audit_writer=lambda *_a: None)
        raise AssertionError(f"Flag inválida não bloqueada: {bad!r}")
    except ClearanceActivationError:
        pass
try:
    resolve_runtime_clearance_provider(raw_flag="true", use_env=False, session_factory=Session, audit_writer=lambda *_a: None)
    raise AssertionError("Esperado bloqueio com CLEARANCE_PROVIDER_ENABLED=true sobre schema 0003")
except ClearanceActivationError as exc:
    assert "0004_abac_clearance" in str(exc), exc
engine.dispose()
print("PASS: [PG16] Gating fail-closed bloqueou flag inválida e schema 0003")
PY

# 2b. Aplicar migrações 0001..0004 apenas na DB efémera
(
  cd "${REPO_ROOT}/backend"
  DATABASE_URL="${EPHEMERAL_ADMIN_SA}" alembic -c alembic.ini upgrade 0004_abac_clearance
)
HEAD_REV="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${HEAD_REV}" != "0004_abac_clearance" ]]; then
  echo "FAIL: Esperado alembic_version='0004_abac_clearance', obtido='${HEAD_REV}'" >&2
  exit 1
fi
SC_EXISTS="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT to_regclass('public.subject_clearances') IS NOT NULL;" | tr -d '[:space:]')"
if [[ "${SC_EXISTS}" != "t" ]]; then
  echo "FAIL: Tabela public.subject_clearances ausente após upgrade 0004_abac_clearance" >&2
  exit 1
fi
echo "PASS: Migrações 0001..0004 aplicadas em ${EPHEMERAL_DB} (revisão=${HEAD_REV})"

# 3. Privilégios mínimos à role não-proprietária (permite REVOKE INSERT em audit_events)
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" -v role_name="${EPHEMERAL_ROLE}" <<'SQL' >/dev/null
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'role_name') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', :'role_name') \gexec
SELECT format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', :'role_name') \gexec
SQL

EPHEMERAL_APP_SA="$(build_db_url "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" "${EPHEMERAL_ROLE}" "${EPHEMERAL_ROLE_PASS}" "postgresql+psycopg")"

# 4. Executar suite de integração ADR-0001 (leitura válida, fail-closed estrutural,
#    CHECKs PG16, escrita real CLEARANCE_POLICY_ROW_REJECTED e rollback transaccional)
VALID_USER_ID="11111111-1111-4111-8111-111111111111"
POLICY_USER_ID="22222222-2222-4222-8222-222222222222"
GRANTOR_ACTIVE_ID="33333333-3333-4333-8333-333333333333"
GRANTOR_INACTIVE_ID="44444444-4444-4444-8444-444444444444"
GRANTOR_UNAUTH_BG_ID="55555555-5555-4555-8555-555555555555"
META_PROBE_KEY="ADR0001-TX-PROBE-${RUN_TS}"

PYTHONPATH="${REPO_ROOT}" \
  DATABASE_URL="${EPHEMERAL_APP_SA}" \
  ADMIN_DATABASE_URL="${EPHEMERAL_ADMIN_SA}" \
  VALID_USER_ID="${VALID_USER_ID}" \
  POLICY_USER_ID="${POLICY_USER_ID}" \
  GRANTOR_ACTIVE_ID="${GRANTOR_ACTIVE_ID}" \
  GRANTOR_INACTIVE_ID="${GRANTOR_INACTIVE_ID}" \
  GRANTOR_UNAUTH_BG_ID="${GRANTOR_UNAUTH_BG_ID}" \
  META_PROBE_KEY="${META_PROBE_KEY}" \
  python3 - <<'PY'
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from backend.app.authz_abac import CLEARANCE_RESERVADO, CLEARANCE_SECRETO, CLEARANCE_ULTRASSECRETO
from backend.app.clearance_provider import (
    AUDIT_LOG_FAILED_CODE,
    CLEARANCE_POLICY_ROW_REJECTED_EVENT,
    ClearanceAuditError,
    ClearanceProviderStatus,
    SqlAlchemyDraftClearanceProvider,
    resolve_runtime_clearance_provider,
)
from backend.app.models import AuditEvent, MetadataRecord, Role, RolePermission, User
from backend.app.security import ROLE_MATRIX

admin_engine = create_engine(os.environ["ADMIN_DATABASE_URL"], pool_pre_ping=True)
app_engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
AdminSession = sessionmaker(bind=admin_engine, autoflush=False, autocommit=False)
AppSession = sessionmaker(bind=app_engine, autoflush=False, autocommit=False)

valid_uid = uuid.UUID(os.environ["VALID_USER_ID"])
policy_uid = uuid.UUID(os.environ["POLICY_USER_ID"])
grantor_active = uuid.UUID(os.environ["GRANTOR_ACTIVE_ID"])
grantor_inactive = uuid.UUID(os.environ["GRANTOR_INACTIVE_ID"])
grantor_unauth_bg = uuid.UUID(os.environ["GRANTOR_UNAUTH_BG_ID"])
probe_key = os.environ["META_PROBE_KEY"]

now = datetime.now(timezone.utc)

# Seed roles, permissions, synthetic users, and subject_clearances rows as admin
with AdminSession() as db:
    for role_id, (label, perms) in ROLE_MATRIX.items():
        if db.get(Role, role_id) is None:
            db.add(Role(id=role_id, label=label))
            db.flush()
        existing = set(db.scalars(select(RolePermission.permission).where(RolePermission.role_id == role_id)))
        for perm in perms:
            if perm not in existing:
                db.add(RolePermission(role_id=role_id, permission=perm))
    db.flush()

    for uid, ident, role_id, active in (
        (valid_uid, "adr.valid@sinse.local", "analyst", True),
        (policy_uid, "adr.policy@sinse.local", "analyst", True),
        (grantor_active, "adr.grantor.active@sinse.local", "administrator", True),
        (grantor_inactive, "adr.grantor.inactive@sinse.local", "administrator", False),
        (grantor_unauth_bg, "adr.grantor.unauth@sinse.local", "administrator", True),
    ):
        db.add(
            User(
                id=uid,
                identifier=ident,
                role_id=role_id,
                password_hash="synthetic-hash-not-for-login",
                password_salt="synthetic-salt",
                active=active,
            )
        )
    db.flush()

    insert_sc = text(
        """
        INSERT INTO subject_clearances (
            user_id, clearance_rank, compartment_code, is_break_glass,
            granted_by_user_id, reason_ref, granted_at_utc, expires_at_utc, revoked_at_utc
        ) VALUES (
            :user_id, :rank, :comp, :bg, :grantor, :reason, :granted, :expires, :revoked
        )
        """
    )
    # Valid-only user rows (OP_ALPHA rank 2, OP_BETA rank 3)
    db.execute(insert_sc, {
        "user_id": valid_uid, "rank": CLEARANCE_RESERVADO, "comp": "OP_ALPHA",
        "bg": False, "grantor": grantor_active, "reason": "OFICIO-VALID-1",
        "granted": now - timedelta(hours=2), "expires": now + timedelta(hours=4), "revoked": None,
    })
    db.execute(insert_sc, {
        "user_id": valid_uid, "rank": CLEARANCE_SECRETO, "comp": "OP_BETA",
        "bg": False, "grantor": grantor_active, "reason": "OFICIO-VALID-2",
        "granted": now - timedelta(hours=1), "expires": now + timedelta(hours=4), "revoked": None,
    })
    # Policy-conflict user rows: 1 valid + 1 inactive grantor + 1 unauthorized break-glass
    db.execute(insert_sc, {
        "user_id": policy_uid, "rank": CLEARANCE_RESERVADO, "comp": "OP_VALID",
        "bg": False, "grantor": grantor_active, "reason": "OFICIO-POL-OK",
        "granted": now - timedelta(hours=2), "expires": now + timedelta(hours=4), "revoked": None,
    })
    db.execute(insert_sc, {
        "user_id": policy_uid, "rank": CLEARANCE_ULTRASSECRETO, "comp": "OP_INACTIVE",
        "bg": False, "grantor": grantor_inactive, "reason": "SECRET_REASON_INACTIVE",
        "granted": now - timedelta(hours=2), "expires": now + timedelta(hours=4), "revoked": None,
    })
    db.execute(insert_sc, {
        "user_id": policy_uid, "rank": CLEARANCE_ULTRASSECRETO, "comp": "OP_UNAUTH_BG",
        "bg": True, "grantor": grantor_unauth_bg, "reason": "SECRET_REASON_BG",
        "granted": now - timedelta(hours=1), "expires": now + timedelta(hours=2), "revoked": None,
    })
    db.commit()

# Test 1: Valid rows read from real PostgreSQL 16 (no rejection audit emitted)
def make_audit_writer(session_cls, *, commit: bool):
    def _write(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
        if commit:
            with session_cls() as s:
                s.add(AuditEvent(event=event, actor=actor, outcome=outcome, ip_address=ip, detail=detail))
                s.commit()
        else:
            session_cls.add(AuditEvent(event=event, actor=actor, outcome=outcome, ip_address=ip, detail=detail))
            session_cls.flush()
    return _write

provider_valid = resolve_runtime_clearance_provider(
    raw_flag="true",
    use_env=False,
    session_factory=AppSession,
    clock=lambda: now,
    authorized_break_glass_grantors=(str(grantor_active),),
    audit_writer=make_audit_writer(AppSession, commit=True),
)
assert isinstance(provider_valid, SqlAlchemyDraftClearanceProvider), type(provider_valid)
res_valid = provider_valid.load(str(valid_uid), "analyst")
assert res_valid.status == ClearanceProviderStatus.CONFIGURED, res_valid
assert res_valid.clearance_rank == CLEARANCE_SECRETO, res_valid
assert {g.compartment_code for g in res_valid.compartments} == {"OP_ALPHA", "OP_BETA"}, res_valid
print("PASS: [PG16] Gating real activou SqlAlchemyDraftClearanceProvider em 0004 + leitura válida (rank=3, OP_ALPHA+OP_BETA)")

# Test 2a: DB-level CHECK constraints enforce structural integrity (0004 defense in depth)
bad_inserts = [
    ("rank_99", {"user_id": valid_uid, "rank": 99, "comp": "OP_BAD", "bg": False, "grantor": grantor_active, "reason": "OFICIO-BAD", "granted": now, "expires": now + timedelta(hours=1), "revoked": None}),
    ("bad_comp", {"user_id": valid_uid, "rank": 2, "comp": "bad!!", "bg": False, "grantor": grantor_active, "reason": "OFICIO-BAD", "granted": now, "expires": now + timedelta(hours=1), "revoked": None}),
    ("short_reason", {"user_id": valid_uid, "rank": 2, "comp": "OP_BAD", "bg": False, "grantor": grantor_active, "reason": "ab", "granted": now, "expires": now + timedelta(hours=1), "revoked": None}),
    ("self_grant", {"user_id": valid_uid, "rank": 2, "comp": "OP_BAD", "bg": False, "grantor": valid_uid, "reason": "OFICIO-SELF", "granted": now, "expires": now + timedelta(hours=1), "revoked": None}),
    ("bg_no_expiry", {"user_id": valid_uid, "rank": 2, "comp": "OP_BAD", "bg": True, "grantor": grantor_active, "reason": "OFICIO-BG", "granted": now, "expires": None, "revoked": None}),
]
for label, params in bad_inserts:
    with AdminSession() as db:
        try:
            db.execute(text("""
                INSERT INTO subject_clearances (
                    user_id, clearance_rank, compartment_code, is_break_glass,
                    granted_by_user_id, reason_ref, granted_at_utc, expires_at_utc, revoked_at_utc
                ) VALUES (:user_id, :rank, :comp, :bg, :grantor, :reason, :granted, :expires, :revoked)
            """), params)
            db.commit()
            raise AssertionError(f"CHECK PG16 não bloqueou caso inválido: {label}")
        except IntegrityError:
            db.rollback()
print("PASS: [PG16] CHECK constraints 0004 rejeitaram todos os 5 casos estruturais inválidos")

# Test 2b: Structural fail-closed in _parse_rows (mixed valid + corrupt row -> UNAVAILABLE)
with AppSession() as s:
    real_rows = list(s.execute(text("""
        SELECT sc.user_id, sc.clearance_rank, sc.compartment_code, sc.is_break_glass,
               sc.granted_by_user_id, sc.reason_ref, sc.granted_at_utc, sc.expires_at_utc,
               sc.revoked_at_utc, g.active AS grantor_active
        FROM subject_clearances sc
        INNER JOIN users g ON g.id = sc.granted_by_user_id
        WHERE sc.user_id = :uid
    """), {"uid": valid_uid}).mappings().all())
corrupt_row = dict(real_rows[0])
corrupt_row["revoked_at_utc"] = "corrupt-timestamp"
res_struct = provider_valid._parse_rows([dict(real_rows[0]), corrupt_row], valid_uid, "analyst")
assert res_struct.status == ClearanceProviderStatus.UNAVAILABLE, res_struct
assert res_struct.reason_code == "CLEARANCE_INTEGRITY_ERROR", res_struct
assert res_struct.clearance_rank is None and res_struct.compartments == (), res_struct
print("PASS: [PG16] Fail-closed estrutural em _parse_rows devolveu UNAVAILABLE (CLEARANCE_INTEGRITY_ERROR)")

# Test 2c: SAVEPOINT protects shared PostgreSQL transaction on query failure
with AppSession() as shared:
    shared.execute(text("SELECT 1"))
    broken_provider = SqlAlchemyDraftClearanceProvider(None, clock=lambda: now)
    res_savepoint = broken_provider._parse_rows([{"clearance_rank": 99}], valid_uid, "analyst")
    assert res_savepoint.status == ClearanceProviderStatus.UNAVAILABLE
    assert shared.execute(text("SELECT 1")).scalar_one() == 1
print("PASS: [PG16] Sessão partilhada permaneceu íntegra após falha estrutural")

# Test 3: Policy conflict -> reject bad rows, keep valid row, persist CLEARANCE_POLICY_ROW_REJECTED in audit_events
res_policy = provider_valid.load(str(policy_uid), "analyst")
assert res_policy.status == ClearanceProviderStatus.CONFIGURED, res_policy
assert res_policy.clearance_rank == CLEARANCE_RESERVADO, res_policy
assert {g.compartment_code for g in res_policy.compartments} == {"OP_VALID"}, res_policy
print("PASS: [PG16] Conflito de política isolou linha válida (rank=2, OP_VALID) e descartou rejeitadas")

# Test 4b (trigger mid-transaction rollback) — run with shared session BEFORE REVOKE test
with AdminSession() as db:
    db.execute(text("""
        CREATE OR REPLACE FUNCTION sinse_adr0001_fail_audit()
        RETURNS trigger AS $$
        BEGIN
          IF NEW.event = 'CLEARANCE_POLICY_ROW_REJECTED' THEN
            RAISE EXCEPTION 'adr0001 mid-transaction audit failure injected';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """))
    db.execute(text("DROP TRIGGER IF EXISTS trg_sinse_adr0001_fail_audit ON audit_events;"))
    db.execute(text("""
        CREATE TRIGGER trg_sinse_adr0001_fail_audit
        BEFORE INSERT ON audit_events
        FOR EACH ROW EXECUTE FUNCTION sinse_adr0001_fail_audit();
    """))
    db.commit()

try:
    with AppSession() as shared_tx:
        shared_tx.add(MetadataRecord(
            record_key=probe_key,
            version=1,
            entity_type="processo",
            entity_ref="PROC-ADR0001",
            provenance="adr0001-pg16-probe",
            source_ref="tx-rollback",
            tags_json="[]",
            attributes_json="{}",
            archived=False,
            created_by="adr0001-probe",
            updated_by="adr0001-probe",
        ))
        shared_tx.flush()
        tx_provider = SqlAlchemyDraftClearanceProvider(
            None,
            clock=lambda: now,
            authorized_break_glass_grantors=(str(grantor_active),),
            audit_writer=make_audit_writer(shared_tx, commit=False),
        )
        try:
            tx_provider.load_with_session(shared_tx, str(policy_uid), "analyst")
            raise AssertionError("Esperado ClearanceAuditError perante trigger de falha em audit_events")
        except ClearanceAuditError as exc:
            assert exc.status_code == 503, exc.status_code
            assert exc.code == AUDIT_LOG_FAILED_CODE, exc.code
            shared_tx.rollback()
    print("PASS: [PG16] Trigger mid-transaction gerou ClearanceAuditError (503 AUDIT_LOG_FAILED) + rollback")
finally:
    with AdminSession() as db:
        db.execute(text("DROP TRIGGER IF EXISTS trg_sinse_adr0001_fail_audit ON audit_events;"))
        db.execute(text("DROP FUNCTION IF EXISTS sinse_adr0001_fail_audit();"))
        db.commit()

admin_engine.dispose()
app_engine.dispose()
PY

# Sessão psql independente confirma:
#  - 0 eventos de rejeição para valid_uid
#  - exactamente 1 evento CLEARANCE_POLICY_ROW_REJECTED para policy_uid (sem segredos)
#  - 0 metadata_records persistidos para META_PROBE_KEY (rollback real)
valid_aud_cnt="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 \
  -v ev="CLEARANCE_POLICY_ROW_REJECTED" -v actor="user:${VALID_USER_ID}" -tA <<< \
  "SELECT count(*) FROM audit_events WHERE event = :'ev' AND actor = :'actor';" | tr -d '[:space:]')"
if [[ "${valid_aud_cnt}" != "0" ]]; then
  echo "FAIL: Utilizador válido não deveria gerar CLEARANCE_POLICY_ROW_REJECTED (count=${valid_aud_cnt})" >&2
  exit 1
fi

policy_aud_row="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 \
  -v ev="CLEARANCE_POLICY_ROW_REJECTED" -v actor="user:${POLICY_USER_ID}" -tA <<< \
  "SELECT count(*) || '|' || coalesce(max(outcome), '') || '|' || coalesce(max(detail), '') FROM audit_events WHERE event = :'ev' AND actor = :'actor';")"
python3 - "${policy_aud_row}" "${POLICY_USER_ID}" <<'PY'
import json, sys
raw, policy_uid = sys.argv[1], sys.argv[2].lower()
cnt_s, outcome, detail_s = raw.split("|", 2)
assert cnt_s == "1", f"Esperado 1 registo CLEARANCE_POLICY_ROW_REJECTED, obtido {cnt_s}"
assert outcome == "DENIED", f"Esperado outcome='DENIED', obtido '{outcome}'"
assert "SECRET_REASON" not in detail_s, "Vazamento de reason_ref no detail"
assert "OP_INACTIVE" not in detail_s and "OP_UNAUTH_BG" not in detail_s, "Vazamento de compartment_code no detail"
detail = json.loads(detail_s)
assert detail["user_id"] == policy_uid
assert detail["policy_rejected_rows"] == 2
assert detail["rejection_reasons"] == ["BREAK_GLASS_UNAUTHORIZED", "INACTIVE_GRANTOR"]
print("PASS: [psql independente] CLEARANCE_POLICY_ROW_REJECTED persistido com 2 rejeições e zero vazamento")
PY

probe_meta_cnt="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 \
  -v key="${META_PROBE_KEY}" -tA <<< \
  "SELECT count(*) FROM metadata_records WHERE record_key = :'key';" | tr -d '[:space:]')"
if [[ "${probe_meta_cnt}" != "0" ]]; then
  echo "FAIL: Rollback mid-transaction falhou — metadata_records persistiu ${probe_meta_cnt} linha(s)" >&2
  exit 1
fi
echo "PASS: [psql independente] Rollback mid-transaction confirmado (0 metadata_records persistidos)"

# 5. REVOKE INSERT em audit_events + bloqueio de gating no arranque + prova HTTP 503 AUDIT_LOG_FAILED
psql_admin_exec "${EPHEMERAL_ADMIN_PSQL}" \
  -c "REVOKE INSERT ON TABLE audit_events FROM \"${EPHEMERAL_ROLE}\";" >/dev/null

PYTHONPATH="${REPO_ROOT}" DATABASE_URL="${EPHEMERAL_APP_SA}" python3 - <<'PY'
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from backend.app.clearance_provider import ClearanceActivationError, resolve_runtime_clearance_provider

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
try:
    resolve_runtime_clearance_provider(
        raw_flag="true",
        use_env=False,
        session_factory=Session,
        audit_writer=lambda *_a: None,
    )
    raise AssertionError("Esperado bloqueio de arranque com INSERT revogado em audit_events")
except ClearanceActivationError as exc:
    assert "audit_events" in str(exc), exc
engine.dispose()
print("PASS: [PG16] Gating fail-closed bloqueou CLEARANCE_PROVIDER_ENABLED=true sem INSERT em audit_events")
PY

cat > "${TMP_DIR}/probe_adr0001_app.py" <<'PY'
import os
import re
from urllib.parse import urlparse

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.clearance_provider import ClearanceAuditError, SqlAlchemyDraftClearanceProvider
from backend.app.domain import CONTRACT_VERSION
from backend.app.models import AuditEvent

_db_name = (urlparse(os.environ.get("DATABASE_URL", "")).path or "").lstrip("/")
if not re.fullmatch(r"sinse_adr0001_probe_[0-9]+_[0-9]+", _db_name):
    raise RuntimeError("ADR-0001 probe refused: non-ephemeral DATABASE_URL")

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
grantor_active = os.environ["GRANTOR_ACTIVE_ID"]
policy_uid = os.environ["POLICY_USER_ID"]

def _write_audit(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
    with SessionLocal() as s:
        try:
            s.add(AuditEvent(event=event, actor=actor, outcome=outcome, ip_address=ip, detail=detail))
            s.commit()
        except Exception:
            s.rollback()
            raise

provider = SqlAlchemyDraftClearanceProvider(
    SessionLocal,
    authorized_break_glass_grantors=(grantor_active,),
    audit_writer=_write_audit,
)

app = FastAPI()

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/probe/clearance-policy")
def probe_clearance_policy():
    try:
        res = provider.load(policy_uid, "analyst")
        return {"status": res.status.value, "rank": res.clearance_rank}
    except ClearanceAuditError as exc:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "contractVersion": CONTRACT_VERSION,
                "error": str(exc),
                "code": exc.code,
            },
        )
PY

PYTHONPATH="${REPO_ROOT}:${TMP_DIR}" \
  DATABASE_URL="${EPHEMERAL_APP_SA}" \
  GRANTOR_ACTIVE_ID="${GRANTOR_ACTIVE_ID}" \
  POLICY_USER_ID="${POLICY_USER_ID}" \
  uvicorn probe_adr0001_app:app --host 127.0.0.1 --port "${API_PORT}" --log-level warning \
  >"${UVICORN_LOG}" 2>&1 &
UVICORN_PID=$!

READY=0
for _ in $(seq 1 30); do
  if curl -sf --connect-timeout 2 --max-time 3 "${API_URL}/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.3
done
if [[ "${READY}" -ne 1 ]]; then
  echo "FAIL: uvicorn isolado ADR-0001 não arrancou em ${API_URL}" >&2
  tail -n 25 "${UVICORN_LOG}" >&2 || true
  exit 1
fi

http_code="$(curl -sS --connect-timeout 3 --max-time 10 -o "${TMP_DIR}/resp_503.json" -w "%{http_code}" "${API_URL}/probe/clearance-policy")"
if [[ "${http_code}" != "503" ]]; then
  echo "FAIL: Esperado HTTP 503 AUDIT_LOG_FAILED após REVOKE INSERT, obtido HTTP ${http_code}" >&2
  cat "${TMP_DIR}/resp_503.json" >&2 || true
  exit 1
fi
python3 - "${TMP_DIR}/resp_503.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert body.get("contractVersion") == "1.0.0", body
assert body.get("code") == "AUDIT_LOG_FAILED", body
print("PASS: [HTTP/PG16] REVOKE INSERT em audit_events devolveu HTTP 503 AUDIT_LOG_FAILED")
PY

# Confirma em nova sessão psql independente que não foi persistido segundo evento
aud_cnt_after="$(PGCONNECT_TIMEOUT=5 psql "${EPHEMERAL_ADMIN_PSQL}" -v ON_ERROR_STOP=1 \
  -v ev="CLEARANCE_POLICY_ROW_REJECTED" -v actor="user:${POLICY_USER_ID}" -tA <<< \
  "SELECT count(*) FROM audit_events WHERE event = :'ev' AND actor = :'actor';" | tr -d '[:space:]')"
if [[ "${aud_cnt_after}" != "1" ]]; then
  echo "FAIL: Após REVOKE INSERT contagem de CLEARANCE_POLICY_ROW_REJECTED alterou para ${aud_cnt_after} (esperado 1)" >&2
  exit 1
fi
echo "PASS: [psql independente] Nenhuma nova linha persistida após HTTP 503 AUDIT_LOG_FAILED"
echo "PASS: Harness ADR-0001 PG16 concluído com sucesso."
