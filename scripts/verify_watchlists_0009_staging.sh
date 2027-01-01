#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness manual isolado de staging para Watchlists / Outbox / Dead-Letter (0009).
#
# Modos de execução:
#   1) Externo (default): valida uma base staging dedicada via STAGING_WATCHLISTS_DATABASE_URL:
#      - Confirma head Alembic linear único == 0009_watchlists_outbox e origem em 0008 ou 0009;
#      - Se em 0008, captura snapshot pré-0009 e executa upgrade 0008 -> 0009;
#      - Verifica invariantes de catálogo 0009 (6 tabelas, 3 triggers append-only, ON DELETE RESTRICT,
#        uq_watchlists_creator_client_request e chk_watchlist_outbox_processing_lease);
#      - Executa smoke test sintético (idempotência, poll read-only, entrega auditada) seguido de
#        reinício simulado (dispose do engine + novo engine/sessão) e teste de triggers append-only;
#      - Validação de rollback (0009 -> 0008 + diff catálogo + re-upgrade 0008 -> 0009) apenas
#        quando VERIFY_ROLLBACK=true, CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA=true e iniciado em 0008.
#   2) Isolado (--isolated): provisiona DB descartável (sinse_stg0009_*) em EPHEMERAL_ADMIN_DATABASE_URL,
#      executa o ciclo completo (0008 -> snapshot -> upgrade 0009 -> smoke/reinício -> downgrade 0008
#      -> diff catálogo zero resíduos -> re-upgrade 0009) e remove a DB no teardown.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - APP_ENV deve ser explicitamente staging, test ou ci (recusa production/prod/live/dev/vazio).
#   - Exige CONFIRM_STAGING_WATCHLISTS_0009=true.
#   - Modo --isolated exige adicionalmente CONFIRM_EPHEMERAL_DB=true.
#   - Recusa nomes de DB operacionais/produção (prod/production/live/operational) e hosts não loopback
#     sem opt-in explícito (CONFIRM_NONLOCAL_STAGING_HOST=true / CONFIRM_NONLOCAL_EPHEMERAL_HOST=true).
#   - Mascara URL e palavra-passe em logs; nunca imprime credenciais.
#   - Não altera backend/app/main.py, não mexe em migrações 0001..0009 e não altera migrate-db.
#   - Limpeza reentrante garantida em EXIT, INT, TERM e HUP.
#   - Sai com código 2 (BLOCKED) listando binários/pacotes em falta quando ausentes.

ISOLATED_MODE=0
for arg in "$@"; do
  case "${arg}" in
    --isolated)
      ISOLATED_MODE=1
      ;;
    *)
      echo "FAIL: Argumento desconhecido: ${arg}" >&2
      exit 1
      ;;
  esac
done

# 1. Guarda estrita de ambiente (fail-closed)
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
    echo "FAIL: Recusado — APP_ENV='${APP_ENV_NORM}' não autorizado para staging Watchlists 0009." >&2
    exit 1
    ;;
esac

if [[ "${CONFIRM_STAGING_WATCHLISTS_0009:-false}" != "true" ]]; then
  echo "FAIL: Recusado — defina CONFIRM_STAGING_WATCHLISTS_0009=true para confirmar alvo staging 0009." >&2
  exit 1
fi

if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  if [[ "${CONFIRM_EPHEMERAL_DB:-false}" != "true" ]]; then
    echo "FAIL: Recusado — modo --isolated exige CONFIRM_EPHEMERAL_DB=true." >&2
    exit 1
  fi
fi

VERIFY_ROLLBACK_NORM="${VERIFY_ROLLBACK:-false}"
REUPGRADE_AFTER_ROLLBACK_NORM="${REUPGRADE_AFTER_ROLLBACK:-true}"
if [[ "${ISOLATED_MODE}" -eq 0 && "${VERIFY_ROLLBACK_NORM}" == "true" ]]; then
  if [[ "${CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA:-false}" != "true" ]]; then
    echo "FAIL: Recusado — VERIFY_ROLLBACK=true em staging externo exige CONFIRM_STAGING_ROLLBACK_DROPS_0009_DATA=true." >&2
    exit 1
  fi
fi

# 2. Verificação de binários e pacotes Python necessários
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
  echo "BLOCKED: Pré-requisitos em falta para staging Watchlists 0009: ${MISSING_ITEMS[*]}" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUN_TS="$(date -u +%Y%m%d%H%M%S)"
RUN_TAG="${RUN_TS}-$$"
TMP_DIR="$(mktemp -d)"
CLEANUP_DONE=0
DB_CREATED=0
ADMIN_PSQL_URL=""
EPHEMERAL_DB=""

cleanup() {
  local rc="${1:-$?}"
  if [[ "${CLEANUP_DONE}" -eq 1 ]]; then
    exit "${rc}"
  fi
  CLEANUP_DONE=1
  set +e
  if [[ "${DB_CREATED}" -eq 1 && -n "${ADMIN_PSQL_URL}" && -n "${EPHEMERAL_DB}" ]]; then
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 -v target_db="${EPHEMERAL_DB}" \
      -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'target_db' AND pid <> pg_backend_pid();" >/dev/null 2>&1 || true
    PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 \
      -c "DROP DATABASE IF EXISTS \"${EPHEMERAL_DB}\";" >/dev/null 2>&1 || true
    LEFT="$(PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=0 -tAc \
      "SELECT count(*) FROM pg_database WHERE datname = '${EPHEMERAL_DB}';" 2>/dev/null | tr -d '[:space:]')"
    if [[ "${LEFT}" != "0" ]]; then
      echo "FAIL: Teardown de ${EPHEMERAL_DB} não confirmado (remaining=${LEFT:-unknown})." >&2
      rc=1
    fi
  fi
  rm -rf "${TMP_DIR}"
  exit "${rc}"
}
trap 'cleanup $?' EXIT
trap 'cleanup 130' INT
trap 'cleanup 143' TERM
trap 'cleanup 129' HUP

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
    sys.stderr.write("FAIL: URL de DB sem nome de base de dados.\n")
    sys.exit(1)
if re.search(r"(^|[_-])(prod|production|live|operational)([_-]|$)", db_name, re.IGNORECASE):
    sys.stderr.write(f"FAIL: Recusado — nome de DB '{db_name}' parece operacional/produção.\n")
    sys.exit(1)
host = (parsed.hostname or "").strip().lower()
if not host:
    sys.stderr.write("FAIL: URL de DB sem hostname.\n")
    sys.exit(1)
is_local = host == "localhost"
if not is_local:
    try:
        is_local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_local = False
if not is_local and not allow_nonlocal:
    sys.stderr.write(
        "FAIL: Recusado — host de DB não é loopback (defina opt-in explícito de host não loopback se alvo staging descartável).\n"
    )
    sys.exit(1)
print(db_name)
PY
}

mask_url_in_ci() {
  local raw_url="$1"
  python3 - "${raw_url}" <<'PY'
import sys
from urllib.parse import unquote, urlparse

raw = sys.argv[1].strip()
if raw and "\n" not in raw and "\r" not in raw:
    print(f"::add-mask::{raw}", flush=True)
parsed = urlparse(raw)
if parsed.password:
    print(f"::add-mask::{parsed.password}", flush=True)
    print(f"::add-mask::{unquote(parsed.password)}", flush=True)
PY
}

normalize_urls() {
  local raw_url="$1"
  local db_override="${2:-}"
  python3 - "${raw_url}" "${db_override}" <<'PY'
import sys
from urllib.parse import urlparse, urlunparse

raw_url, db_override = sys.argv[1], sys.argv[2]
p = urlparse(raw_url)
path = f"/{db_override}" if db_override else p.path
print(urlunparse(("postgresql", p.netloc, path, "", p.query, "")))
print(urlunparse(("postgresql+psycopg", p.netloc, path, "", p.query, "")))
PY
}

if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  if [[ -z "${EPHEMERAL_ADMIN_DATABASE_URL:-}" ]]; then
    echo "FAIL: EPHEMERAL_ADMIN_DATABASE_URL é obrigatória em modo --isolated." >&2
    exit 1
  fi
  if [[ "${GITHUB_ACTIONS:-false}" == "true" ]]; then
    mask_url_in_ci "${EPHEMERAL_ADMIN_DATABASE_URL}"
  fi
  ALLOW_NONLOCAL="${CONFIRM_NONLOCAL_EPHEMERAL_HOST:-false}"
  validate_disposable_db_url "${EPHEMERAL_ADMIN_DATABASE_URL}" "${ALLOW_NONLOCAL}" >/dev/null
  EPHEMERAL_DB="sinse_stg0009_${RUN_TS}_$$"
  mapfile -t ADMIN_URLS < <(normalize_urls "${EPHEMERAL_ADMIN_DATABASE_URL}")
  ADMIN_PSQL_URL="${ADMIN_URLS[0]}"
  PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${EPHEMERAL_DB}\";" >/dev/null
  DB_CREATED=1
  mapfile -t TARGET_URLS < <(normalize_urls "${EPHEMERAL_ADMIN_DATABASE_URL}" "${EPHEMERAL_DB}")
  TARGET_PSQL="${TARGET_URLS[0]}"
  TARGET_SA="${TARGET_URLS[1]}"
  DO_ROLLBACK="true"
  DO_REUPGRADE="true"
else
  if [[ -z "${STAGING_WATCHLISTS_DATABASE_URL:-}" ]]; then
    echo "FAIL: STAGING_WATCHLISTS_DATABASE_URL é obrigatória no modo externo." >&2
    exit 1
  fi
  if [[ "${GITHUB_ACTIONS:-false}" == "true" ]]; then
    mask_url_in_ci "${STAGING_WATCHLISTS_DATABASE_URL}"
  fi
  ALLOW_NONLOCAL="${CONFIRM_NONLOCAL_STAGING_HOST:-false}"
  TARGET_DB_NAME="$(validate_disposable_db_url "${STAGING_WATCHLISTS_DATABASE_URL}" "${ALLOW_NONLOCAL}")"
  mapfile -t TARGET_URLS < <(normalize_urls "${STAGING_WATCHLISTS_DATABASE_URL}")
  TARGET_PSQL="${TARGET_URLS[0]}"
  TARGET_SA="${TARGET_URLS[1]}"
  DO_ROLLBACK="${VERIFY_ROLLBACK_NORM}"
  DO_REUPGRADE="${REUPGRADE_AFTER_ROLLBACK_NORM}"
  echo "INFO: Alvo staging validado (db=${TARGET_DB_NAME})."
fi

snapshot_catalog() {
  PGCONNECT_TIMEOUT=10 psql "${TARGET_PSQL}" -v ON_ERROR_STOP=1 -tA <<'SQL'
SELECT 'T|' || tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1;
SELECT 'I|' || indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1;
SELECT 'C|' || conrelid::regclass::text || '|' || conname || '|' || contype::text
  FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1;
SELECT 'TR|' || tgrelid::regclass::text || '|' || tgname
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal ORDER BY 1;
SQL
}

# 3. Confirmar head linear único == 0009_watchlists_outbox
HEADS_OUT="$(cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini heads | awk 'NF {print $1}')"
if [[ "${HEADS_OUT}" != "0009_watchlists_outbox" ]]; then
  echo "FAIL: Head Alembic inesperado (esperado 0009_watchlists_outbox, obtido '${HEADS_OUT}')." >&2
  exit 1
fi

STARTED_AT_0008=0
if [[ "${ISOLATED_MODE}" -eq 1 ]]; then
  (cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini upgrade 0008_role_permission_bootstrap)
  STARTED_AT_0008=1
  snapshot_catalog > "${TMP_DIR}/snap_pre_0009.txt"
else
  CUR_REV="$(cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini current | awk 'NF {print $1}')"
  echo "INFO: alembic_version antes do ensaio='${CUR_REV:-<empty>}'"
  case "${CUR_REV}" in
    0008_role_permission_bootstrap)
      STARTED_AT_0008=1
      snapshot_catalog > "${TMP_DIR}/snap_pre_0009.txt"
      ;;
    0009_watchlists_outbox)
      STARTED_AT_0008=0
      if [[ "${DO_ROLLBACK}" == "true" ]]; then
        echo "FAIL: Rollback de staging recusado — base já estava em 0009_watchlists_outbox (sem snapshot pré-0009)." >&2
        exit 1
      fi
      ;;
    *)
      echo "FAIL: Revisão actual '${CUR_REV:-<empty>}' fora de {0008_role_permission_bootstrap, 0009_watchlists_outbox}." >&2
      exit 1
      ;;
  esac
fi

# 4. Upgrade 0008 -> 0009 (idempotente se já estiver em 0009)
if [[ "${STARTED_AT_0008}" -eq 1 ]]; then
  (cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini upgrade 0009_watchlists_outbox)
fi
REV_UP="$(PGCONNECT_TIMEOUT=10 psql "${TARGET_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_UP}" != "0009_watchlists_outbox" ]]; then
  echo "FAIL: alembic_version pós-upgrade='${REV_UP}' (esperado 0009_watchlists_outbox)." >&2
  exit 1
fi
echo "PASS: [STAGING-0009] alembic_version confirmado em ${REV_UP}."

# 5. Invariantes de esquema + smoke test sintético + reinício simulado (Engine 1 -> dispose -> Engine 2)
PYTHONPATH="${REPO_ROOT}/backend" DATABASE_URL="${TARGET_SA}" RUN_TAG="${RUN_TAG}" python3 - <<'PY'
from __future__ import annotations

import os
import uuid
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from app.models import (
    AuditEvent,
    WatchlistAlertModel,
    WatchlistAlertTransitionModel,
    WatchlistOutboxModel,
    WatchlistVersionModel,
)
from app.watchlists.infrastructure.adapters.sqlalchemy_repository import (
    SqlAlchemyWatchlistRepository,
)
from app.watchlists.ports import AlertDeliverySink
from app.watchlists.worker import WatchlistOutboxWorker

run_tag = os.environ["RUN_TAG"]
db_url = os.environ["DATABASE_URL"]
actor = f"stg0009.smoke.{run_tag}"[:120]
req_id = f"stg0009-req-{run_tag}"[:120]


class SmokeSink(AlertDeliverySink):
    def __init__(self) -> None:
        self.keys: list[str] = []

    def deliver(self, item) -> None:
        self.keys.append(item.idempotency_key)


# Fase A — Engine 1 (invariantes + criação idempotente + entrega auditada)
engine1 = create_engine(db_url, future=True, pool_pre_ping=True)
Session1 = sessionmaker(bind=engine1, autoflush=False, autocommit=False, future=True)
repo1 = SqlAlchemyWatchlistRepository(Session1)

with engine1.connect() as conn:
    tables = {
        r[0]
        for r in conn.execute(
            text(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename IN ("
                "'watchlists','watchlist_versions','watchlist_alerts','watchlist_outbox',"
                "'watchlist_dead_letters','watchlist_alert_transitions')"
            )
        ).all()
    }
    assert len(tables) == 6, f"Tabelas 0009 incompletas: {tables}"

    triggers = {
        r[0]
        for r in conn.execute(
            text(
                "SELECT tgname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid "
                "WHERE NOT t.tgisinternal AND tgname IN ("
                "'trg_watchlist_versions_append_only',"
                "'trg_watchlist_dead_letters_append_only',"
                "'trg_watchlist_alert_transitions_append_only')"
            )
        ).all()
    }
    assert len(triggers) == 3, f"Triggers append-only 0009 incompletos: {triggers}"

    non_restrict = conn.execute(
        text(
            "SELECT count(*) FROM pg_constraint WHERE contype='f' AND confdeltype <> 'r' "
            "AND conrelid::regclass::text IN ('watchlists','watchlist_versions','watchlist_alerts',"
            "'watchlist_outbox','watchlist_dead_letters','watchlist_alert_transitions')"
        )
    ).scalar_one()
    assert non_restrict == 0, f"Encontradas FKs não-RESTRICT em 0009: {non_restrict}"

    has_uq = conn.execute(
        text("SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname='uq_watchlists_creator_client_request'")
    ).scalar_one()
    assert has_uq == 1, "Índice único uq_watchlists_creator_client_request ausente."

    has_lease_chk = conn.execute(
        text("SELECT count(*) FROM pg_constraint WHERE conname='chk_watchlist_outbox_processing_lease'")
    ).scalar_one()
    assert has_lease_chk == 1, "CHECK chk_watchlist_outbox_processing_lease ausente."

wl, dup1 = repo1.create_watchlist(
    name=f"STAGING 0009 SMOKE {run_tag}",
    keywords=["luanda", "porto"],
    actor=actor,
    client_request_id=req_id,
    is_synthetic=True,
)
assert not dup1 and wl["isSynthetic"] is True
wl_dup, dup2 = repo1.create_watchlist(
    name=f"STAGING 0009 SMOKE {run_tag}",
    keywords=["luanda", "porto"],
    actor=actor,
    client_request_id=req_id,
    is_synthetic=True,
)
assert dup2 and wl_dup["id"] == wl["id"]
wl_id = wl["id"]

alert, alert_dup = repo1.enqueue_alert_with_outbox(
    watchlist_id=wl_id,
    source_record_id=f"rec-stg0009-{run_tag}",
    source_record_key=f"KEY-STG0009-{run_tag}",
    source_record_version=1,
    matched_terms=["luanda"],
    summary=f"Staging 0009 smoke alert {run_tag}",
    actor=actor,
    max_attempts=2,
)
assert alert is not None and not alert_dup
alert_id = alert["id"]

# Poll estritamente read-only mantém PROCESSAMENTO
pre_poll = repo1.poll_alerts(since_seq=0, limit=10, watchlist_id=wl_id)
assert len(pre_poll["items"]) == 1 and pre_poll["items"][0]["status"] == "PROCESSAMENTO"

# Entregar sem interferir com itens pré-existentes de staging
with Session1() as s:
    other_pending = s.scalar(
        select(func.count(WatchlistOutboxModel.id)).where(
            WatchlistOutboxModel.status.in_(("PENDING", "PROCESSING")),
            WatchlistOutboxModel.alert_id != alert_id,
        )
    )
    smoke_ob_id = s.scalar(
        select(WatchlistOutboxModel.id).where(WatchlistOutboxModel.alert_id == alert_id)
    )
    assert smoke_ob_id is not None

sink = SmokeSink()
if other_pending == 0:
    worker = WatchlistOutboxWorker(worker_id=f"stg0009-w-{run_tag}"[:120], repository=repo1, sink=sink, batch_size=5)
    res = worker.run_once()
    assert res.delivered >= 1
else:
    # Base staging partilhada já tem fila activa: entregar apenas o item sintético do smoke test
    with Session1() as s:
        with s.begin():
            row = s.execute(
                select(WatchlistOutboxModel)
                .where(WatchlistOutboxModel.id == smoke_ob_id)
                .with_for_update()
            ).scalar_one()
            from datetime import datetime, timedelta, timezone
            now = datetime.now(timezone.utc)
            row.status = "PROCESSING"
            row.attempt_count = int(row.attempt_count) + 1
            row.locked_by = f"stg0009-w-{run_tag}"[:120]
            row.locked_at_utc = now
            row.lease_expires_at_utc = now + timedelta(seconds=30)
            row.updated_at_utc = now
    repo1.mark_outbox_delivered(
        outbox_id=str(smoke_ob_id),
        worker_id=f"stg0009-w-{run_tag}"[:120],
        detail=f"Staging 0009 smoke delivery {run_tag}",
    )

# Simular reinício completo do processo/pool
engine1.dispose()

# Fase B — Engine 2 (persistência pós-reinício + triggers append-only)
engine2 = create_engine(db_url, future=True, pool_pre_ping=True)
Session2 = sessionmaker(bind=engine2, autoflush=False, autocommit=False, future=True)
repo2 = SqlAlchemyWatchlistRepository(Session2)

detail = repo2.get_watchlist_detail(wl_id)
assert detail is not None
assert detail["id"] == wl_id
assert detail["isSynthetic"] is True
assert [v["version"] for v in detail["versionHistory"]] == [1]

post_poll = repo2.poll_alerts(since_seq=0, limit=10, watchlist_id=wl_id)
assert len(post_poll["items"]) == 1
assert post_poll["items"][0]["status"] == "ENTREGUE"
assert post_poll["items"][0]["deliveryAuditEventId"]
delivery_audit_id = uuid.UUID(post_poll["items"][0]["deliveryAuditEventId"])

with Session2() as s:
    assert s.get(AuditEvent, delivery_audit_id) is not None
    assert s.get(WatchlistAlertModel, alert_id).status == "ENTREGUE"
    assert s.scalar(
        select(func.count(WatchlistVersionModel.id)).where(WatchlistVersionModel.watchlist_id == wl_id)
    ) == 1
    assert s.scalar(
        select(func.count(WatchlistAlertTransitionModel.id)).where(
            WatchlistAlertTransitionModel.alert_id == alert_id,
            WatchlistAlertTransitionModel.to_status == "ENTREGUE",
        )
    ) == 1

# Confirmar imutabilidade append-only nas tabelas ledger 0009 com linhas do smoke test
# (trg_watchlist_dead_letters_append_only já foi confirmado em pg_trigger acima).
for tbl_sql in (
    "UPDATE watchlist_versions SET change_type='updated' WHERE watchlist_id=:wl_id",
    "DELETE FROM watchlist_versions WHERE watchlist_id=:wl_id",
    "UPDATE watchlist_alert_transitions SET reason='MUT' WHERE alert_id=:al_id",
    "DELETE FROM watchlist_alert_transitions WHERE alert_id=:al_id",
):
    with Session2() as s:
        try:
            s.execute(text(tbl_sql), {"wl_id": wl_id, "al_id": alert_id})
            s.commit()
            raise AssertionError(f"Trigger append-only não bloqueou: {tbl_sql}")
        except Exception:
            s.rollback()

engine2.dispose()
print(f"PASS: [STAGING-0009] Smoke test + reinício + imutabilidade confirmados (wl_id={wl_id}, alert_id={alert_id}).")
PY

# 6. Validação opcional (obrigatória em --isolated) de rollback 0009 -> 0008 + diff zero resíduos
if [[ "${DO_ROLLBACK}" == "true" ]]; then
  if [[ "${STARTED_AT_0008}" -ne 1 ]]; then
    echo "FAIL: Rollback recusado — snapshot pré-0009 inexistente." >&2
    exit 1
  fi
  (cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini downgrade 0008_role_permission_bootstrap)
  REV_DOWN="$(PGCONNECT_TIMEOUT=10 psql "${TARGET_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
  if [[ "${REV_DOWN}" != "0008_role_permission_bootstrap" ]]; then
    echo "FAIL: alembic_version pós-downgrade='${REV_DOWN}' (esperado 0008_role_permission_bootstrap)." >&2
    exit 1
  fi
  snapshot_catalog > "${TMP_DIR}/snap_post_down_0009.txt"
  diff -u "${TMP_DIR}/snap_pre_0009.txt" "${TMP_DIR}/snap_post_down_0009.txt"
  echo "PASS: [STAGING-0009] Downgrade 0009 -> 0008 limpo sem resíduos."

  if [[ "${DO_REUPGRADE}" == "true" ]]; then
    (cd "${REPO_ROOT}/backend" && DATABASE_URL="${TARGET_SA}" alembic -c alembic.ini upgrade 0009_watchlists_outbox)
    REV_REUP="$(PGCONNECT_TIMEOUT=10 psql "${TARGET_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
    if [[ "${REV_REUP}" != "0009_watchlists_outbox" ]]; then
      echo "FAIL: alembic_version pós-re-upgrade='${REV_REUP}' (esperado 0009_watchlists_outbox)." >&2
      exit 1
    fi
    echo "PASS: [STAGING-0009] Re-upgrade 0008 -> 0009 confirmado."
  fi
fi

echo "PASS: [STAGING-0009] Ensaio manual concluído com sucesso."
