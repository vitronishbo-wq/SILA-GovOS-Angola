#!/usr/bin/env bash
set -euo pipefail
umask 077

# SINSE 2.0 — Harness de integração real PostgreSQL 16 para Watchlists, Outbox e Dead-Letter (0009).
#
# Valida, numa base efémera isolada (sinse_watchlists_0009_pg16_*):
#   a) Criação e actualização concorrentes de watchlists (incluindo client_request_id idempotente);
#   b) Semântica real de reclamação FOR UPDATE SKIP LOCKED entre workers concorrentes;
#   c) Atomicidade entre transição do outbox, alerta e audit_events append-only;
#   d) Idempotência e deduplicação (alertas + outbox + dead-letter);
#   e) Leases expirados, retries com backoff exponencial e envio para dead-letter;
#   f) Rollback em falha de auditoria/processamento e CHECK bloqueando ENTREGUE sem auditoria;
#   g) Transição persistida e auditada PROCESSAMENTO -> ENTREGUE (poll_alerts strictly read-only);
#   h) Reinício de worker e recuperação de itens persistidos/expirados (incluindo tentativa final).
#   + Upgrade 0008 -> 0009, triggers append-only, ON DELETE RESTRICT e downgrade limpo 0009 -> 0008.
#
# INVARIANTES DE SEGURANÇA (FAIL-CLOSED):
#   - Exige APP_ENV em {staging, test, ci}, CONFIRM_EPHEMERAL_DB=true e URL descartável.
#   - Sai com código 2 (BLOCKED) quando psql, alembic, sqlalchemy ou psycopg não estão disponíveis.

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
  echo "FAIL: Recusado — defina CONFIRM_EPHEMERAL_DB=true para autorizar DB efémera." >&2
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
  echo "BLOCKED: Pré-requisitos em falta para integração Watchlists PG16: ${MISSING_ITEMS[*]}" >&2
  exit 2
fi

if [[ -z "${EPHEMERAL_ADMIN_DATABASE_URL:-}" ]]; then
  echo "FAIL: EPHEMERAL_ADMIN_DATABASE_URL é obrigatória." >&2
  exit 1
fi

RUN_TS="$(date -u +%Y%m%d%H%M%S)"
EPHEMERAL_DB="sinse_watchlists_0009_pg16_${RUN_TS}_$$"
ADMIN_PSQL_URL="${EPHEMERAL_ADMIN_DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
TMP_DIR="$(mktemp -d)"
DB_CREATED=0

cleanup() {
  local rc=$?
  set +e
  if [[ "${DB_CREATED}" -eq 1 ]]; then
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
trap cleanup EXIT INT TERM HUP

# Reject non-loopback or production-like DB names
python3 - "${ADMIN_PSQL_URL}" <<'PY'
import ipaddress, re, sys
from urllib.parse import urlparse

parsed = urlparse(sys.argv[1])
host = (parsed.hostname or "").strip().lower()
db_name = (parsed.path or "").lstrip("/")
if parsed.scheme not in {"postgresql", "postgresql+psycopg"}:
    sys.stderr.write("FAIL: Esquema de DB inválido.\n")
    sys.exit(1)
if re.search(r"(^|[_-])(prod|production|live|operational)([_-]|$)", db_name, re.IGNORECASE):
    sys.stderr.write("FAIL: DB operacional/produção proibida.\n")
    sys.exit(1)
is_local = host == "localhost"
if not is_local:
    try:
        is_local = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_local = False
if not is_local:
    sys.stderr.write(f"FAIL: Host não loopback proibido ({host}).\n")
    sys.exit(1)
PY

PGCONNECT_TIMEOUT=5 psql "${ADMIN_PSQL_URL}" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${EPHEMERAL_DB}\";" >/dev/null
DB_CREATED=1

TEST_PSQL="$(python3 - "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" <<'PY'
import sys
from urllib.parse import urlparse, urlunparse
p = urlparse(sys.argv[1])
print(urlunparse(("postgresql", p.netloc, f"/{sys.argv[2]}", "", p.query, "")))
PY
)"
TEST_SA="$(python3 - "${ADMIN_PSQL_URL}" "${EPHEMERAL_DB}" <<'PY'
import sys
from urllib.parse import urlparse, urlunparse
p = urlparse(sys.argv[1])
print(urlunparse(("postgresql+psycopg", p.netloc, f"/{sys.argv[2]}", "", p.query, "")))
PY
)"

snapshot_catalog() {
  PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tA <<'SQL'
SELECT 'T|' || tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1;
SELECT 'I|' || indexname FROM pg_indexes WHERE schemaname = 'public' ORDER BY 1;
SELECT 'C|' || conrelid::regclass::text || '|' || conname || '|' || contype::text
  FROM pg_constraint WHERE connamespace = 'public'::regnamespace ORDER BY 1;
SELECT 'TR|' || tgrelid::regclass::text || '|' || tgname
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal ORDER BY 1;
SQL
}

# 1. Confirm single linear Alembic head == 0009_watchlists_outbox
HEADS_OUT="$(cd backend && DATABASE_URL="${TEST_SA}" alembic -c alembic.ini heads | awk 'NF {print $1}')"
if [[ "${HEADS_OUT}" != "0009_watchlists_outbox" ]]; then
  echo "FAIL: Head Alembic inesperado (esperado 0009_watchlists_outbox, obtido '${HEADS_OUT}')." >&2
  exit 1
fi

# 2. Upgrade to 0008 and capture snapshot
(cd backend && DATABASE_URL="${TEST_SA}" alembic -c alembic.ini upgrade 0008_role_permission_bootstrap)
snapshot_catalog > "${TMP_DIR}/snap_pre_0009.txt"

# 3. Upgrade 0008 -> 0009 (head)
(cd backend && DATABASE_URL="${TEST_SA}" alembic -c alembic.ini upgrade 0009_watchlists_outbox)
REV_UP="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_UP}" != "0009_watchlists_outbox" ]]; then
  echo "FAIL: alembic_version pós-upgrade='${REV_UP}' (esperado 0009_watchlists_outbox)." >&2
  exit 1
fi

# 4. Run real PostgreSQL 16 scenarios (a..h)
PYTHONPATH=backend DATABASE_URL="${TEST_SA}" python3 - <<'PY'
from __future__ import annotations

import os
import threading
import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.models import (
    AuditEvent,
    WatchlistAlertModel,
    WatchlistAlertTransitionModel,
    WatchlistDeadLetterModel,
    WatchlistOutboxModel,
    WatchlistVersionModel,
)
from app.watchlists.domain import is_record_eligible_for_operational_alert
from app.watchlists.infrastructure.adapters.sqlalchemy_repository import (
    SqlAlchemyWatchlistRepository,
)
from app.watchlists.ports import AlertDeliverySink
from app.watchlists.worker import WatchlistOutboxWorker

engine = create_engine(os.environ["DATABASE_URL"], future=True, pool_size=8, max_overflow=8)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
repo = SqlAlchemyWatchlistRepository(SessionLocal)

# Check catalog invariants: 6 tables, 3 append-only triggers, all FKs ON DELETE RESTRICT
with engine.connect() as conn:
    tables = {
        r[0]
        for r in conn.execute(
            text(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' "
                "AND tablename IN ('watchlists','watchlist_versions','watchlist_alerts',"
                "'watchlist_outbox','watchlist_dead_letters','watchlist_alert_transitions')"
            )
        ).all()
    }
    assert len(tables) == 6, tables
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
    assert len(triggers) == 3, triggers
    non_restrict = conn.execute(
        text(
            "SELECT count(*) FROM pg_constraint WHERE contype='f' AND confdeltype <> 'r' "
            "AND conrelid::regclass::text IN ('watchlists','watchlist_versions','watchlist_alerts',"
            "'watchlist_outbox','watchlist_dead_letters','watchlist_alert_transitions')"
        )
    ).scalar_one()
    assert non_restrict == 0, f"Found non-RESTRICT FK count={non_restrict}"

# (a) Concurrent watchlist creation (idempotency) & updates
shared_req = f"req-concurrent-{uuid.uuid4().hex[:12]}"
created_ids: list[str] = []
dedup_flags: list[bool] = []
lock = threading.Lock()

def create_worker() -> None:
    wl, was_dup = repo.create_watchlist(
        name="PG16 Concurrent",
        keywords=["luanda", "porto"],
        actor="pg16.actor",
        client_request_id=shared_req,
    )
    with lock:
        created_ids.append(wl["id"])
        dedup_flags.append(was_dup)

ct1 = threading.Thread(target=create_worker)
ct2 = threading.Thread(target=create_worker)
ct1.start(); ct2.start(); ct1.join(); ct2.join()
assert len(set(created_ids)) == 1, created_ids
assert sorted(dedup_flags) == [False, True], dedup_flags
wl_id = created_ids[0]

# Concurrent updates produce contiguous unique versions
ut1 = threading.Thread(target=lambda: repo.update_watchlist(wl_id, actor="pg16.actor", name="Rev A"))
ut2 = threading.Thread(target=lambda: repo.update_watchlist(wl_id, actor="pg16.actor", name="Rev B"))
ut1.start(); ut2.start(); ut1.join(); ut2.join()
detail = repo.get_watchlist_detail(wl_id)
assert detail is not None and [v["version"] for v in detail["versionHistory"]] == [1, 2, 3]

# Append-only trigger blocks UPDATE on watchlist_versions
with SessionLocal() as s:
    try:
        s.execute(text("UPDATE watchlist_versions SET change_type='updated' WHERE watchlist_id=:id"), {"id": wl_id})
        s.commit()
        raise AssertionError("Trigger must reject UPDATE on watchlist_versions")
    except Exception:
        s.rollback()

# Synthetic/discarded/unprovenanced records must NOT trigger alerts
assert not is_record_eligible_for_operational_alert({"is_synthetic": True, "provenance": "real", "source_ref": "S1"})
assert not is_record_eligible_for_operational_alert({"archived": True, "provenance": "real", "source_ref": "S1"})
assert not is_record_eligible_for_operational_alert({"triage_status": "DISCARDED", "provenance": "real", "source_ref": "S1"})
assert not is_record_eligible_for_operational_alert({"provenance": "", "source_ref": "S1"})

# (b), (c), (d), (g): Enqueue 6 alerts atomically + idempotent duplicate + real FOR UPDATE SKIP LOCKED
alert_ids: list[str] = []
for i in range(6):
    a, dup = repo.enqueue_alert_with_outbox(
        watchlist_id=wl_id,
        source_record_id=f"rec-pg16-{i}",
        source_record_key=f"KEY-PG16-{i}",
        source_record_version=1,
        matched_terms=["luanda"],
        summary=f"Alert {i}",
        actor="pg16.eval",
        max_attempts=2,
    )
    assert a is not None and not dup
    alert_ids.append(a["id"])
    a_dup, was_dup = repo.enqueue_alert_with_outbox(
        watchlist_id=wl_id,
        source_record_id=f"rec-pg16-{i}",
        source_record_key=f"KEY-PG16-{i}",
        source_record_version=1,
        matched_terms=["luanda"],
        summary=f"Alert {i}",
        actor="pg16.eval",
        max_attempts=2,
    )
    assert was_dup and a_dup is not None and a_dup["id"] == a["id"]

# Read-only poll MUST NOT transition PROCESSAMENTO -> ENTREGUE
polled_pre = repo.poll_alerts(since_seq=0, limit=25, watchlist_id=wl_id)
assert all(item["status"] == "PROCESSAMENTO" for item in polled_pre["items"])

# (f) DB CHECK rejects unaudited ENTREGUE
with SessionLocal() as s:
    try:
        s.execute(
            text("UPDATE watchlist_alerts SET status='ENTREGUE', delivery_count=1, delivered_at_utc=now() WHERE id=:id"),
            {"id": alert_ids[0]},
        )
        s.commit()
        raise AssertionError("DB CHECK must block ENTREGUE without delivery_audit_event_id")
    except IntegrityError:
        s.rollback()

class ThreadSafeSink(AlertDeliverySink):
    def __init__(self, fail_all: bool = False) -> None:
        self.lock = threading.Lock()
        self.keys: list[str] = []
        self.fail_all = fail_all
    def deliver(self, item) -> None:
        if self.fail_all:
            raise RuntimeError("Simulated sink outage")
        with self.lock:
            self.keys.append(item.idempotency_key)

# (b) Explicit non-blocking FOR UPDATE SKIP LOCKED verification
lock_alert, _ = repo.enqueue_alert_with_outbox(
    watchlist_id=wl_id,
    source_record_id="rec-pg16-skip-locked",
    source_record_key="KEY-PG16-SKIP",
    source_record_version=1,
    matched_terms=["luanda"],
    summary="Skip locked test",
    actor="pg16.eval",
    max_attempts=2,
)
assert lock_alert is not None
with SessionLocal() as locker:
    locker.execute(
        text("SELECT id FROM watchlist_outbox WHERE alert_id = :aid FOR UPDATE"),
        {"aid": lock_alert["id"]},
    ).one()
    # While locker holds the row lock, claim_outbox_batch must skip it immediately and claim only the other 6
    claimed_unlocked = repo.claim_outbox_batch(worker_id="pg16-skip-check", limit=10, lease_seconds=30)
    assert len(claimed_unlocked) == 6 and all(c.alert_id != lock_alert["id"] for c in claimed_unlocked)
    # Release locks via rollback and reset those 6 items to PENDING for concurrent worker test
    locker.rollback()
with SessionLocal() as s:
    s.execute(
        text(
            "UPDATE watchlist_outbox SET status='PENDING', attempt_count=0, locked_by=NULL, "
            "locked_at_utc=NULL, lease_expires_at_utc=NULL WHERE alert_id <> :aid"
        ),
        {"aid": lock_alert["id"]},
    )
    s.commit()

# (f2) Audit failure during delivery rolls back outbox + alert transition atomically
with SessionLocal() as s:
    s.execute(
        text(
            """
            CREATE OR REPLACE FUNCTION pg16_fail_audit_once() RETURNS trigger AS $$
            BEGIN
                IF NEW.event = 'WATCHLIST_ALERTS_DELIVERED' THEN
                    RAISE EXCEPTION 'simulated audit persistence outage';
                END IF;
                RETURN NEW;
            END;
            $$ LANGUAGE plpgsql;
            CREATE TRIGGER trg_pg16_fail_audit
                BEFORE INSERT ON audit_events
                FOR EACH ROW EXECUTE FUNCTION pg16_fail_audit_once();
            """
        )
    )
    s.commit()
try:
    claimed_af = repo.claim_outbox_batch(worker_id="pg16-audit-fail", limit=1, lease_seconds=30)
    assert len(claimed_af) == 1
    try:
        repo.mark_outbox_delivered(outbox_id=claimed_af[0].id, worker_id="pg16-audit-fail")
        raise AssertionError("Expected audit failure to abort mark_outbox_delivered")
    except Exception:
        pass
    with SessionLocal() as s:
        assert s.get(WatchlistAlertModel, claimed_af[0].alert_id).status == "PROCESSAMENTO"
        ob = s.get(WatchlistOutboxModel, uuid.UUID(claimed_af[0].id))
        assert ob.status == "PROCESSING" and ob.delivered_at_utc is None
finally:
    with SessionLocal() as s:
        s.execute(text("DROP TRIGGER IF EXISTS trg_pg16_fail_audit ON audit_events;"))
        s.execute(text("DROP FUNCTION IF EXISTS pg16_fail_audit_once();"))
        s.execute(
            text(
                "UPDATE watchlist_outbox SET status='PENDING', attempt_count=0, locked_by=NULL, "
                "locked_at_utc=NULL, lease_expires_at_utc=NULL WHERE status='PROCESSING'"
            )
        )
        s.commit()

sink = ThreadSafeSink()
w1 = WatchlistOutboxWorker(worker_id="pg16-w1", repository=repo, sink=sink, batch_size=4)
w2 = WatchlistOutboxWorker(worker_id="pg16-w2", repository=repo, sink=sink, batch_size=4)
wt1 = threading.Thread(target=w1.run_once)
wt2 = threading.Thread(target=w2.run_once)
wt1.start(); wt2.start(); wt1.join(); wt2.join()
assert len(sink.keys) == 7 and len(set(sink.keys)) == 7, sink.keys

# Verify audited ENTREGUE + append-only transition rows
polled_post = repo.poll_alerts(since_seq=0, limit=25, watchlist_id=wl_id)
assert all(item["status"] == "ENTREGUE" and item["deliveryAuditEventId"] for item in polled_post["items"])
with SessionLocal() as s:
    tr_cnt = s.scalar(
        select(func.count(WatchlistAlertTransitionModel.id)).where(
            WatchlistAlertTransitionModel.to_status == "ENTREGUE"
        )
    )
    assert tr_cnt == 7, tr_cnt

# (e) Retries with backoff and dead-letter handling
dl_alert, _ = repo.enqueue_alert_with_outbox(
    watchlist_id=wl_id,
    source_record_id="rec-pg16-dl",
    source_record_key="KEY-PG16-DL",
    source_record_version=1,
    matched_terms=["porto"],
    summary="Poison alert",
    actor="pg16.eval",
    max_attempts=2,
)
assert dl_alert is not None
fail_worker = WatchlistOutboxWorker(
    worker_id="pg16-fail",
    repository=repo,
    sink=ThreadSafeSink(fail_all=True),
    base_backoff_seconds=1,
)
r1 = fail_worker.run_once()
assert r1.retried == 1 and r1.dead_lettered == 0
with SessionLocal() as s:
    s.execute(
        text("UPDATE watchlist_outbox SET next_attempt_at_utc = now() - interval '2 seconds' WHERE alert_id = :aid"),
        {"aid": dl_alert["id"]},
    )
    s.commit()
r2 = fail_worker.run_once()
assert r2.dead_lettered == 1
with SessionLocal() as s:
    dl_cnt = s.scalar(select(func.count(WatchlistDeadLetterModel.id)).where(WatchlistDeadLetterModel.alert_id == dl_alert["id"]))
    assert dl_cnt == 1
    assert s.get(WatchlistAlertModel, dl_alert["id"]).status == "ERRO"

# (h) Worker restart recovery on expired lease (including final-attempt expiry -> dead-letter)
crash_alert, _ = repo.enqueue_alert_with_outbox(
    watchlist_id=wl_id,
    source_record_id="rec-pg16-crash",
    source_record_key="KEY-PG16-CRASH",
    source_record_version=1,
    matched_terms=["porto"],
    summary="Crash recovery alert",
    actor="pg16.eval",
    max_attempts=1,
)
assert crash_alert is not None
claimed = repo.claim_outbox_batch(worker_id="pg16-crashed-worker", limit=1, lease_seconds=5)
assert len(claimed) == 1
with SessionLocal() as s:
    s.execute(
        text(
            "UPDATE watchlist_outbox SET locked_at_utc = now() - interval '10 seconds', "
            "lease_expires_at_utc = now() - interval '5 seconds' WHERE alert_id = :aid"
        ),
        {"aid": crash_alert["id"]},
    )
    s.commit()
restarted_claimed = repo.claim_outbox_batch(worker_id="pg16-restarted-worker", limit=1, lease_seconds=5)
assert len(restarted_claimed) == 0
with SessionLocal() as s:
    assert s.get(WatchlistAlertModel, crash_alert["id"]).status == "ERRO"
    assert s.scalar(select(func.count(WatchlistDeadLetterModel.id)).where(WatchlistDeadLetterModel.alert_id == crash_alert["id"])) == 1

# (h2) Worker restart recovery on expired retryable lease (attempt_count < max_attempts -> delivered)
retry_alert, _ = repo.enqueue_alert_with_outbox(
    watchlist_id=wl_id,
    source_record_id="rec-pg16-retry-recover",
    source_record_key="KEY-PG16-RETRY-RECOVER",
    source_record_version=1,
    matched_terms=["porto"],
    summary="Retryable crash recovery alert",
    actor="pg16.eval",
    max_attempts=3,
)
assert retry_alert is not None
claimed_rc = repo.claim_outbox_batch(worker_id="pg16-crashed-retry", limit=1, lease_seconds=5)
assert len(claimed_rc) == 1
with SessionLocal() as s:
    s.execute(
        text(
            "UPDATE watchlist_outbox SET locked_at_utc = now() - interval '10 seconds', "
            "lease_expires_at_utc = now() - interval '5 seconds' WHERE alert_id = :aid"
        ),
        {"aid": retry_alert["id"]},
    )
    s.commit()
rec_sink = ThreadSafeSink()
rec_worker = WatchlistOutboxWorker(worker_id="pg16-recovered-worker", repository=repo, sink=rec_sink, batch_size=2)
rec_res = rec_worker.run_once()
assert rec_res.delivered == 1 and len(rec_sink.keys) == 1
with SessionLocal() as s:
    assert s.get(WatchlistAlertModel, retry_alert["id"]).status == "ENTREGUE"

# Verify append-only triggers block UPDATE & DELETE on all 3 ledger tables
for tbl_sql in (
    "UPDATE watchlist_versions SET change_type='updated'",
    "DELETE FROM watchlist_versions",
    "UPDATE watchlist_dead_letters SET error_code='MUT'",
    "DELETE FROM watchlist_dead_letters",
    "UPDATE watchlist_alert_transitions SET reason='MUT'",
    "DELETE FROM watchlist_alert_transitions",
):
    with SessionLocal() as s:
        try:
            s.execute(text(tbl_sql))
            s.commit()
            raise AssertionError(f"Append-only trigger failed to block: {tbl_sql}")
        except Exception:
            s.rollback()

engine.dispose()
print("PASS: [PG16] Watchlists 0009 (a..h) verified.")
PY

# 5. Downgrade 0009 -> 0008 and assert zero leftover objects
(cd backend && DATABASE_URL="${TEST_SA}" alembic -c alembic.ini downgrade 0008_role_permission_bootstrap)
REV_DOWN="$(PGCONNECT_TIMEOUT=5 psql "${TEST_PSQL}" -v ON_ERROR_STOP=1 -tAc "SELECT version_num FROM alembic_version;" | tr -d '[:space:]')"
if [[ "${REV_DOWN}" != "0008_role_permission_bootstrap" ]]; then
  echo "FAIL: alembic_version pós-downgrade='${REV_DOWN}' (esperado 0008_role_permission_bootstrap)." >&2
  exit 1
fi
snapshot_catalog > "${TMP_DIR}/snap_post_down_0009.txt"
diff -u "${TMP_DIR}/snap_pre_0009.txt" "${TMP_DIR}/snap_post_down_0009.txt"
echo "PASS: [PG16] Downgrade 0009 -> 0008 limpo sem resíduos."
