"""Stdlib unit & concurrency tests for watchlists persistence, migration 0009, outbox, and worker.

NOTE: Live PostgreSQL 16 verification (real DDL, triggers, CHECK constraints, and multi-session
FOR UPDATE SKIP LOCKED) lives in scripts/verify_watchlists_pg16.sh.
"""
from __future__ import annotations

import ast
import sys
import threading
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = str(ROOT / "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.watchlists.domain import (  # noqa: E402
    ClaimedOutboxItem,
    WatchlistClearanceError,
    WatchlistDomainError,
    assert_public_clearance_ceiling,
    compute_alert_dedupe_key,
    compute_retry_backoff_seconds,
    is_record_eligible_for_operational_alert,
    record_matches_watchlist,
    reject_pii_keys,
    validate_alert_transition,
)
from app.watchlists.ports import AlertDeliverySink, WatchlistRepository  # noqa: E402
from app.watchlists.worker import WatchlistOutboxWorker, WatchlistWorkerRunner  # noqa: E402

MIG_0009 = ROOT / "backend" / "alembic" / "versions" / "0009_watchlists_outbox_persistence.py"
MODELS_PY = ROOT / "backend" / "app" / "models.py"
SQL_REPO_PY = (
    ROOT
    / "backend"
    / "app"
    / "watchlists"
    / "infrastructure"
    / "adapters"
    / "sqlalchemy_repository.py"
)
DOMAIN_PY = ROOT / "backend" / "app" / "watchlists" / "domain.py"
PORTS_PY = ROOT / "backend" / "app" / "watchlists" / "ports.py"


class _InMemoryReferenceWatchlistRepo(WatchlistRepository):
    """Thread-safe test double faithfully simulating SKIP LOCKED, lease expiry, and audited transitions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.watchlists: dict[str, dict[str, Any]] = {}
        self.versions: list[dict[str, Any]] = []
        self.alerts: dict[str, dict[str, Any]] = {}
        self.outbox: dict[str, dict[str, Any]] = {}
        self.dead_letters: dict[str, dict[str, Any]] = {}
        self.transitions: list[dict[str, Any]] = []
        self.audits: list[dict[str, Any]] = []
        self._seq = 0
        self.clock = datetime(2026, 12, 29, 9, 0, 0, tzinfo=timezone.utc)

    def _audit(self, event: str, actor: str, outcome: str, detail: str) -> str:
        aid = str(uuid.uuid4())
        self.audits.append(
            {"id": aid, "event": event, "actor": actor, "outcome": outcome, "detail": detail}
        )
        return aid

    def advance_clock(self, seconds: int) -> None:
        with self._lock:
            self.clock += timedelta(seconds=seconds)

    def create_watchlist(self, **kwargs: Any) -> tuple[dict[str, Any], bool]:
        with self._lock:
            actor = kwargs["actor"]
            req_id = kwargs.get("client_request_id")
            if req_id:
                for row in self.watchlists.values():
                    if row["createdBy"] == actor and row["clientRequestId"] == req_id:
                        return dict(row), True
            wl_id = f"wl-{uuid.uuid4().hex[:12]}"
            row = {
                "id": wl_id,
                "name": kwargs["name"],
                "scope": kwargs.get("scope", "all"),
                "entityType": kwargs.get("entity_type"),
                "keywords": list(kwargs["keywords"]),
                "severity": kwargs.get("severity", "MEDIUM"),
                "status": "ACTIVO",
                "version": 1,
                "classificationRank": 1,
                "createdBy": actor,
                "clientRequestId": req_id,
            }
            audit_id = self._audit("WATCHLIST_CREATED", actor, "ALLOWED", wl_id)
            self.watchlists[wl_id] = row
            self.versions.append(
                {"watchlistId": wl_id, "version": 1, "changeType": "created", "auditEventId": audit_id}
            )
            return dict(row), False

    def update_watchlist(self, watchlist_id: str, **kwargs: Any) -> dict[str, Any] | None:
        with self._lock:
            row = self.watchlists.get(watchlist_id)
            if not row:
                return None
            row["version"] += 1
            if kwargs.get("name") is not None:
                row["name"] = kwargs["name"]
            audit_id = self._audit("WATCHLIST_UPDATED", kwargs["actor"], "ALLOWED", watchlist_id)
            self.versions.append(
                {
                    "watchlistId": watchlist_id,
                    "version": row["version"],
                    "changeType": "updated",
                    "auditEventId": audit_id,
                }
            )
            return dict(row)

    def set_watchlist_active(self, watchlist_id: str, **kwargs: Any) -> dict[str, Any] | None:
        with self._lock:
            row = self.watchlists.get(watchlist_id)
            if not row:
                return None
            row["status"] = "ACTIVO" if kwargs["active"] else "PAUSADO"
            row["version"] += 1
            audit_id = self._audit("WATCHLIST_TOGGLED", kwargs["actor"], "ALLOWED", watchlist_id)
            self.versions.append(
                {
                    "watchlistId": watchlist_id,
                    "version": row["version"],
                    "changeType": "toggled",
                    "auditEventId": audit_id,
                }
            )
            return dict(row)

    def enqueue_alert_with_outbox(self, **kwargs: Any) -> tuple[dict[str, Any] | None, bool]:
        with self._lock:
            wl = self.watchlists.get(kwargs["watchlist_id"])
            if not wl:
                return None, False
            dedupe_key = compute_alert_dedupe_key(
                watchlist_id=wl["id"],
                watchlist_version=wl["version"],
                source_record_id=kwargs["source_record_id"],
                source_record_version=kwargs["source_record_version"],
            )
            for existing in self.alerts.values():
                if existing["dedupeKey"] == dedupe_key:
                    return dict(existing), True

            self._seq += 1
            audit_id = self._audit("WATCHLIST_ALERT_ENQUEUED", kwargs["actor"], "ALLOWED", dedupe_key)
            alert_id = f"al-{uuid.uuid4().hex[:12]}"
            alert = {
                "id": alert_id,
                "seq": self._seq,
                "dedupeKey": dedupe_key,
                "watchlistId": wl["id"],
                "status": "PROCESSAMENTO",
                "deliveryCount": 0,
                "deliveredAt": None,
                "deliveryAuditEventId": None,
                "acknowledgedAt": None,
                "acknowledgedBy": None,
                "ackAuditEventId": None,
            }
            validate_alert_transition(None, "PROCESSAMENTO", audit_event_id=audit_id)
            self.alerts[alert_id] = alert
            self.transitions.append(
                {"alertId": alert_id, "from": None, "to": "PROCESSAMENTO", "auditEventId": audit_id}
            )
            oid = str(uuid.uuid4())
            self.outbox[oid] = {
                "id": oid,
                "alertId": alert_id,
                "watchlistId": wl["id"],
                "eventType": "WATCHLIST_ALERT_DELIVER",
                "idempotencyKey": f"alert-deliver:{dedupe_key}",
                "payload": {"alertId": alert_id, "seq": self._seq},
                "status": "PENDING",
                "attemptCount": 0,
                "maxAttempts": kwargs.get("max_attempts", 5),
                "nextAttemptAt": self.clock,
                "lockedBy": None,
                "leaseExpiresAt": None,
            }
            return dict(alert), False

    def _dead_letter_locked(self, row: dict[str, Any], worker_id: str, code: str, detail: str) -> None:
        audit_id = self._audit("WATCHLIST_OUTBOX_DEAD_LETTERED", worker_id, "DENIED", code)
        row["status"] = "DEAD_LETTER"
        row["lockedBy"] = None
        row["leaseExpiresAt"] = None
        if row["id"] not in self.dead_letters:
            self.dead_letters[row["id"]] = {
                "outboxId": row["id"],
                "alertId": row["alertId"],
                "finalAttemptCount": row["attemptCount"],
                "errorCode": code,
                "errorDetail": detail,
                "auditEventId": audit_id,
            }
        alert = self.alerts[row["alertId"]]
        if alert["status"] != "ENTREGUE":
            prev = alert["status"]
            validate_alert_transition(prev, "ERRO", audit_event_id=audit_id)
            alert["status"] = "ERRO"
            self.transitions.append(
                {"alertId": alert["id"], "from": prev, "to": "ERRO", "auditEventId": audit_id}
            )

    def claim_outbox_batch(
        self, *, worker_id: str, limit: int = 20, lease_seconds: int = 30
    ) -> list[ClaimedOutboxItem]:
        with self._lock:
            now = self.clock
            lease_exp = now + timedelta(seconds=lease_seconds)
            claimed: list[ClaimedOutboxItem] = []
            for row in self.outbox.values():
                if len(claimed) >= limit:
                    break
                eligible_pending = row["status"] == "PENDING" and row["nextAttemptAt"] <= now
                eligible_expired = row["status"] == "PROCESSING" and row["leaseExpiresAt"] <= now
                if not (eligible_pending or eligible_expired):
                    continue
                if row["attemptCount"] >= row["maxAttempts"]:
                    self._dead_letter_locked(
                        row,
                        worker_id,
                        "LEASE_EXPIRED_MAX_ATTEMPTS",
                        "Lease expired on final attempt.",
                    )
                    continue
                row["status"] = "PROCESSING"
                row["attemptCount"] += 1
                row["lockedBy"] = worker_id
                row["leaseExpiresAt"] = lease_exp
                claimed.append(
                    ClaimedOutboxItem(
                        id=row["id"],
                        alert_id=row["alertId"],
                        watchlist_id=row["watchlistId"],
                        event_type=row["eventType"],
                        idempotency_key=row["idempotencyKey"],
                        payload=dict(row["payload"]),
                        attempt_count=row["attemptCount"],
                        max_attempts=row["maxAttempts"],
                        locked_by=worker_id,
                        lease_expires_at_iso=lease_exp.isoformat(),
                    )
                )
            return claimed

    def mark_outbox_delivered(
        self, *, outbox_id: str, worker_id: str, detail: str = "delivered"
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self.outbox.get(outbox_id)
            if not row or row["status"] != "PROCESSING" or row["lockedBy"] != worker_id:
                return None
            alert = self.alerts[row["alertId"]]
            audit_id = self._audit("WATCHLIST_ALERTS_DELIVERED", worker_id, "ALLOWED", detail)
            if alert["status"] != "ENTREGUE":
                validate_alert_transition(alert["status"], "ENTREGUE", audit_event_id=audit_id)
                self.transitions.append(
                    {
                        "alertId": alert["id"],
                        "from": alert["status"],
                        "to": "ENTREGUE",
                        "auditEventId": audit_id,
                    }
                )
                alert["status"] = "ENTREGUE"
                alert["deliveryCount"] += 1
                alert["deliveredAt"] = self.clock.isoformat()
                alert["deliveryAuditEventId"] = audit_id
            row["status"] = "DELIVERED"
            row["lockedBy"] = None
            row["leaseExpiresAt"] = None
            return dict(alert)

    def mark_outbox_failed_or_dead_letter(
        self,
        *,
        outbox_id: str,
        worker_id: str,
        error_code: str,
        error_detail: str,
        base_backoff_seconds: int = 5,
        max_backoff_seconds: int = 300,
    ) -> str:
        with self._lock:
            row = self.outbox.get(outbox_id)
            if not row or row["status"] != "PROCESSING" or row["lockedBy"] != worker_id:
                return "LEASE_LOST"
            if row["attemptCount"] >= row["maxAttempts"]:
                self._dead_letter_locked(row, worker_id, error_code, error_detail)
                return "DEAD_LETTER"
            delay = compute_retry_backoff_seconds(
                row["attemptCount"],
                base_seconds=base_backoff_seconds,
                max_seconds=max_backoff_seconds,
            )
            row["status"] = "PENDING"
            row["lockedBy"] = None
            row["leaseExpiresAt"] = None
            row["nextAttemptAt"] = self.clock + timedelta(seconds=delay)
            return "RETRIED"

    def poll_alerts(
        self,
        *,
        since_seq: int = 0,
        limit: int = 25,
        status: str | None = None,
        watchlist_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            items = [
                dict(a)
                for a in sorted(self.alerts.values(), key=lambda x: x["seq"])
                if a["seq"] > since_seq
                and (status is None or a["status"] == status)
                and (watchlist_id is None or a["watchlistId"] == watchlist_id)
            ]
            page = items[:limit]
            return {
                "items": page,
                "nextCursor": page[-1]["seq"] if page else since_seq,
                "hasMore": len(items) > limit,
                "total": len(items),
            }

    def acknowledge_alert(
        self, *, alert_id: str, actor: str, note: str | None = None
    ) -> tuple[dict[str, Any] | None, bool]:
        with self._lock:
            alert = self.alerts.get(alert_id)
            if not alert:
                return None, False
            if alert["acknowledgedAt"] is not None:
                return dict(alert), True
            audit_id = self._audit("WATCHLIST_ALERT_ACKNOWLEDGED", actor, "ALLOWED", alert_id)
            alert["acknowledgedAt"] = self.clock.isoformat()
            alert["acknowledgedBy"] = actor
            alert["ackAuditEventId"] = audit_id
            return dict(alert), False


class _ScriptedSink(AlertDeliverySink):
    def __init__(self, fail_times: int = 0) -> None:
        self._lock = threading.Lock()
        self.fail_remaining = fail_times
        self.delivered_keys: list[str] = []

    def deliver(self, item: ClaimedOutboxItem) -> None:
        with self._lock:
            if self.fail_remaining > 0:
                self.fail_remaining -= 1
                raise RuntimeError("Transient downstream timeout")
            self.delivered_keys.append(item.idempotency_key)


class WatchlistsMigrationAndWorkerTests(unittest.TestCase):
    def test_migration_0009_invariants_and_models_parity(self) -> None:
        src = MIG_0009.read_text(encoding="utf-8")
        models_src = MODELS_PY.read_text(encoding="utf-8")
        repo_src = SQL_REPO_PY.read_text(encoding="utf-8")

        for token in (
            'revision = "0009_watchlists_outbox_persistence"',
            'down_revision = "0008_role_permission_bootstrap"',
            "CREATE TABLE IF NOT EXISTS watchlists",
            "CREATE TABLE IF NOT EXISTS watchlist_versions",
            "CREATE TABLE IF NOT EXISTS watchlist_alerts",
            "CREATE TABLE IF NOT EXISTS watchlist_outbox",
            "CREATE TABLE IF NOT EXISTS watchlist_dead_letters",
            "CREATE TABLE IF NOT EXISTS watchlist_alert_transitions",
            "uq_watchlists_creator_client_request",
            "uq_watchlists_id_synthetic",
            "uq_watchlist_versions_wl_version",
            "uq_watchlist_alerts_seq",
            "uq_watchlist_alerts_dedupe_key",
            "uq_watchlist_outbox_idempotency_key",
            "uq_watchlist_outbox_alert_event",
            "uq_watchlist_dead_letters_outbox",
            "ix_watchlist_outbox_claimable",
            "chk_watchlist_alerts_delivered_audited",
            "chk_watchlist_outbox_processing_lease",
            "chk_watchlist_outbox_dead_letter",
            "trg_watchlist_versions_append_only",
            "trg_watchlist_dead_letters_append_only",
            "trg_watchlist_alert_transitions_append_only",
            "ON DELETE RESTRICT",
        ):
            self.assertIn(token, src)

        mig_tree = ast.parse(src, filename=str(MIG_0009))
        sql_literals = [
            node.args[0].value
            for node in ast.walk(mig_tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ]
        self.assertGreaterEqual(len(sql_literals), 18)
        for sql in sql_literals:
            self.assertNotIn("CASCADE", sql.upper())
            self.assertNotIn("TEXT[]", sql.upper())
        self.assertIn("skip_locked=True", repo_src)
        self.assertIn("with_for_update(", repo_src)
        self.assertIn("on_conflict_do_nothing(", repo_src)

        for model_cls in (
            "class WatchlistModel(Base):",
            "class WatchlistVersionModel(Base):",
            "class WatchlistAlertModel(Base):",
            "class WatchlistOutboxModel(Base):",
            "class WatchlistDeadLetterModel(Base):",
            "class WatchlistAlertTransitionModel(Base):",
            "chk_watchlist_alerts_delivered_audited",
            "uq_watchlist_dead_letters_outbox",
            "uq_watchlist_outbox_idempotency_key",
        ):
            self.assertIn(model_cls, models_src)

    def test_domain_and_ports_have_zero_infrastructure_imports(self) -> None:
        forbidden = {"sqlalchemy", "psycopg", "psycopg2", "fastapi", "starlette", "alembic", "httpx"}
        for path in (DOMAIN_PY, PORTS_PY):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root_mod = alias.name.split(".")[0]
                        self.assertNotIn(root_mod, forbidden, f"Forbidden import in {path.name}: {root_mod}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root_mod = node.module.split(".")[0]
                    self.assertNotIn(root_mod, forbidden, f"Forbidden import in {path.name}: {root_mod}")

    def test_domain_rules_fail_closed(self) -> None:
        self.assertEqual(assert_public_clearance_ceiling(classification_rank=1), (1, "PUBLICO"))
        with self.assertRaises(WatchlistClearanceError):
            assert_public_clearance_ceiling(classification_rank=2)
        with self.assertRaises(WatchlistClearanceError):
            assert_public_clearance_ceiling(classification_level="SECRETO")
        with self.assertRaises(WatchlistDomainError):
            reject_pii_keys({"nested": {"bi": "000000000LA000"}})
        with self.assertRaises(WatchlistDomainError):
            validate_alert_transition("PROCESSAMENTO", "ENTREGUE", audit_event_id=None)
        validate_alert_transition("PROCESSAMENTO", "ENTREGUE", audit_event_id=str(uuid.uuid4()))
        self.assertEqual(compute_retry_backoff_seconds(1, base_seconds=5, max_seconds=60), 5)
        self.assertEqual(compute_retry_backoff_seconds(3, base_seconds=5, max_seconds=60), 20)
        self.assertEqual(compute_retry_backoff_seconds(10, base_seconds=5, max_seconds=60), 60)

    def test_poll_never_mutates_and_worker_persists_audited_delivery(self) -> None:
        repo = _InMemoryReferenceWatchlistRepo()
        wl, dedup = repo.create_watchlist(
            name="Monitor Luanda",
            keywords=["luanda"],
            actor="analyst.test",
            client_request_id="req-1",
        )
        self.assertFalse(dedup)
        wl_dup, dedup2 = repo.create_watchlist(
            name="Monitor Luanda",
            keywords=["luanda"],
            actor="analyst.test",
            client_request_id="req-1",
        )
        self.assertTrue(dedup2)
        self.assertEqual(wl["id"], wl_dup["id"])

        alert, a_dedup = repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id="rec-1",
            source_record_key="PROC-001",
            source_record_version=1,
            matched_terms=["luanda"],
            summary="Match em Luanda",
            actor="evaluator",
        )
        self.assertFalse(a_dedup)
        assert alert is not None

        # Duplicate enqueue is idempotent
        alert_dup, a_dedup2 = repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id="rec-1",
            source_record_key="PROC-001",
            source_record_version=1,
            matched_terms=["luanda"],
            summary="Match em Luanda",
            actor="evaluator",
        )
        self.assertTrue(a_dedup2)
        self.assertEqual(alert_dup["id"], alert["id"])
        self.assertEqual(len(repo.outbox), 1)

        # GET poll must NOT transition PROCESSAMENTO -> ENTREGUE
        polled_before = repo.poll_alerts(since_seq=0, limit=10)
        self.assertEqual(polled_before["items"][0]["status"], "PROCESSAMENTO")
        self.assertIsNone(polled_before["items"][0]["deliveryAuditEventId"])

        # Worker executes delivery and commits audited transition
        sink = _ScriptedSink()
        worker = WatchlistOutboxWorker(worker_id="worker-a", repository=repo, sink=sink)
        res = worker.run_once()
        self.assertEqual((res.claimed, res.delivered, res.retried, res.dead_lettered), (1, 1, 0, 0))
        self.assertEqual(len(sink.delivered_keys), 1)

        polled_after = repo.poll_alerts(since_seq=0, limit=10)
        delivered_alert = polled_after["items"][0]
        self.assertEqual(delivered_alert["status"], "ENTREGUE")
        self.assertEqual(delivered_alert["deliveryCount"], 1)
        self.assertIsNotNone(delivered_alert["deliveryAuditEventId"])
        self.assertEqual(
            [(t["from"], t["to"]) for t in repo.transitions],
            [(None, "PROCESSAMENTO"), ("PROCESSAMENTO", "ENTREGUE")],
        )

    def test_concurrent_workers_retries_dead_letter_and_crash_recovery(self) -> None:
        repo = _InMemoryReferenceWatchlistRepo()
        wl, _ = repo.create_watchlist(name="Concorrência", keywords=["porto"], actor="analyst.test")

        # Enqueue 6 alerts
        for idx in range(6):
            repo.enqueue_alert_with_outbox(
                watchlist_id=wl["id"],
                source_record_id=f"rec-{idx}",
                source_record_key=f"KEY-{idx}",
                source_record_version=1,
                matched_terms=["porto"],
                summary=f"Match {idx}",
                actor="evaluator",
                max_attempts=2,
            )

        # Two concurrent workers must process each alert exactly once (no double delivery)
        sink = _ScriptedSink()
        w1 = WatchlistOutboxWorker(worker_id="worker-1", repository=repo, sink=sink, batch_size=3)
        w2 = WatchlistOutboxWorker(worker_id="worker-2", repository=repo, sink=sink, batch_size=3)
        t1 = threading.Thread(target=w1.run_once)
        t2 = threading.Thread(target=w2.run_once)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        self.assertEqual(len(sink.delivered_keys), 6)
        self.assertEqual(len(set(sink.delivered_keys)), 6)

        # Retry -> dead-letter after exhausting max_attempts=2
        dl_alert, _ = repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id="rec-dl",
            source_record_key="KEY-DL",
            source_record_version=1,
            matched_terms=["porto"],
            summary="Poison item",
            actor="evaluator",
            max_attempts=2,
        )
        assert dl_alert is not None
        always_fail = _ScriptedSink(fail_times=5)
        w_fail = WatchlistOutboxWorker(
            worker_id="worker-fail",
            repository=repo,
            sink=always_fail,
            base_backoff_seconds=5,
        )
        r1 = w_fail.run_once()
        self.assertEqual((r1.retried, r1.dead_lettered), (1, 0))
        # Before backoff expires, nothing claimed
        self.assertEqual(w_fail.run_once().claimed, 0)
        repo.advance_clock(6)
        r2 = w_fail.run_once()
        self.assertEqual((r2.retried, r2.dead_lettered), (0, 1))
        self.assertEqual(len(repo.dead_letters), 1)
        self.assertEqual(repo.alerts[dl_alert["id"]]["status"], "ERRO")

        # Crash recovery on expired lease (worker crashed on final attempt -> dead-letter, no crash)
        crash_alert, _ = repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id="rec-crash",
            source_record_key="KEY-CRASH",
            source_record_version=1,
            matched_terms=["porto"],
            summary="Crash on final attempt",
            actor="evaluator",
            max_attempts=1,
        )
        assert crash_alert is not None
        crashed_claim = repo.claim_outbox_batch(worker_id="worker-dead", limit=1, lease_seconds=10)
        self.assertEqual(len(crashed_claim), 1)
        repo.advance_clock(15)
        # Re-running claim recovers expired lease and dead-letters cleanly without exceeding max_attempts
        recovered_claim = repo.claim_outbox_batch(worker_id="worker-live", limit=1, lease_seconds=10)
        self.assertEqual(len(recovered_claim), 0)
        self.assertEqual(repo.alerts[crash_alert["id"]]["status"], "ERRO")
        self.assertEqual(len(repo.dead_letters), 2)

    def test_operational_eligibility_and_scope_matching(self) -> None:
        self.assertTrue(
            is_record_eligible_for_operational_alert(
                {"is_synthetic": False, "archived": False, "provenance": "fonte-oficial", "source_ref": "OF-1"}
            )
        )
        for bad in (
            {"is_synthetic": True, "provenance": "fonte-oficial", "source_ref": "OF-1"},
            {"isSynthetic": True, "provenance": "fonte-oficial", "source_ref": "OF-1"},
            {"archived": True, "provenance": "fonte-oficial", "source_ref": "OF-1"},
            {"triage_status": "DISCARDED", "provenance": "fonte-oficial", "source_ref": "OF-1"},
            {"triage_status": "QUARANTINED", "provenance": "fonte-oficial", "source_ref": "OF-1"},
            {"provenance": "registo-sintetico", "source_ref": "OF-1"},
            {"provenance": "", "source_ref": "OF-1"},
            {"provenance": "fonte-oficial", "source_ref": ""},
        ):
            self.assertFalse(is_record_eligible_for_operational_alert(bad), f"Should reject {bad!r}")

        doc_rec = {
            "recordKey": "DOC-01",
            "entityType": "documento",
            "entityRef": "REF-1",
            "provenance": "fonte-oficial",
            "sourceRef": "SRC-1",
            "tags": ["luanda"],
            "attributes": {"tema": "porto"},
        }
        self.assertEqual(
            record_matches_watchlist(scope="documents", entity_type_filter=None, keywords=["porto"], record=doc_rec),
            ["porto"],
        )
        self.assertEqual(
            record_matches_watchlist(scope="events", entity_type_filter=None, keywords=["porto"], record=doc_rec),
            [],
        )

    def test_worker_clearance_gate_blocks_above_ceiling(self) -> None:
        repo = _InMemoryReferenceWatchlistRepo()
        wl, _ = repo.create_watchlist(name="Gate Test", keywords=["luanda"], actor="analyst.test")
        alert, _ = repo.enqueue_alert_with_outbox(
            watchlist_id=wl["id"],
            source_record_id="rec-sec",
            source_record_key="KEY-SEC",
            source_record_version=1,
            matched_terms=["luanda"],
            summary="Classified payload",
            actor="evaluator",
            max_attempts=1,
        )
        assert alert is not None
        for row in repo.outbox.values():
            row["payload"]["classificationRank"] = 3
        sink = _ScriptedSink()
        worker = WatchlistOutboxWorker(
            worker_id="worker-sec",
            repository=repo,
            sink=sink,
            max_allowed_rank_provider=lambda: 1,
        )
        res = worker.run_once()
        self.assertEqual(len(sink.delivered_keys), 0)
        self.assertEqual(res.delivered, 0)
        self.assertEqual(res.dead_lettered, 1)

    def test_fastapi_watchlists_wiring_and_lifespan(self) -> None:
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        for route_sig in (
            '@app.get("/api/watchlists")',
            '@app.post("/api/watchlists", status_code=201)',
            '@app.get("/api/watchlists/alerts")',
            '@app.post("/api/watchlists/alerts/{alert_id}/ack")',
            '@app.get("/api/watchlists/{watchlist_id}")',
            '@app.patch("/api/watchlists/{watchlist_id}")',
            '@app.post("/api/watchlists/{watchlist_id}/toggle")',
            '@app.post("/api/watchlists/{watchlist_id}/evaluate")',
        ):
            self.assertIn(route_sig, main_src)
        # /alerts must be registered before /{watchlist_id}
        self.assertLess(
            main_src.index('@app.get("/api/watchlists/alerts")'),
            main_src.index('@app.get("/api/watchlists/{watchlist_id}")'),
        )
        self.assertIn("WATCHLIST_WORKER_RUNNER = WatchlistWorkerRunner(", main_src)
        self.assertIn("WATCHLIST_WORKER_RUNNER.start()", main_src)
        self.assertIn("WATCHLIST_WORKER_RUNNER.stop(", main_src)
        self.assertIn('"storageMode": "postgresql"', main_src)
        self.assertNotIn("in-memory-preview", main_src.split("# Watchlists, Alerts")[1])

    def test_worker_runner_detects_missing_schema_logs_once_and_recovers(self) -> None:
        from unittest.mock import patch

        class UndefinedTable(Exception):
            pass

        class _ProgrammingError(Exception):
            def __init__(self, msg: str, orig: Exception) -> None:
                super().__init__(msg)
                self.orig = orig

        class _FlakyWorker:
            worker_id = "w-schema-check"

            def __init__(self) -> None:
                self.calls = 0

            def run_once(self) -> None:
                self.calls += 1
                if self.calls <= 2:
                    raise _ProgrammingError(
                        '(psycopg.errors.UndefinedTable) relation "watchlist_outbox" does not exist',
                        UndefinedTable('relation "watchlist_outbox" does not exist'),
                    )

        worker = _FlakyWorker()
        runner = WatchlistWorkerRunner(
            worker,  # type: ignore[arg-type]
            poll_interval_seconds=5.0,
            schema_missing_backoff_seconds=60.0,
        )
        with patch("app.watchlists.worker.logger.warning") as warn_mock:
            wait1 = runner._run_cycle_once()
            wait2 = runner._run_cycle_once()
            self.assertEqual(wait1, 60.0)
            self.assertEqual(wait2, 60.0)
            self.assertTrue(runner.schema_missing)
            self.assertFalse(runner.schema_ready)
            self.assertEqual(warn_mock.call_count, 1)
            # Simulate 0009 migration applied; worker resumes normal polling interval
            wait3 = runner._run_cycle_once()
            self.assertEqual(wait3, 5.0)
            self.assertFalse(runner.schema_missing)
            self.assertTrue(runner.schema_ready)
            self.assertTrue(runner.startup_recovery_completed)
            self.assertIsNone(runner.last_error)


if __name__ == "__main__":
    unittest.main()
