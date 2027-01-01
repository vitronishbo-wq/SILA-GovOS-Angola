"""Unit tests for pure outbox queue metrics calculation (TD-10.L1)."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from backend.app.watchlists.domain import OUTBOX_STATUSES, WatchlistDomainError, WorkerCycleResult
from backend.app.watchlists.metrics import (
    OutboxMetricRecord,
    QueueAlertThresholds,
    compute_outbox_metrics,
    merge_worker_cycle_results,
)

METRICS_PATH = Path(__file__).resolve().parents[1] / "app" / "watchlists" / "metrics.py"
FORBIDDEN_INFRA_MODULES = frozenset(
    {
        "sqlalchemy",
        "psycopg",
        "psycopg2",
        "fastapi",
        "prometheus_client",
        "opentelemetry",
        "httpx",
        "requests",
        "boto3",
        "redis",
        "celery",
    }
)


class OutboxMetricsTests(unittest.TestCase):
    def test_module_has_zero_infrastructure_imports(self) -> None:
        tree = ast.parse(METRICS_PATH.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_INFRA_MODULES, set())

    def test_empty_queue_returns_zeroed_snapshot_with_all_known_statuses(self) -> None:
        snap = compute_outbox_metrics([], observed_at_iso="2026-12-29T12:00:00Z")
        self.assertEqual(snap.total_count, 0)
        self.assertEqual(snap.terminal_count, 0)
        self.assertEqual(set(snap.counts_by_status.keys()), OUTBOX_STATUSES)
        self.assertEqual(sum(snap.counts_by_status.values()), 0)
        self.assertEqual(snap.unknown_status_count, 0)
        self.assertIsNone(snap.oldest_pending_age_seconds)
        self.assertIsNone(snap.oldest_processing_age_seconds)
        self.assertEqual(snap.dead_letter_rate, 0.0)
        self.assertEqual(snap.recovered_count, 0)
        self.assertIsNone(snap.recovery_time_seconds_avg)
        self.assertIsNone(snap.recovery_time_seconds_p95)
        self.assertEqual(snap.saturation_status, "OK")
        self.assertEqual(snap.alerts, ())

    def test_known_statuses_metrics_invariants_and_order_determinism(self) -> None:
        records = [
            OutboxMetricRecord(
                id="obx-1",
                status="PENDING",
                created_at_iso="2026-12-29T11:58:00Z",
                attempt_count=1,
            ),
            OutboxMetricRecord(
                id="obx-2",
                status="processing",
                created_at_iso="2026-12-29T11:55:00Z",
                attempt_count=1,
                locked_by="worker-a",
                lease_expires_at_iso="2026-12-29T11:59:30Z",
            ),
            OutboxMetricRecord(
                id="obx-3",
                status="DELIVERED",
                created_at_iso="2026-12-29T11:50:00Z",
                attempt_count=1,
                delivered_at_iso="2026-12-29T11:50:10Z",
            ),
            OutboxMetricRecord(
                id="obx-4",
                status="DELIVERED",
                created_at_iso="2026-12-29T11:40:00Z",
                attempt_count=3,
                delivered_at_iso="2026-12-29T11:42:30Z",
            ),
            OutboxMetricRecord(
                id="obx-5",
                status="DEAD_LETTER",
                created_at_iso="2026-12-29T11:30:00Z",
                attempt_count=5,
                dead_lettered_at_iso="2026-12-29T11:35:00Z",
            ),
        ]
        snap_a = compute_outbox_metrics(records, observed_at_iso="2026-12-29T12:00:00Z")
        snap_b = compute_outbox_metrics(list(reversed(records)), observed_at_iso="2026-12-29T12:00:00Z")
        self.assertEqual(snap_a.to_dict(), snap_b.to_dict())

        # Conservation invariant
        self.assertEqual(
            sum(snap_a.counts_by_status.values()) + snap_a.unknown_status_count,
            snap_a.total_count,
        )
        self.assertEqual(snap_a.total_count, 5)
        self.assertEqual(snap_a.counts_by_status["PENDING"], 1)
        self.assertEqual(snap_a.counts_by_status["PROCESSING"], 1)
        self.assertEqual(snap_a.counts_by_status["DELIVERED"], 2)
        self.assertEqual(snap_a.counts_by_status["DEAD_LETTER"], 1)
        self.assertEqual(snap_a.terminal_count, 3)
        self.assertAlmostEqual(snap_a.dead_letter_rate, 0.333333, places=6)
        self.assertEqual(snap_a.oldest_pending_age_seconds, 120.0)
        self.assertEqual(snap_a.oldest_processing_age_seconds, 300.0)
        self.assertEqual(snap_a.expired_lease_count, 1)
        self.assertEqual(snap_a.recovered_count, 1)
        self.assertEqual(snap_a.recovery_time_seconds_avg, 150.0)
        self.assertEqual(snap_a.recovery_time_seconds_p95, 150.0)
        self.assertEqual(snap_a.delivery_latency_seconds_p95, 150.0)
        self.assertEqual(snap_a.saturation_status, "CRITICAL")
        alert_codes = [a.code for a in snap_a.alerts]
        self.assertEqual(
            alert_codes,
            ["DEAD_LETTER_RATE_EXCEEDED", "EXPIRED_LEASE_DETECTED", "RECOVERY_P95_EXCEEDED"],
        )

    def test_unknown_statuses_are_counted_separately_and_raise_critical_alert(self) -> None:
        records = [
            {"id": "obx-u1", "status": "ZOMBIE_STATE", "createdAt": "2026-12-29T11:59:00Z", "attemptCount": 1},
            {"id": "obx-u2", "status": "  ", "createdAt": "2026-12-29T11:59:00Z", "attemptCount": 1},
            {"id": "obx-u3", "status": "zombie_state", "createdAt": "bad-ts", "attemptCount": 1},
            {"id": "obx-ok", "status": "DELIVERED", "createdAt": "2026-12-29T11:59:00Z", "deliveredAt": "2026-12-29T11:59:05Z"},
        ]
        snap = compute_outbox_metrics(records, observed_at_iso="2026-12-29T12:00:00Z")
        self.assertEqual(snap.total_count, 4)
        self.assertEqual(snap.counts_by_status["DELIVERED"], 1)
        self.assertEqual(snap.unknown_status_count, 3)
        self.assertEqual(snap.unknown_status_counts, {"<EMPTY>": 1, "ZOMBIE_STATE": 2})
        self.assertEqual(snap.invalid_timestamp_count, 1)
        self.assertEqual(snap.dead_letter_rate, 0.0)
        self.assertEqual(snap.saturation_status, "CRITICAL")
        self.assertEqual(snap.alerts[0].code, "UNKNOWN_OUTBOX_STATUS")
        self.assertEqual(
            sum(snap.counts_by_status.values()) + snap.unknown_status_count,
            snap.total_count,
        )

    def test_future_timestamps_and_warning_thresholds(self) -> None:
        records = [
            OutboxMetricRecord(
                id="obx-p1",
                status="PENDING",
                created_at_iso="2026-12-29T11:54:00Z",
            ),
            OutboxMetricRecord(
                id="obx-p2",
                status="PENDING",
                created_at_iso="2026-12-29T12:05:00Z",
            ),
        ]
        snap = compute_outbox_metrics(
            records,
            observed_at_iso="2026-12-29T12:00:00Z",
            thresholds=QueueAlertThresholds(max_oldest_pending_age_seconds=300.0),
        )
        self.assertEqual(snap.future_timestamp_count, 1)
        self.assertEqual(snap.oldest_pending_age_seconds, 360.0)
        self.assertEqual(snap.saturation_status, "WARNING")
        self.assertEqual([a.code for a in snap.alerts], ["PENDING_AGE_EXCEEDED"])

    def test_validation_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(WatchlistDomainError):
            compute_outbox_metrics([], observed_at_iso="not-a-timestamp")
        with self.assertRaises(WatchlistDomainError):
            QueueAlertThresholds(max_dead_letter_rate=1.5)
        with self.assertRaises(WatchlistDomainError):
            compute_outbox_metrics(
                [OutboxMetricRecord(id="bad", status="PENDING", created_at_iso="2026-12-29T11:59:00Z", attempt_count=-1)],
                observed_at_iso="2026-12-29T12:00:00Z",
            )
        with self.assertRaises(WatchlistDomainError):
            OutboxMetricRecord.from_mapping({"id": "bad-bool", "status": "PENDING", "attemptCount": True})

    def test_merge_worker_cycle_results(self) -> None:
        summary = merge_worker_cycle_results(
            [
                WorkerCycleResult(worker_id="w1", claimed=3, delivered=2, retried=1, dead_lettered=0, blocked=0),
                WorkerCycleResult(worker_id="w2", claimed=2, delivered=0, retried=0, dead_lettered=1, blocked=1),
            ]
        )
        self.assertEqual(
            summary,
            {"cycles": 2, "claimed": 5, "delivered": 2, "retried": 1, "deadLettered": 1, "blocked": 1},
        )

    def test_worker_runner_telemetry_tracks_rolling_window_and_sanitizes_errors(self) -> None:
        from backend.app.watchlists.worker import WatchlistWorkerRunner

        class _ScriptedWorker:
            worker_id = "w-telemetry"

            def __init__(self) -> None:
                self._steps: list[object] = [
                    WorkerCycleResult(worker_id="w-telemetry", claimed=2, delivered=2, retried=0, dead_lettered=0, blocked=0),
                    WorkerCycleResult(worker_id="w-telemetry", claimed=3, delivered=1, retried=1, dead_lettered=1, blocked=0),
                    RuntimeError("sensitive-db-secret-should-not-leak"),
                    WorkerCycleResult(worker_id="w-telemetry", claimed=1, delivered=0, retried=0, dead_lettered=0, blocked=1),
                ]
                self._idx = 0

            def run_once(self) -> WorkerCycleResult:
                step = self._steps[self._idx]
                self._idx += 1
                if isinstance(step, Exception):
                    raise step
                return step  # type: ignore[return-value]

        runner = WatchlistWorkerRunner(
            _ScriptedWorker(),  # type: ignore[arg-type]
            poll_interval_seconds=5.0,
            metrics_window_size=2,
        )
        runner._run_cycle_once()
        runner._run_cycle_once()
        runner._run_cycle_once()
        mid = runner.get_telemetry_snapshot()
        self.assertEqual(mid["consecutiveFailures"], 1)
        self.assertEqual(mid["lastErrorType"], "RuntimeError")
        self.assertNotIn("sensitive-db-secret-should-not-leak", repr(mid))

        runner._run_cycle_once()
        snap = runner.get_telemetry_snapshot()
        self.assertEqual(snap["consecutiveFailures"], 0)
        self.assertIsNone(snap["lastErrorType"])
        self.assertEqual(snap["rollingWindowSize"], 2)
        self.assertIsNotNone(snap["lastCycleAt"])
        self.assertEqual(
            snap["totals"],
            {"cycles": 3, "claimed": 6, "delivered": 3, "retried": 1, "deadLettered": 1, "blocked": 1},
        )
        self.assertEqual(
            snap["recentWindow"],
            {"cycles": 2, "claimed": 4, "delivered": 1, "retried": 1, "deadLettered": 1, "blocked": 1},
        )

    def test_repository_metrics_snapshot_and_system_status_wiring_are_fail_closed(self) -> None:
        root = Path(__file__).resolve().parents[2]
        repo_src = (
            root / "backend" / "app" / "watchlists" / "infrastructure" / "adapters" / "sqlalchemy_repository.py"
        ).read_text(encoding="utf-8")
        tree = ast.parse(repo_src)
        fn = next(
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef) and node.name == "collect_outbox_metrics_snapshot"
        )
        fn_src = ast.get_source_segment(repo_src, fn) or ""
        self.assertEqual([n for n in ast.walk(fn) if isinstance(n, ast.Assert)], [])
        self.assertIn("compute_outbox_metrics(", fn_src)
        self.assertIn("safe_limit + 1", fn_src)
        self.assertIn('payload["truncated"] = truncated', fn_src)
        self.assertIn('payload["sampleLimit"] = safe_limit', fn_src)
        accessed_attrs = {node.attr for node in ast.walk(fn) if isinstance(node, ast.Attribute)}
        for forbidden_col in ("payload_json", "last_error_detail", "idempotency_key"):
            self.assertNotIn(forbidden_col, accessed_attrs)

        main_src = (root / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn('can_read_jobs = "jobs:read" in perms', main_src)
        self.assertIn("if authenticated and can_read_jobs:", main_src)
        self.assertIn("runner.get_telemetry_snapshot()", main_src)
        self.assertIn("wl_repo.collect_outbox_metrics_snapshot(limit=5000)", main_src)
        self.assertIn('"reasonCode": "OUTBOX_METRICS_UNAVAILABLE"', main_src)


if __name__ == "__main__":
    unittest.main()
