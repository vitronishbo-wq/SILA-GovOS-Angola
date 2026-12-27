"""Regression tests for surgical hardening of PATCH /api/dossiers/{dossier_id} classification rules.

Covers:
1. PATCH without classification change (maintenance) -> PASS + audit allowed.
2. PATCH with authorized promotion within subject ceiling -> PASS + audit allowed.
3. PATCH with classification downgrade -> HTTP 403 CLASSIFICATION_DOWNGRADE_FORBIDDEN + denied audit.
4. PATCH bypass attempts (explicit null rank, bool rank, archived_at_utc without set_archived,
   elevation above ceiling, mutating dossier above ceiling) -> HTTP 403 + denied audit.
5. Fail-closed audit failure on denied attempt -> HTTP 503 AUDIT_LOG_FAILED + zero state mutation.
6. Two concurrent updates on the same dossier (serialized via row lock) -> no race/downgrade bypass.
7. Flags DOSSIERS_STORAGE_ENABLED and CLEARANCE_PROVIDER_ENABLED stay strictly false.
"""
from __future__ import annotations

import ast
import copy
import json
import sys
import threading
import types
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.dossiers import ValidationState  # noqa: E402
from app.dossiers_triage_ports import (  # noqa: E402
    AUDIT_LOG_FAILED_CODE,
    CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE,
    CLASSIFICATION_POLICY_VIOLATION_CODE,
    DossierClassificationForbiddenError,
    DossierCreateInput,
    DossierTriageAuditError,
    DossierUpdateInput,
)
from app.dossiers_triage_repository import SqlAlchemyDossierTriageRepository  # noqa: E402


class _FakeRow:
    def __init__(self, table: str, pk_fields: tuple[str, ...], **kwargs: Any) -> None:
        self._table = table
        self._pk_fields = pk_fields
        self.__dict__.update(kwargs)

    def pk(self) -> Any:
        if len(self._pk_fields) == 1:
            return getattr(self, self._pk_fields[0])
        return tuple(getattr(self, f) for f in self._pk_fields)


def _make_fake_model(table: str, pk_fields: tuple[str, ...]) -> type[_FakeRow]:
    class _Model(_FakeRow):
        __tablename__ = table

        def __init__(self, **kwargs: Any) -> None:
            super().__init__(table, pk_fields, **kwargs)

    _Model.__name__ = f"Fake_{table}"
    return _Model


class _FakeAuditEvent(_FakeRow):
    __tablename__ = "audit_events"

    def __init__(self, **kwargs: Any) -> None:
        kwargs.setdefault("id", uuid.uuid4())
        super().__init__("audit_events", ("id",), **kwargs)


class _SharedLockingDatabase:
    """Shared in-memory database simulating PostgreSQL SELECT ... FOR UPDATE row locking."""

    def __init__(self) -> None:
        self._global_lock = threading.Lock()
        self._row_locks: dict[tuple[str, Any], threading.Lock] = {}
        self.committed: dict[str, dict[Any, Any]] = {}
        self.audit_committed: list[_FakeAuditEvent] = []

    def row_lock(self, table: str, pk: Any) -> threading.Lock:
        with self._global_lock:
            key = (table, pk)
            if key not in self._row_locks:
                self._row_locks[key] = threading.Lock()
            return self._row_locks[key]


class _TxSession:
    """Per-request transactional session backed by _SharedLockingDatabase."""

    def __init__(
        self,
        db: _SharedLockingDatabase,
        *,
        fail_on_audit_add: bool = False,
        on_lock_acquired: threading.Event | None = None,
        wait_after_lock: threading.Event | None = None,
    ) -> None:
        self._db = db
        self.fail_on_audit_add = fail_on_audit_add
        self._on_lock_acquired = on_lock_acquired
        self._wait_after_lock = wait_after_lock
        self._working: dict[str, dict[Any, Any]] = {}
        self._held_locks: list[threading.Lock] = []
        self.for_update_calls = 0

    def _active_map(self, table: str) -> dict[Any, Any]:
        if table not in self._working:
            with self._db._global_lock:
                base = self._db.committed.get(table, {})
                self._working[table] = {k: copy.deepcopy(v) for k, v in base.items()}
        return self._working[table]

    def add(self, obj: Any) -> None:
        if self.fail_on_audit_add and obj.__tablename__ == "audit_events":
            raise RuntimeError("audit INSERT denied")
        self._active_map(obj.__tablename__)[obj.pk()] = obj

    def get(self, model_cls: Any, ident: Any, *, with_for_update: bool = False) -> Any:
        tbl = model_cls.__tablename__
        if with_for_update:
            self.for_update_calls += 1
            lock = self._db.row_lock(tbl, ident)
            lock.acquire()
            self._held_locks.append(lock)
            if self._on_lock_acquired is not None:
                self._on_lock_acquired.set()
            if self._wait_after_lock is not None:
                self._wait_after_lock.wait(timeout=3.0)
        return self._active_map(tbl).get(ident)

    def flush(self) -> None:
        pass

    def _release_locks(self) -> None:
        while self._held_locks:
            self._held_locks.pop().release()

    def commit(self) -> None:
        try:
            with self._db._global_lock:
                for tbl, rows in self._working.items():
                    if tbl == "audit_events":
                        self._db.audit_committed.extend(copy.deepcopy(v) for v in rows.values())
                    else:
                        target = self._db.committed.setdefault(tbl, {})
                        for k, v in rows.items():
                            target[k] = copy.deepcopy(v)
            self._working.clear()
        finally:
            self._release_locks()

    def rollback(self) -> None:
        self._working.clear()
        self._release_locks()


def _install_fake_models() -> tuple[Any, dict[str, Any]]:
    prev = sys.modules.get("app.models")
    mod = types.ModuleType("app.models")
    cls_map = {
        "AuditEvent": _FakeAuditEvent,
        "Dossier": _make_fake_model("dossiers", ("dossier_id",)),
        "TriageItem": _make_fake_model("triage_items", ("item_id",)),
        "DossierArtifactModel": _make_fake_model("dossier_artifacts", ("artifact_id",)),
        "DossierNode": _make_fake_model("dossier_nodes", ("node_id",)),
        "DossierNodeArtifact": _make_fake_model("dossier_node_artifacts", ("node_id", "artifact_id")),
        "DossierEdge": _make_fake_model("dossier_edges", ("edge_id",)),
        "DossierTemporalEvent": _make_fake_model("dossier_temporal_events", ("event_id",)),
        "DossierRequiredCompartment": _make_fake_model(
            "dossier_required_compartments", ("dossier_id", "compartment_code")
        ),
    }
    for name, cls in cls_map.items():
        setattr(mod, name, cls)
    sys.modules["app.models"] = mod
    return prev, cls_map


class DossierClassificationPatchHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._prev_models, _ = _install_fake_models()
        self._t0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
        self._tick = 0
        self.db = _SharedLockingDatabase()
        self.user_id = str(uuid.uuid4())
        self._seed_dossier("DOS-1", rank=2)  # RESERVADO

    def tearDown(self) -> None:
        if self._prev_models is None:
            sys.modules.pop("app.models", None)
        else:
            sys.modules["app.models"] = self._prev_models

    def _clock(self) -> datetime:
        self._tick += 1
        return self._t0 + timedelta(seconds=self._tick)

    def _make_repo(self, **sess_kwargs: Any) -> tuple[SqlAlchemyDossierTriageRepository, _TxSession]:
        sess = _TxSession(self.db, **sess_kwargs)
        return SqlAlchemyDossierTriageRepository(sess, clock=self._clock), sess

    def _seed_dossier(self, dossier_id: str, *, rank: int) -> None:
        repo, _ = self._make_repo()
        repo.create_dossier(
            DossierCreateInput(
                dossier_id=dossier_id,
                title="Dossier Inicial",
                classification_rank=rank,
                validation_state=ValidationState.UNVERIFIED,
                correlation_id="CORR-SEED",
                created_by_user_id=self.user_id,
                is_synthetic=False,
            ),
            actor="seed.admin",
        )

    def test_patch_without_classification_change_and_same_rank_succeed(self) -> None:
        repo, sess = self._make_repo()
        upd1 = repo.update_dossier(
            "DOS-1",
            DossierUpdateInput(title="Título Actualizado"),
            actor="analista.1",
            subject_clearance_rank=2,
        )
        assert upd1 is not None
        self.assertEqual(upd1.classification_rank, 2)
        self.assertEqual(upd1.title, "Título Actualizado")
        self.assertEqual(sess.for_update_calls, 1)

        upd2 = repo.update_dossier(
            "DOS-1",
            DossierUpdateInput(classification_rank=2),
            actor="analista.1",
            subject_clearance_rank=2,
            classification_field_provided=True,
        )
        assert upd2 is not None
        self.assertEqual(upd2.classification_rank, 2)
        self.assertEqual(self.db.committed["dossiers"]["DOS-1"].classification_rank, 2)

    def test_patch_authorized_promotion_within_ceiling_succeeds(self) -> None:
        repo, _ = self._make_repo()
        upd = repo.update_dossier(
            "DOS-1",
            DossierUpdateInput(classification_rank=3),
            actor="analista.secreto",
            subject_clearance_rank=3,
            classification_field_provided=True,
        )
        assert upd is not None
        self.assertEqual(upd.classification_rank, 3)
        self.assertEqual(upd.classification_level, "SECRETO")
        last_audit = self.db.audit_committed[-1]
        self.assertEqual(last_audit.event, "dossier.update")
        self.assertEqual(last_audit.outcome, "ALLOWED")
        detail = json.loads(last_audit.detail)
        self.assertEqual(detail["previous_classification_rank"], 2)
        self.assertEqual(detail["classification_rank"], 3)

    def test_patch_downgrade_rejected_with_403_and_denied_audit(self) -> None:
        repo, _ = self._make_repo()
        with self.assertRaises(DossierClassificationForbiddenError) as ctx:
            repo.update_dossier(
                "DOS-1",
                DossierUpdateInput(title="Tentativa Rebaixamento", classification_rank=1),
                actor="analista.admin",
                subject_clearance_rank=4,
                classification_field_provided=True,
            )
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.code, CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE)
        # Persisted row MUST remain untouched
        persisted = self.db.committed["dossiers"]["DOS-1"]
        self.assertEqual(persisted.classification_rank, 2)
        self.assertEqual(persisted.title, "Dossier Inicial")
        # Mandatory denied audit persisted
        last_audit = self.db.audit_committed[-1]
        self.assertEqual(last_audit.event, "dossier.update.denied")
        self.assertEqual(last_audit.outcome, "DENIED")
        detail = json.loads(last_audit.detail)
        self.assertEqual(detail["reason_code"], CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE)
        self.assertEqual(detail["current_classification_rank"], 2)
        self.assertEqual(detail["requested_classification_rank"], 1)

    def test_patch_bypass_attempts_rejected_with_403_and_denied_audit(self) -> None:
        repo, _ = self._make_repo()
        cases: list[tuple[str, DossierUpdateInput, dict[str, Any]]] = [
            (
                "explicit_null_rank",
                DossierUpdateInput(classification_rank=None),
                {"subject_clearance_rank": 4, "classification_field_provided": True},
            ),
            (
                "bool_rank_bypass",
                DossierUpdateInput(classification_rank=True),  # type: ignore[arg-type]
                {"subject_clearance_rank": 4, "classification_field_provided": True},
            ),
            (
                "archived_at_without_set_archived",
                DossierUpdateInput(
                    archived_at_utc="2026-12-26T15:00:00Z",
                    set_archived=False,
                ),
                {"subject_clearance_rank": 4, "archived_at_provided": True},
            ),
            (
                "promote_above_subject_ceiling",
                DossierUpdateInput(classification_rank=4),
                {"subject_clearance_rank": 2, "classification_field_provided": True},
            ),
            (
                "edit_dossier_above_subject_ceiling",
                DossierUpdateInput(title="Sem Permissão"),
                {"subject_clearance_rank": 1},
            ),
            (
                "unconfigured_zero_ceiling",
                DossierUpdateInput(title="Sem Clearance"),
                {"subject_clearance_rank": 0},
            ),
        ]
        for label, data, kwargs in cases:
            with self.subTest(case=label):
                audits_before = len(self.db.audit_committed)
                with self.assertRaises(DossierClassificationForbiddenError) as ctx:
                    repo.update_dossier("DOS-1", data, actor="atacante", **kwargs)
                self.assertEqual(ctx.exception.status_code, 403)
                self.assertEqual(ctx.exception.code, CLASSIFICATION_POLICY_VIOLATION_CODE)
                self.assertEqual(len(self.db.audit_committed), audits_before + 1)
                self.assertEqual(self.db.audit_committed[-1].event, "dossier.update.denied")
                self.assertEqual(self.db.audit_committed[-1].outcome, "DENIED")
                self.assertEqual(self.db.committed["dossiers"]["DOS-1"].classification_rank, 2)

    def test_denied_audit_failure_fails_closed_with_503(self) -> None:
        repo, _ = self._make_repo(fail_on_audit_add=True)
        audits_before = len(self.db.audit_committed)
        with self.assertRaises(DossierTriageAuditError) as ctx:
            repo.update_dossier(
                "DOS-1",
                DossierUpdateInput(classification_rank=1),
                actor="analista.admin",
                subject_clearance_rank=4,
                classification_field_provided=True,
            )
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, AUDIT_LOG_FAILED_CODE)
        self.assertEqual(len(self.db.audit_committed), audits_before)
        self.assertEqual(self.db.committed["dossiers"]["DOS-1"].classification_rank, 2)

    def test_concurrent_updates_serialized_prevent_downgrade_or_ceiling_bypass(self) -> None:
        # Thread A acquires row lock and promotes DOS-1 from RESERVADO (2) -> SECRETO (3).
        # Thread B attempts to PATCH classification_rank=2 (or title with ceiling=2) concurrently.
        # Under row lock, Thread B must see committed rank=3 and fail with HTTP 403.
        lock_acquired = threading.Event()
        release_a = threading.Event()
        results: dict[str, Any] = {}

        def worker_promote() -> None:
            repo_a, _ = self._make_repo(
                on_lock_acquired=lock_acquired,
                wait_after_lock=release_a,
            )
            try:
                upd = repo_a.update_dossier(
                    "DOS-1",
                    DossierUpdateInput(classification_rank=3),
                    actor="promotor.secreto",
                    subject_clearance_rank=3,
                    classification_field_provided=True,
                )
                results["a"] = ("ok", upd.classification_rank if upd else None)
            except Exception as exc:
                results["a"] = ("err", exc)

        def worker_concurrent_lower_rank() -> None:
            repo_b, _ = self._make_repo()
            try:
                upd = repo_b.update_dossier(
                    "DOS-1",
                    DossierUpdateInput(title="Corrida", classification_rank=2),
                    actor="utilizador.reservado",
                    subject_clearance_rank=2,
                    classification_field_provided=True,
                )
                results["b"] = ("ok", upd.classification_rank if upd else None)
            except Exception as exc:
                results["b"] = ("err", exc)

        t_a = threading.Thread(target=worker_promote)
        t_b = threading.Thread(target=worker_concurrent_lower_rank)
        t_a.start()
        self.assertTrue(lock_acquired.wait(timeout=3.0))
        t_b.start()
        # Let thread B block waiting on the row lock held by thread A before releasing A
        threading.Event().wait(0.05)
        release_a.set()
        t_a.join(timeout=3.0)
        t_b.join(timeout=3.0)

        self.assertEqual(results["a"], ("ok", 3))
        self.assertEqual(results["b"][0], "err")
        err_b = results["b"][1]
        self.assertIsInstance(err_b, DossierClassificationForbiddenError)
        self.assertEqual(err_b.status_code, 403)
        persisted = self.db.committed["dossiers"]["DOS-1"]
        self.assertEqual(persisted.classification_rank, 3)
        self.assertEqual(persisted.title, "Dossier Inicial")
        self.assertTrue(
            any(
                ev.event == "dossier.update.denied" and ev.outcome == "DENIED"
                for ev in self.db.audit_committed
            )
        )

    def test_main_route_wires_atomic_args_and_keeps_flags_disabled(self) -> None:
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("subject_clearance_rank=ceiling_rank", main_src)
        self.assertIn('classification_field_provided="classification_rank" in payload.model_fields_set', main_src)
        self.assertIn('archived_at_provided="archived_at_utc" in payload.model_fields_set', main_src)
        self.assertIn("DOSSIERS_STORAGE_ENABLED: bool = False", main_src)
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)
        # Ensure pure AST valid and no pre-check TOCTOU repo.get_dossier left in update_dossier
        tree = ast.parse(main_src)
        fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "update_dossier"
        )
        fn_src = ast.get_source_segment(main_src, fn) or ""
        self.assertNotIn("repo.get_dossier(", fn_src)


if __name__ == "__main__":
    unittest.main()
