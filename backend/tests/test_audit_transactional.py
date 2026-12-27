from __future__ import annotations

import ast
import sys
import types
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.repositories import SqlAlchemyCoreRepository, commit_with_mandatory_audit  # noqa: E402


class _FakeModel:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)
        if not hasattr(self, "id"):
            self.id = uuid.uuid4()
        if not hasattr(self, "started_at"):
            self.started_at = None
        if not hasattr(self, "finished_at"):
            self.finished_at = None
        if not hasattr(self, "error"):
            self.error = None
        if not hasattr(self, "result_json"):
            self.result_json = None


class _FakeTxSession:
    def __init__(self, *, fail_on_commit: bool = False, fail_on_audit_add: bool = False) -> None:
        self.fail_on_commit = fail_on_commit
        self.fail_on_audit_add = fail_on_audit_add
        self.staged: list[Any] = []
        self.committed: list[Any] = []
        self.flush_count = 0
        self.commit_count = 0
        self.rollback_count = 0
        self.store: dict[uuid.UUID, Any] = {}

    def add(self, obj: Any) -> None:
        if self.fail_on_audit_add and getattr(obj, "_is_audit", False):
            raise RuntimeError("audit insert rejected")
        self.staged.append(obj)

    def flush(self) -> None:
        self.flush_count += 1
        for obj in self.staged:
            if getattr(obj, "id", None) is None:
                obj.id = uuid.uuid4()

    def commit(self) -> None:
        if self.fail_on_commit:
            raise RuntimeError("audit commit failed")
        self.commit_count += 1
        self.committed.extend(self.staged)
        self.staged.clear()

    def rollback(self) -> None:
        self.rollback_count += 1
        self.staged.clear()

    def get(self, _model: Any, uid: uuid.UUID) -> Any:
        return self.store.get(uid)


class _FakeAuditRow:
    _is_audit = True

    def __init__(self, event: str, detail: str) -> None:
        self.event = event
        self.detail = detail


def _load_main_ast() -> ast.Module:
    source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    return ast.parse(source, filename="backend/app/main.py")


class TransactionalAuditTests(unittest.TestCase):
    def _with_fake_models(self) -> Any:
        prev = sys.modules.get("app.models")
        fake_models = types.ModuleType("app.models")
        fake_models.MetadataRecord = _FakeModel  # type: ignore[attr-defined]
        fake_models.MetadataVersion = _FakeModel  # type: ignore[attr-defined]
        fake_models.TaskJob = _FakeModel  # type: ignore[attr-defined]
        sys.modules["app.models"] = fake_models
        return prev

    def _restore_models(self, prev: Any) -> None:
        if prev is None:
            sys.modules.pop("app.models", None)
        else:
            sys.modules["app.models"] = prev

    def test_single_transaction_success_and_rollback_after_data_flush(self) -> None:
        prev = self._with_fake_models()
        try:
            payload = {
                "recordKey": "REC-TX-01",
                "entityType": "infraestrutura",
                "entityRef": "NO-LUANDA-01",
                "provenance": "SINSE-UNIT",
                "sourceRef": "SRC-TX",
                "tags": ["energia"],
                "attributes": {"setor": "energia", "criticidade": 4},
            }

            # 1. Success path: repo commit=False flushes only; single atomic commit persists data + version + audit.
            sess_ok = _FakeTxSession()
            repo_ok = SqlAlchemyCoreRepository(sess_ok)  # type: ignore[arg-type]
            created = repo_ok.create_metadata(payload, "analista.1", commit=False)
            self.assertEqual(sess_ok.commit_count, 0)
            self.assertGreaterEqual(sess_ok.flush_count, 1)
            self.assertEqual(len(sess_ok.staged), 2)  # MetadataRecord + MetadataVersion

            commit_with_mandatory_audit(sess_ok, _FakeAuditRow("METADATA_CREATED", f"ok {created['recordKey']}"))
            self.assertEqual(sess_ok.commit_count, 1)
            self.assertEqual(sess_ok.rollback_count, 0)
            self.assertEqual(len(sess_ok.committed), 3)  # record + version + audit

            # 2. Failure AFTER data flush: commit failure rolls back record + version + audit together.
            sess_fail_commit = _FakeTxSession(fail_on_commit=True)
            repo_fail = SqlAlchemyCoreRepository(sess_fail_commit)  # type: ignore[arg-type]
            repo_fail.create_metadata(payload, "analista.1", commit=False)
            self.assertEqual(sess_fail_commit.commit_count, 0)
            with self.assertRaises(RuntimeError):
                commit_with_mandatory_audit(sess_fail_commit, _FakeAuditRow("METADATA_CREATED", "ok"))
            self.assertEqual(sess_fail_commit.commit_count, 0)
            self.assertEqual(sess_fail_commit.rollback_count, 1)
            self.assertEqual(sess_fail_commit.committed, [])
            self.assertEqual(sess_fail_commit.staged, [])

            # 3. Failure adding audit row AFTER job flush rolls back staged job.
            sess_fail_add = _FakeTxSession(fail_on_audit_add=True)
            repo_job = SqlAlchemyCoreRepository(sess_fail_add)  # type: ignore[arg-type]
            job = repo_job.create_job("crosslink.correlate", "analista.1", commit=False)
            sess_fail_add.store[uuid.UUID(job["id"])] = sess_fail_add.staged[0]
            repo_job.cancel_job(job["id"], commit=False)
            self.assertEqual(sess_fail_add.commit_count, 0)
            with self.assertRaises(RuntimeError):
                commit_with_mandatory_audit(sess_fail_add, _FakeAuditRow("TASKJOB_CANCELLED", "ok"))
            self.assertEqual(sess_fail_add.rollback_count, 1)
            self.assertEqual(sess_fail_add.committed, [])

            # 4. Update & archive with commit=False also defer commit.
            rec_uid = uuid.UUID(created["id"])
            now = datetime.now(timezone.utc)
            sess_upd = _FakeTxSession()
            existing = _FakeModel(
                id=rec_uid,
                record_key="REC-TX-01",
                version=1,
                entity_type="infraestrutura",
                entity_ref="NO-LUANDA-01",
                provenance="SINSE-UNIT",
                source_ref="SRC-TX",
                window_start=None,
                window_end=None,
                tags_json="[]",
                attributes_json="{}",
                archived=False,
                created_by="analista.1",
                created_at=now,
                updated_by="analista.1",
                updated_at=now,
            )
            sess_upd.store[rec_uid] = existing
            repo_upd = SqlAlchemyCoreRepository(sess_upd)  # type: ignore[arg-type]
            repo_upd.update_metadata(created["id"], {"provenance": "SINSE-REV"}, "analista.1", commit=False)
            self.assertEqual(sess_upd.commit_count, 0)
            self.assertEqual(sess_upd.flush_count, 1)
            repo_upd.archive_metadata(created["id"], "analista.1", commit=False)
            self.assertEqual(sess_upd.commit_count, 0)
            self.assertEqual(sess_upd.flush_count, 2)

            # 5. Failure BEFORE persistence (anti-PII rejection) stages/commits nothing.
            sess_pre = _FakeTxSession()
            repo_pre = SqlAlchemyCoreRepository(sess_pre)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                repo_pre.create_metadata(
                    {**payload, "attributes": {"cpf": "12345678900"}},
                    "analista.1",
                    commit=False,
                )
            self.assertEqual(sess_pre.staged, [])
            self.assertEqual(sess_pre.flush_count, 0)
            self.assertEqual(sess_pre.commit_count, 0)
        finally:
            self._restore_models(prev)

    def test_main_mutating_routes_use_single_session_atomic_audit_and_sanitized_errors(self) -> None:
        tree = _load_main_ast()
        mutating_handlers = {
            "create_metadata",
            "update_metadata",
            "archive_metadata",
            "execute_cross_link",
            "cancel_job",
        }
        seen_handlers: set[str] = set()
        sanitize_fn_node: ast.FunctionDef | None = None

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "_sanitize_validation_audit_detail":
                sanitize_fn_node = node
            if isinstance(node, ast.FunctionDef) and node.name in mutating_handlers:
                seen_handlers.add(node.name)
                src = ast.unparse(node)
                self.assertIn("_repo_for_session(db)", src, f"{node.name} deve partilhar sessão db.")
                self.assertIn("commit=False", src, f"{node.name} deve diferir commit para transação única.")
                self.assertIn("_commit_protected_audit(", src, f"{node.name} deve usar _commit_protected_audit.")
                self.assertNotIn("Depends(_get_repo)", src, f"{node.name} não deve abrir segunda sessão.")
            if isinstance(node, ast.FunctionDef) and node.name == "correlate_metadata_endpoint":
                src = ast.unparse(node)
                self.assertIn("_sanitize_validation_audit_detail(", src)

        self.assertEqual(seen_handlers, mutating_handlers)
        self.assertIsNotNone(sanitize_fn_node)
        assert sanitize_fn_node is not None

        # Evaluate pure sanitizer function in isolation to verify zero PII/secret leakage.
        ns: dict[str, Any] = {}
        exec(compile(ast.Module(body=[sanitize_fn_node], type_ignores=[]), "main.py", "exec"), ns)
        sanitize = ns["_sanitize_validation_audit_detail"]
        canary = "CANARY_NIF_999888777"
        self.assertEqual(
            sanitize("METADATA_REJECTED_PII", ValueError(f"anti-PII: chave {canary}")),
            "METADATA_PII_REJECTED",
        )
        self.assertEqual(
            sanitize("METADATA_REJECTED_SCHEMA", ValueError(f"Registo arquivado {canary}")),
            "METADATA_ARCHIVED_IMMUTABLE",
        )
        self.assertEqual(
            sanitize("CORRELATION_REJECTED", ValueError(f"campo {canary} inválido")),
            "CORRELATION_VALIDATION_FAILED",
        )
        self.assertEqual(
            sanitize("CROSSLINK_REJECTED", ValueError(f"chave {canary} inválida")),
            "CROSSLINK_VALIDATION_FAILED",
        )
        self.assertNotIn(
            canary,
            sanitize("METADATA_REJECTED_SCHEMA", ValueError(f"payload {canary}")),
        )

        # Confirm CLEARANCE_PROVIDER remains explicitly unconfigured (no auto-activation of draft 0004).
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)

    def test_main_auth_and_audit_routes_fail_closed_with_503_audit_log_failed(self) -> None:
        tree = _load_main_ast()
        fns = {
            n.name: ast.unparse(n)
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

        # _record_audit_fail_closed must rollback AND raise PolicyAuditError (-> 503 AUDIT_LOG_FAILED)
        helper_src = fns["_record_audit_fail_closed"]
        self.assertIn("db.rollback()", helper_src)
        self.assertIn("raise PolicyAuditError(", helper_src)

        # Auth routes must never call raw _record_audit directly
        for fn_name in ("identify", "bootstrap_admin", "login", "logout"):
            self.assertNotIn("_record_audit(", fns[fn_name], f"{fn_name} deve usar _record_audit_fail_closed.")
            self.assertIn("_record_audit_fail_closed(", fns[fn_name], f"{fn_name} deve falhar fechado na auditoria.")

        # GET /api/audit must use _audit_protected_fail_closed
        self.assertIn("_audit_protected_fail_closed(", fns["list_audit"])

        # Handler maps PolicyAuditError -> HTTP 503 with code AUDIT_LOG_FAILED
        handler_src = fns.get("policy_audit_exception_handler")
        self.assertIsNotNone(handler_src)
        assert handler_src is not None
        self.assertIn("status_code=503", handler_src)
        self.assertIn("'AUDIT_LOG_FAILED'", handler_src)


if __name__ == "__main__":
    unittest.main()
