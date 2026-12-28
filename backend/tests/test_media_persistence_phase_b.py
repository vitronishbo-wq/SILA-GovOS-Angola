from __future__ import annotations

import ast
import hashlib
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from app.media.domain.contracts import (
    BlobIntegrityError,
    BlobReadResult,
    BlobStorageError,
    BlobWriteResult,
    CustodyAuditError,
    CustodyAuditRecord,
    StorageStatus,
)
from app.media.infrastructure.adapters.sqlalchemy_media_repository import (
    _validate_asset_persistence_invariants,
)
from app.media.infrastructure.adapters.storage_resolver import (
    ENV_MEDIA_PERSISTENT_STORAGE_DIR,
    ENV_MEDIA_STORAGE_BACKEND,
    DurableLocalBlobStore,
    assert_no_public_url,
    assert_verified_write_result,
    persist_media_asset_safely,
    resolve_media_blob_store,
)

ROOT = Path(__file__).resolve().parents[2]
MIGRATION_0007 = ROOT / "backend" / "alembic" / "versions" / "0007_media_assets_persistence.py"
MODELS_PY = ROOT / "backend" / "app" / "models.py"
PORTS_PY = ROOT / "backend" / "app" / "media" / "domain" / "ports.py"


class _FakeAuditPort:
    def __init__(self, fail_on_events: set[str] | None = None) -> None:
        self.records: list[CustodyAuditRecord] = []
        self._fail_on_events = fail_on_events or set()

    def record(self, entry: CustodyAuditRecord) -> None:
        if entry.event in self._fail_on_events:
            raise CustodyAuditError(f"Audit failure on {entry.event}")
        self.records.append(entry)


class _FakeMediaRepository:
    def __init__(
        self,
        *,
        fail_save_with: Exception | None = None,
        fail_get_sha_with: Exception | None = None,
        existing_on_save: dict[str, Any] | None = None,
    ) -> None:
        self.by_id: dict[str, dict[str, Any]] = {}
        self.by_sha: dict[str, dict[str, Any]] = {}
        self.compartments: dict[str, tuple[str, ...]] = {}
        self.attestations: dict[str, list[str]] = {}
        self.updates: list[tuple[str, dict[str, Any]]] = []
        self._fail_save_with = fail_save_with
        self._fail_get_sha_with = fail_get_sha_with
        self._existing_on_save = existing_on_save
        self._get_sha_calls = 0

    def get_by_asset_id(self, asset_id: str) -> dict[str, Any] | None:
        return self.by_id.get(asset_id)

    def get_by_sha256(self, sha256: str) -> dict[str, Any] | None:
        self._get_sha_calls += 1
        if self._fail_get_sha_with is not None and self._get_sha_calls >= 2:
            raise self._fail_get_sha_with
        return self.by_sha.get(sha256.lower())

    def save_received_asset(
        self,
        record: dict[str, Any],
        *,
        compartments: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        _validate_asset_persistence_invariants(record)
        if self._fail_save_with is not None:
            raise self._fail_save_with
        if self._existing_on_save is not None:
            return dict(self._existing_on_save)
        sha = str(record["sha256"]).lower()
        if sha in self.by_sha:
            return dict(self.by_sha[sha])
        stored = dict(record)
        self.by_id[str(stored["asset_id"])] = stored
        self.by_sha[sha] = stored
        self.compartments[str(stored["asset_id"])] = tuple(sorted(set(compartments)))
        return dict(stored)

    def update_storage_and_processing(self, asset_id: str, **updates: Any) -> dict[str, Any]:
        self.updates.append((asset_id, dict(updates)))
        row = self.by_id[asset_id]
        row.update(updates)
        return dict(row)

    def list_assets(self, *, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        rows = list(self.by_id.values())
        return rows[offset : offset + limit]

    def list_compartments(self, asset_id: str) -> tuple[str, ...]:
        return self.compartments.get(asset_id, ())

    def record_attestation(
        self,
        asset_id: str,
        *,
        attestor_actor: str,
        note: str | None = None,
        audit_event_id: str | None = None,
    ) -> None:
        self.attestations.setdefault(asset_id, []).append(attestor_actor)

    def list_attestations(self, asset_id: str) -> tuple[str, ...]:
        return tuple(self.attestations.get(asset_id, ()))


class _FakeBlobStore:
    def __init__(
        self,
        *,
        preexisting: set[str] | None = None,
        put_result: BlobWriteResult | None = None,
        put_error: Exception | None = None,
        delete_returns: bool = True,
    ) -> None:
        self.objects: dict[str, bytes] = {k: b"existing" for k in (preexisting or set())}
        self.deleted_keys: list[str] = []
        self._put_result = put_result
        self._put_error = put_error
        self._delete_returns = delete_returns

    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        if self._put_error is not None:
            raise self._put_error
        key = f"{expected_sha256[:2]}/{expected_sha256}"
        self.objects[key] = data
        if self._put_result is not None:
            return self._put_result
        return BlobWriteResult(
            storage_status=StorageStatus.PERSISTED,
            storage_backend="fake-durable",
            object_key=key,
            sha256=expected_sha256,
            byte_size=len(data),
            read_back_verified=True,
        )

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        data = self.objects[object_key]
        return BlobReadResult(
            object_key=object_key,
            data=data,
            sha256=hashlib.sha256(data).hexdigest(),
            byte_size=len(data),
        )

    def exists(self, *, object_key: str) -> bool:
        return object_key in self.objects

    def delete(self, *, object_key: str) -> bool:
        self.deleted_keys.append(object_key)
        if not self._delete_returns:
            return False
        return self.objects.pop(object_key, None) is not None

    def acquire_sha256_lock(self, sha256_hex: str) -> Any:
        locks = getattr(self, "_locks", None)
        if locks is None:
            locks = {}
            self._locks = locks
            self._locks_guard = threading.Lock()
        with self._locks_guard:
            lock = locks.setdefault(sha256_hex, threading.Lock())
        self.locked_hashes = getattr(self, "locked_hashes", [])
        self.locked_hashes.append(sha256_hex)
        return lock


class Migration0007AndDomainPurityTest(unittest.TestCase):
    def test_ports_module_remains_pure_without_infra_imports(self) -> None:
        tree = ast.parse(PORTS_PY.read_text(encoding="utf-8"), filename=str(PORTS_PY))
        forbidden = (
            "sqlalchemy",
            "alembic",
            "psycopg",
            "fastapi",
            "pydantic",
            "os",
            "pathlib",
            "urllib",
            "httpx",
            "boto3",
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in forbidden:
                        self.assertFalse(
                            alias.name == bad or alias.name.startswith(bad + "."),
                            f"Forbidden import in ports.py: {alias.name}",
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                for bad in forbidden:
                    self.assertFalse(
                        node.module == bad or node.module.startswith(bad + "."),
                        f"Forbidden from-import in ports.py: {node.module}",
                    )
        self.assertIn("class MediaAssetRepository(Protocol):", PORTS_PY.read_text(encoding="utf-8"))

    def test_migration_0007_constraints_and_reversible_downgrade(self) -> None:
        src = MIGRATION_0007.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(MIGRATION_0007))
        revs: dict[str, Any] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in {"revision", "down_revision"}:
                        revs[target.id] = ast.literal_eval(node.value)
        self.assertEqual(revs["revision"], "0007_media_assets_persistence")
        self.assertEqual(revs["down_revision"], "0006_dossiers_triage")

        sql_literals = [
            node.args[0].value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ]
        self.assertGreaterEqual(len(sql_literals), 18)
        for sql in sql_literals:
            sql_upper = sql.upper()
            self.assertNotIn("CASCADE", sql_upper)
            self.assertNotIn("TEXT[]", sql_upper)
            self.assertNotIn("ARRAY[", sql_upper)
            self.assertNotIn("CREATE TRIGGER", sql_upper)

        for token in (
            "CREATE TABLE IF NOT EXISTS media_assets",
            "CREATE TABLE IF NOT EXISTS media_asset_compartments",
            "CREATE TABLE IF NOT EXISTS media_asset_attestations",
            "CHECK (media_kind IN ('PDF','IMAGE','audio','VIDEO'))",
            "uq_media_assets_sha256",
            "chk_media_assets_object_key_cas",
            "chk_media_assets_persisted_verified",
            "chk_media_assets_synthetic_origin",
            "chk_media_assets_promotion_blocked",
            "CHECK (promotion_allowed = FALSE)",
            "REFERENCES users(id) ON DELETE RESTRICT",
            "REFERENCES task_jobs(id) ON DELETE RESTRICT",
            "REFERENCES audit_events(id) ON DELETE RESTRICT",
            "REFERENCES media_assets(asset_id) ON DELETE RESTRICT",
        ):
            self.assertIn(token, src)

        expected_indexes = re.findall(r"CREATE INDEX IF NOT EXISTS\s+(\w+)", src)
        self.assertEqual(len(expected_indexes), 6)

        downgrade_src = src.split("def downgrade() -> None:", 1)[1]
        drop_positions = [downgrade_src.index(f"DROP INDEX IF EXISTS {idx};") for idx in expected_indexes]
        table_positions = [
            downgrade_src.index("DROP TABLE IF EXISTS media_asset_attestations;"),
            downgrade_src.index("DROP TABLE IF EXISTS media_asset_compartments;"),
            downgrade_src.index("DROP TABLE IF EXISTS media_assets;"),
        ]
        self.assertTrue(max(drop_positions) < min(table_positions))
        self.assertEqual(table_positions, sorted(table_positions))

    def test_models_py_0007_matches_migration_without_polluting_0006_section(self) -> None:
        models_src = MODELS_PY.read_text(encoding="utf-8")
        mig_src = MIGRATION_0007.read_text(encoding="utf-8")

        before_0006 = models_src.split("# Promoted schema 0006_dossiers_triage", 1)[0]
        section_0007 = before_0006.split("# Incremental schema 0007_media_assets_persistence", 1)[1]
        code_only = "\n".join(
            line for line in section_0007.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertEqual(
            re.findall(r'__tablename__\s*=\s*"([^"]+)"', code_only),
            ["media_assets", "media_asset_compartments", "media_asset_attestations"],
        )
        self.assertNotIn("CASCADE", code_only.upper())
        self.assertNotIn("ARRAY(", code_only.upper())
        self.assertNotIn("TEXT[]", code_only.upper())
        self.assertEqual(code_only.count('ondelete="RESTRICT"'), 8)

        for idx in re.findall(r"CREATE INDEX IF NOT EXISTS\s+(\w+)", mig_src):
            self.assertIn(f'Index("{idx}"', section_0007)
        for constraint in re.findall(r"CONSTRAINT\s+(chk_media_asset[a-z_0-9]+|uq_media_assets_sha256|fk_media_asset[a-z_0-9]+)", mig_src):
            self.assertIn(f'name="{constraint}"', section_0007)


class StorageResolverAndSafePersistenceTest(unittest.TestCase):
    def _sample_record(self, data: bytes, asset_id: str = "asset-0123456789abcdef") -> dict[str, Any]:
        sha = hashlib.sha256(data).hexdigest()
        return {
            "asset_id": asset_id,
            "filename": "evidencia.pdf",
            "media_kind": "PDF",
            "asset_origin": "ORIGINAL",
            "storage_status": StorageStatus.PERSISTED.value,
            "storage_backend": "local-durable-cas",
            "object_key": f"{sha[:2]}/{sha}",
            "sha256": sha,
            "byte_size": len(data),
            "read_back_verified": True,
            "processing_status": "STORED",
            "extraction_status": "NOT_CONFIGURED",
            "extractor_mode": "NONE",
            "extractor_name": "unconfigured",
            "extractor_version": "0",
            "classification_rank": 2,
            "promotion_allowed": False,
            "provenance_json": {"source": "upload"},
            "technical_metadata_json": {},
            "created_by_actor": "analista-a",
        }

    def test_assert_no_public_url_blocks_urls_tokens_and_traversal(self) -> None:
        valid_sha = "a" * 64
        assert_no_public_url(f"aa/{valid_sha}")
        for bad in (
            f"https://bucket.example/aa/{valid_sha}",
            f"http://localhost/aa/{valid_sha}",
            f"s3://bucket/aa/{valid_sha}",
            "data:application/pdf;base64,AAAA",
            f"aa/{valid_sha}?token=secret",
            f"aa/{valid_sha}#frag",
            f"../{valid_sha}",
            "bb/" + valid_sha,
            "not-a-hash",
            "",
        ):
            with self.assertRaises(BlobStorageError, msg=f"Should reject {bad!r}"):
                assert_no_public_url(bad)

    def test_resolve_media_blob_store_defaults_ephemeral_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ephem = resolve_media_blob_store({}, default_ephemeral_dir=tmpdir)
            res = ephem.put(data=b"%PDF-1.4\nhello", expected_sha256=hashlib.sha256(b"%PDF-1.4\nhello").hexdigest())
            self.assertEqual(res.storage_status, StorageStatus.EPHEMERAL)
            self.assertTrue(res.read_back_verified)

            with self.assertRaises(BlobStorageError) as ctx_missing:
                resolve_media_blob_store({ENV_MEDIA_STORAGE_BACKEND: "persistent"})
            self.assertEqual(ctx_missing.exception.code, "PERSISTENT_STORAGE_NOT_CONFIGURED")

            with self.assertRaises(BlobStorageError) as ctx_rel:
                resolve_media_blob_store(
                    {
                        ENV_MEDIA_STORAGE_BACKEND: "durable-fs",
                        ENV_MEDIA_PERSISTENT_STORAGE_DIR: "relative/path",
                    }
                )
            self.assertEqual(ctx_rel.exception.code, "INVALID_PERSISTENT_STORAGE_DIR")

            with self.assertRaises(BlobStorageError) as ctx_s3:
                resolve_media_blob_store({ENV_MEDIA_STORAGE_BACKEND: "s3"})
            self.assertEqual(ctx_s3.exception.code, "STORAGE_BACKEND_NOT_CONFIGURED")

            durable_dir = Path(tmpdir) / "durable"
            durable = resolve_media_blob_store(
                {
                    ENV_MEDIA_STORAGE_BACKEND: "persistent",
                    ENV_MEDIA_PERSISTENT_STORAGE_DIR: str(durable_dir),
                }
            )
            self.assertIsInstance(durable, DurableLocalBlobStore)
            payload = b"%PDF-1.4\ndurable-content"
            sha = hashlib.sha256(payload).hexdigest()
            put_res = durable.put(data=payload, expected_sha256=sha)
            self.assertEqual(put_res.storage_status, StorageStatus.PERSISTED)
            self.assertTrue(put_res.read_back_verified)
            self.assertEqual(durable.get(object_key=put_res.object_key, expected_sha256=sha).data, payload)

    def test_assert_verified_write_result_blocks_unverified_persisted(self) -> None:
        sha = "b" * 64
        with self.assertRaises(BlobIntegrityError) as ctx:
            assert_verified_write_result(
                BlobWriteResult(
                    storage_status=StorageStatus.PERSISTED,
                    storage_backend="fake",
                    object_key=f"bb/{sha}",
                    sha256=sha,
                    byte_size=10,
                    read_back_verified=False,
                ),
                expected_sha256=sha,
            )
        self.assertEqual(ctx.exception.code, "PERSISTED_WITHOUT_READ_BACK")

        with self.assertRaises(BlobIntegrityError) as ctx_size:
            assert_verified_write_result(
                BlobWriteResult(
                    storage_status=StorageStatus.PERSISTED,
                    storage_backend="fake",
                    object_key=f"bb/{sha}",
                    sha256=sha,
                    byte_size=10,
                    read_back_verified=True,
                ),
                expected_sha256=sha,
                expected_byte_size=11,
            )
        self.assertEqual(ctx_size.exception.code, "READ_BACK_SIZE_MISMATCH")

    def test_repository_invariant_validator(self) -> None:
        data = b"secret-binary-payload"
        base = self._sample_record(data)
        _validate_asset_persistence_invariants(base)

        bad_cases = [
            ({**base, "promotion_allowed": True}, "AUTO_PROMOTION_FORBIDDEN"),
            ({**base, "promotion_allowed": "true"}, "AUTO_PROMOTION_FORBIDDEN"),
            ({**base, "promotion_allowed": 1}, "AUTO_PROMOTION_FORBIDDEN"),
            ({**base, "read_back_verified": "false"}, "INVALID_READ_BACK_FLAG"),
            ({**base, "read_back_verified": 1}, "INVALID_READ_BACK_FLAG"),
            ({**base, "sha256": "XYZ"}, "INVALID_SHA256"),
            ({**base, "byte_size": 0}, "INVALID_BYTE_SIZE"),
            ({**base, "byte_size": True}, "INVALID_BYTE_SIZE"),
            ({**base, "object_key": f"https://cdn.example/{base['object_key']}"}, "PUBLIC_URL_FORBIDDEN"),
            ({**base, "object_key": f"00/{'0' * 64}"}, "OBJECT_KEY_SHA256_MISMATCH"),
            ({**base, "object_key": None}, "PERSISTED_WITHOUT_READ_BACK"),
            ({**base, "read_back_verified": False}, "PERSISTED_WITHOUT_READ_BACK"),
        ]
        for rec, expected_code in bad_cases:
            with self.assertRaises(BlobStorageError) as ctx:
                _validate_asset_persistence_invariants(rec)
            self.assertEqual(ctx.exception.code, expected_code)

    def test_safe_persistence_happy_path_and_no_raw_bytes_in_audit(self) -> None:
        secret = b"SUPER_SECRET_RAW_PAYLOAD_BYTES"
        record = self._sample_record(secret)
        store = _FakeBlobStore()
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort()

        saved, deduplicated = persist_media_asset_safely(
            asset_record=record,
            data=secret,
            actor="analista-a",
            blob_store=store,
            repository=repo,
            audit_port=audit,
            compartments=("sigint", "alfa"),
        )
        self.assertFalse(deduplicated)
        self.assertEqual(saved["storage_status"], StorageStatus.PERSISTED.value)
        self.assertTrue(saved["read_back_verified"])
        self.assertFalse(saved["promotion_allowed"])
        self.assertEqual(repo.list_compartments(record["asset_id"]), ("alfa", "sigint"))
        self.assertEqual([r.event for r in audit.records], ["MEDIA_RECEIVED", "MEDIA_STORED"])
        self.assertEqual(getattr(store, "locked_hashes", []), [record["sha256"]])
        for entry in audit.records:
            self.assertNotIn("SUPER_SECRET_RAW_PAYLOAD_BYTES", entry.detail)

    def test_acquire_sha256_lock_real_mutual_exclusion_and_fail_closed_missing_lock(self) -> None:
        digest = hashlib.sha256(b"concurrent-media").hexdigest()
        with tempfile.TemporaryDirectory() as tmpdir:
            store = DurableLocalBlobStore(tmpdir)
            active = 0
            max_active = 0
            guard = threading.Lock()
            errors: list[Exception] = []

            def _worker() -> None:
                nonlocal active, max_active
                try:
                    with store.acquire_sha256_lock(digest):
                        with guard:
                            active += 1
                            max_active = max(max_active, active)
                        time.sleep(0.03)
                        with guard:
                            active -= 1
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5)
            self.assertEqual(errors, [])
            self.assertEqual(max_active, 1, "flock acquire_sha256_lock must enforce mutual exclusion")

        class _NoLockStore:
            def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
                raise AssertionError("put must not be called without acquire_sha256_lock")

            def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
                raise AssertionError("get must not be called without acquire_sha256_lock")

            def exists(self, *, object_key: str) -> bool:
                raise AssertionError("exists must not be called without acquire_sha256_lock")

        data = b"lock-required"
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort()
        with self.assertRaises(BlobStorageError) as ctx:
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=_NoLockStore(),
                repository=repo,
                audit_port=audit,
            )
        self.assertEqual(ctx.exception.code, "BLOB_LOCK_NOT_SUPPORTED")
        self.assertEqual(repo.by_id, {})

    def test_safe_persistence_audit_failure_before_write_aborts_fail_closed(self) -> None:
        data = b"payload"
        store = _FakeBlobStore()
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort(fail_on_events={"MEDIA_RECEIVED"})

        with self.assertRaises(CustodyAuditError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store,
                repository=repo,
                audit_port=audit,
            )
        self.assertEqual(store.objects, {})
        self.assertEqual(repo.by_id, {})

    def test_safe_persistence_storage_failure_audits_without_db_row(self) -> None:
        data = b"payload"
        store = _FakeBlobStore(put_error=BlobStorageError("disk full", code="STORAGE_WRITE_FAILED"))
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort()

        with self.assertRaises(BlobStorageError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store,
                repository=repo,
                audit_port=audit,
            )
        self.assertEqual(repo.by_id, {})
        self.assertEqual([r.event for r in audit.records], ["MEDIA_RECEIVED", "MEDIA_STORAGE_FAILED"])

    def test_safe_persistence_compensates_invalid_new_blob_on_integrity_error(self) -> None:
        data = b"corrupt-readback"
        sha = hashlib.sha256(data).hexdigest()
        key = f"{sha[:2]}/{sha}"
        bad_result = BlobWriteResult(
            storage_status=StorageStatus.PERSISTED,
            storage_backend="fake-durable",
            object_key=key,
            sha256=sha,
            byte_size=len(data),
            read_back_verified=False,
        )
        store = _FakeBlobStore(put_result=bad_result)
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort()

        with self.assertRaises(BlobIntegrityError) as ctx:
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store,
                repository=repo,
                audit_port=audit,
            )
        self.assertEqual(ctx.exception.code, "PERSISTED_WITHOUT_READ_BACK")
        self.assertEqual(store.deleted_keys, [key])
        self.assertEqual(repo.by_id, {})
        self.assertEqual(audit.records[-1].event, "MEDIA_STORAGE_COMPENSATED")

        # Never delete a pre-existing object on integrity failure
        store_pre = _FakeBlobStore(preexisting={key}, put_result=bad_result)
        audit_pre = _FakeAuditPort()
        with self.assertRaises(BlobIntegrityError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_pre,
                repository=repo,
                audit_port=audit_pre,
            )
        self.assertEqual(store_pre.deleted_keys, [])
        self.assertIn(key, store_pre.objects)
        self.assertEqual(audit_pre.records[-1].event, "MEDIA_STORAGE_FAILED")

        # Never call delete() on a spoofed URL object_key
        url_result = BlobWriteResult(
            storage_status=StorageStatus.PERSISTED,
            storage_backend="fake-durable",
            object_key=f"https://cdn.example/{key}",
            sha256=sha,
            byte_size=len(data),
            read_back_verified=True,
        )
        store_url = _FakeBlobStore(put_result=url_result)
        audit_url = _FakeAuditPort()
        with self.assertRaises(BlobStorageError) as ctx_url:
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_url,
                repository=repo,
                audit_port=audit_url,
            )
        self.assertEqual(ctx_url.exception.code, "PUBLIC_URL_FORBIDDEN")
        self.assertEqual(store_url.deleted_keys, [])

    def test_safe_persistence_sql_failure_compensates_only_new_blob(self) -> None:
        data = b"new-blob-data"
        sha = hashlib.sha256(data).hexdigest()
        key = f"{sha[:2]}/{sha}"

        # Case 1: Newly written blob must be compensated (deleted)
        store_new = _FakeBlobStore()
        repo_fail = _FakeMediaRepository(fail_save_with=RuntimeError("db down"))
        audit_new = _FakeAuditPort()
        with self.assertRaises(RuntimeError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_new,
                repository=repo_fail,
                audit_port=audit_new,
            )
        self.assertEqual(store_new.deleted_keys, [key])
        self.assertNotIn(key, store_new.objects)
        self.assertEqual(audit_new.records[-1].event, "MEDIA_STORAGE_COMPENSATED")

        # Case 2: Pre-existing blob must NOT be deleted on SQL failure
        store_existing = _FakeBlobStore(preexisting={key})
        audit_existing = _FakeAuditPort()
        with self.assertRaises(RuntimeError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_existing,
                repository=repo_fail,
                audit_port=audit_existing,
            )
        self.assertEqual(store_existing.deleted_keys, [])
        self.assertIn(key, store_existing.objects)

        # Case 3: DB unreachable during compensation check -> skip destructive delete (evidence safety)
        store_db_down = _FakeBlobStore()
        repo_db_down = _FakeMediaRepository(
            fail_save_with=RuntimeError("db timeout"),
            fail_get_sha_with=RuntimeError("db unreachable"),
        )
        audit_db_down = _FakeAuditPort()
        with self.assertRaises(RuntimeError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_db_down,
                repository=repo_db_down,
                audit_port=audit_db_down,
            )
        self.assertEqual(store_db_down.deleted_keys, [])
        self.assertIn(key, store_db_down.objects)
        self.assertEqual(audit_db_down.records[-1].event, "MEDIA_STORAGE_FAILED")
        self.assertIn("delete_skipped_safety=true", audit_db_down.records[-1].detail)

        # Case 4: Another worker committed canonical SHA-256 row during SQL error -> never delete
        store_race_win = _FakeBlobStore()
        canonical = self._sample_record(data, asset_id="asset-dddddddddddddddd")

        class _RaceCommitRepo(_FakeMediaRepository):
            def save_received_asset(self, record: dict[str, Any], *, compartments: tuple[str, ...] = ()) -> dict[str, Any]:
                self.by_sha[str(record["sha256"]).lower()] = canonical
                raise RuntimeError("transient connection drop after commit")

        repo_race_win = _RaceCommitRepo()
        audit_race_win = _FakeAuditPort()
        with self.assertRaises(RuntimeError):
            persist_media_asset_safely(
                asset_record=self._sample_record(data),
                data=data,
                actor="analista-a",
                blob_store=store_race_win,
                repository=repo_race_win,
                audit_port=audit_race_win,
            )
        self.assertEqual(store_race_win.deleted_keys, [])
        self.assertIn(key, store_race_win.objects)
        self.assertEqual(audit_race_win.records[-1].event, "MEDIA_STORAGE_FAILED")
        self.assertIn("delete_skipped_safety=true", audit_race_win.records[-1].detail)

    def test_safe_persistence_post_write_audit_failure_compensates_and_marks_row(self) -> None:
        data = b"post-audit-fail"
        rec = self._sample_record(data)
        store = _FakeBlobStore()
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort(fail_on_events={"MEDIA_STORED"})

        with self.assertRaises(CustodyAuditError):
            persist_media_asset_safely(
                asset_record=rec,
                data=data,
                actor="analista-a",
                blob_store=store,
                repository=repo,
                audit_port=audit,
            )
        self.assertEqual(store.deleted_keys, [rec["object_key"]])
        self.assertEqual(repo.updates[-1][1]["processing_status"], "COMPENSATED")
        self.assertEqual(repo.updates[-1][1]["storage_status"], StorageStatus.FAILED.value)
        self.assertFalse(repo.updates[-1][1]["read_back_verified"])
        self.assertIsNone(repo.updates[-1][1]["object_key"])

        # If delete fails, row must be marked FAILED (not COMPENSATED) and retain object_key
        store_no_del = _FakeBlobStore(delete_returns=False)
        repo_no_del = _FakeMediaRepository()
        audit_no_del = _FakeAuditPort(fail_on_events={"MEDIA_STORED"})
        with self.assertRaises(CustodyAuditError):
            persist_media_asset_safely(
                asset_record=rec,
                data=data,
                actor="analista-a",
                blob_store=store_no_del,
                repository=repo_no_del,
                audit_port=audit_no_del,
            )
        self.assertEqual(repo_no_del.updates[-1][1]["processing_status"], "FAILED")
        self.assertEqual(repo_no_del.updates[-1][1]["storage_status"], StorageStatus.FAILED.value)
        self.assertNotIn("object_key", repo_no_del.updates[-1][1])

    def test_safe_persistence_dedup_and_race_winner_preserved(self) -> None:
        data = b"duplicate-content"
        canonical = self._sample_record(data, asset_id="asset-aaaaaaaaaaaaaaaa")
        store = _FakeBlobStore()
        repo = _FakeMediaRepository()
        audit = _FakeAuditPort()

        repo.save_received_asset(canonical)
        saved, deduplicated = persist_media_asset_safely(
            asset_record=self._sample_record(data, asset_id="asset-bbbbbbbbbbbbbbbb"),
            data=data,
            actor="analista-b",
            blob_store=store,
            repository=repo,
            audit_port=audit,
        )
        self.assertTrue(deduplicated)
        self.assertEqual(saved["asset_id"], canonical["asset_id"])
        self.assertEqual(store.objects, {})
        self.assertEqual(audit.records[-1].event, "MEDIA_DUPLICATE_DETECTED")

        # Race condition: repository returns another winner on save
        repo_race = _FakeMediaRepository(existing_on_save=canonical)
        store_race = _FakeBlobStore()
        audit_race = _FakeAuditPort()
        saved_race, dedup_race = persist_media_asset_safely(
            asset_record=self._sample_record(data, asset_id="asset-cccccccccccccccc"),
            data=data,
            actor="analista-c",
            blob_store=store_race,
            repository=repo_race,
            audit_port=audit_race,
        )
        self.assertTrue(dedup_race)
        self.assertEqual(saved_race["asset_id"], canonical["asset_id"])
        self.assertEqual(store_race.deleted_keys, [])
        self.assertEqual(audit_race.records[-1].event, "MEDIA_DUPLICATE_DETECTED")


if __name__ == "__main__":
    unittest.main()
