"""Storage backend resolver, durable local CAS adapter, and safe non-2PC persistence coordinator.

Enforces fail-closed invariants:
- Default backend is explicitly labeled `StorageStatus.EPHEMERAL` (never claims persistence).
- Persistent backend is enabled ONLY when explicitly configured AND verified writable via probe.
- Every write performs mandatory read-back verification (byte length + SHA-256) before returning.
- Object keys are strictly private content-addressable keys (`<2hex>/<sha256>`); public URLs are forbidden.
- SQL + object storage writes are NEVER assumed atomic (no fake 2PC); partial failures trigger
  explicit compensation and recoverable status tracking, while audit failures abort fail-closed.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from ...domain.contracts import (
    BlobIntegrityError,
    BlobReadResult,
    BlobStorageError,
    BlobWriteResult,
    CustodyAuditError,
    CustodyAuditRecord,
    StorageStatus,
)
from ...domain.policies import DEFAULT_MAX_PDF_BYTES, is_valid_sha256_hex
from ...domain.ports import CustodyAuditPort, MediaAssetRepository, MediaBlobStore
from .ephemeral_blob_store import EphemeralLocalBlobStore

ENV_MEDIA_STORAGE_BACKEND = "MEDIA_STORAGE_BACKEND"
ENV_MEDIA_PERSISTENT_STORAGE_DIR = "MEDIA_PERSISTENT_STORAGE_DIR"
ENV_MEDIA_EPHEMERAL_STORAGE_DIR = "MEDIA_EPHEMERAL_STORAGE_DIR"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def assert_no_public_url(object_key: str) -> None:
    """Reject URLs, presigned links, query tokens, or anything outside private CAS layout."""
    if not isinstance(object_key, str) or not object_key or "\x00" in object_key:
        raise BlobStorageError("Chave de objecto inválida.", code="INVALID_OBJECT_KEY")
    lowered = object_key.strip().lower()
    if (
        "://" in lowered
        or lowered.startswith("http")
        or lowered.startswith("data:")
        or "?" in object_key
        or "#" in object_key
    ):
        raise BlobStorageError(
            "URLs públicas ou pré-assinadas são proibidas para activos protegidos.",
            code="PUBLIC_URL_FORBIDDEN",
        )
    parts = object_key.split("/")
    if len(parts) != 2 or not is_valid_sha256_hex(parts[1]) or parts[0] != parts[1][:2]:
        raise BlobStorageError(
            "Formato de chave de objecto inválido (esperado <prefixo>/<sha256>).",
            code="INVALID_OBJECT_KEY",
        )


def assert_verified_write_result(
    result: BlobWriteResult,
    *,
    expected_sha256: str,
    expected_byte_size: int | None = None,
) -> None:
    """Never accept `PERSISTED` without verified read-back integrity and private CAS key."""
    assert_no_public_url(result.object_key)
    if result.storage_status == StorageStatus.PERSISTED and not result.read_back_verified:
        raise BlobIntegrityError(
            "Proibido marcar activo como PERSISTED sem verificação de read-back.",
            code="PERSISTED_WITHOUT_READ_BACK",
        )
    if result.sha256 != expected_sha256 or result.byte_size <= 0:
        raise BlobIntegrityError(
            "Integridade do read-back diverge do SHA-256 ou tamanho esperado.",
            code="READ_BACK_SHA256_MISMATCH",
        )
    if expected_byte_size is not None and result.byte_size != expected_byte_size:
        raise BlobIntegrityError(
            "Tamanho verificado no read-back diverge dos bytes enviados.",
            code="READ_BACK_SIZE_MISMATCH",
        )


class DurableLocalBlobStore(EphemeralLocalBlobStore):
    """Durable local CAS store enabled only when explicitly configured and probe-verified.

    Reuses the confined atomic write + mandatory fsync + read-back verification of
    `EphemeralLocalBlobStore`, reporting `StorageStatus.PERSISTED` only after read-back succeeds.
    """

    backend_name = "local-durable-cas"

    def __init__(
        self,
        base_dir: str | Path,
        *,
        max_bytes: int = DEFAULT_MAX_PDF_BYTES,
    ) -> None:
        raw_path = Path(str(base_dir))
        if not raw_path.is_absolute():
            raise BlobStorageError(
                "MEDIA_PERSISTENT_STORAGE_DIR deve ser um caminho absoluto.",
                code="INVALID_PERSISTENT_STORAGE_DIR",
            )
        super().__init__(raw_path, max_bytes=max_bytes)
        self._verify_writable_probe()

    def _verify_writable_probe(self) -> None:
        """Fail closed unless directory supports durable write, fsync, read-back, and unlink."""
        probe_bytes = b"sinse-durable-storage-probe"
        probe_sha = hashlib.sha256(probe_bytes).hexdigest()
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".sinse-probe-", dir=str(self._base_dir))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(probe_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            read_bytes = tmp_path.read_bytes()
            if hashlib.sha256(read_bytes).hexdigest() != probe_sha:
                raise BlobIntegrityError(
                    "Falha na verificação de integridade do armazenamento persistente.",
                    code="PERSISTENT_STORAGE_PROBE_FAILED",
                )
        except BlobStorageError:
            raise
        except OSError as exc:
            raise BlobStorageError(
                f"Armazenamento persistente indisponível ({exc.__class__.__name__}).",
                code="PERSISTENT_STORAGE_PROBE_FAILED",
            ) from exc
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        ephemeral_result = super().put(data=data, expected_sha256=expected_sha256)
        assert_no_public_url(ephemeral_result.object_key)
        if not ephemeral_result.read_back_verified:
            raise BlobIntegrityError(
                "Read-back obrigatório não verificado no armazenamento persistente.",
                code="PERSISTED_WITHOUT_READ_BACK",
            )
        # Ensure CAS directory entry for the atomic rename is flushed to durable storage.
        parent_dir = self._resolve_confined(ephemeral_result.object_key).parent
        dir_fd: int | None = None
        try:
            dir_fd = os.open(str(parent_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            os.fsync(dir_fd)
        except OSError as exc:
            raise BlobStorageError(
                f"Falha ao sincronizar directório persistente ({exc.__class__.__name__}).",
                code="STORAGE_FSYNC_FAILED",
            ) from exc
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
        return BlobWriteResult(
            storage_status=StorageStatus.PERSISTED,
            storage_backend=self.backend_name,
            object_key=ephemeral_result.object_key,
            sha256=ephemeral_result.sha256,
            byte_size=ephemeral_result.byte_size,
            read_back_verified=True,
        )

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        assert_no_public_url(object_key)
        return super().get(object_key=object_key, expected_sha256=expected_sha256)


def resolve_media_blob_store(
    env: Mapping[str, str] | None = None,
    *,
    default_ephemeral_dir: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_PDF_BYTES,
) -> MediaBlobStore:
    """Resolve configured blob store strictly without silent fallbacks.

    - Absent or `"ephemeral"` -> `EphemeralLocalBlobStore` (explicitly `EPHEMERAL`).
    - `"durable-fs"` or `"persistent"` -> `DurableLocalBlobStore` (requires absolute writable
      `MEDIA_PERSISTENT_STORAGE_DIR`).
    - Any other value (including `"s3"` / `"minio"` without an active adapter) -> fails closed.
    """
    source = os.environ if env is None else env
    raw_backend = source.get(ENV_MEDIA_STORAGE_BACKEND)
    backend = (raw_backend or "ephemeral").strip().lower()

    if backend == "ephemeral":
        ephem_dir = (
            source.get(ENV_MEDIA_EPHEMERAL_STORAGE_DIR)
            or (str(default_ephemeral_dir) if default_ephemeral_dir is not None else None)
            or os.path.join(tempfile.gettempdir(), "sinse-media-ephemeral")
        )
        return EphemeralLocalBlobStore(ephem_dir, max_bytes=max_bytes)

    if backend in {"durable-fs", "persistent"}:
        persistent_dir = (source.get(ENV_MEDIA_PERSISTENT_STORAGE_DIR) or "").strip()
        if not persistent_dir:
            raise BlobStorageError(
                "Armazenamento persistente não configurado (MEDIA_PERSISTENT_STORAGE_DIR ausente).",
                code="PERSISTENT_STORAGE_NOT_CONFIGURED",
            )
        return DurableLocalBlobStore(persistent_dir, max_bytes=max_bytes)

    raise BlobStorageError(
        f"Backend de armazenamento não suportado ou não configurado: '{backend}'.",
        code="STORAGE_BACKEND_NOT_CONFIGURED",
    )


def _safe_compensate_delete(blob_store: MediaBlobStore, object_key: str) -> bool:
    delete_fn: Callable[..., Any] | None = getattr(blob_store, "delete", None)
    if not callable(delete_fn):
        return False
    try:
        return bool(delete_fn(object_key=object_key))
    except Exception:
        return False


def persist_media_asset_safely(
    *,
    asset_record: dict[str, Any],
    data: bytes,
    actor: str,
    blob_store: MediaBlobStore,
    repository: MediaAssetRepository,
    audit_port: CustodyAuditPort,
    compartments: tuple[str, ...] = (),
) -> tuple[dict[str, Any], bool]:
    """Coordinate audit, blob store, and SQL metadata without claiming cross-store 2PC.

    Returns `(saved_record, deduplicated)`.
    Never logs raw bytes or sensitive content. Never auto-promotes (`promotion_allowed = False`).
    """
    asset_id = str(asset_record["asset_id"])
    sha256 = str(asset_record["sha256"]).lower()
    if not is_valid_sha256_hex(sha256):
        raise BlobStorageError("SHA-256 inválido para persistência.", code="INVALID_SHA256")
    if len(data) <= 0:
        raise BlobStorageError("Conteúdo vazio não pode ser persistido.", code="EMPTY_BLOB")

    # 1. Fail-closed audit BEFORE touching storage or DB.
    audit_port.record(
        CustodyAuditRecord(
            event="MEDIA_RECEIVED",
            actor=actor,
            outcome="ALLOWED",
            asset_id=asset_id,
            detail=f"sha256={sha256} bytes={len(data)}",
            timestamp_utc=_utc_now_iso(),
        )
    )

    def _require_sha256_lock(store: MediaBlobStore, digest: str) -> Any:
        lock_fn = getattr(store, "acquire_sha256_lock", None)
        if not callable(lock_fn):
            raise BlobStorageError(
                "Adaptador de armazenamento não implementa acquire_sha256_lock obrigatório.",
                code="BLOB_LOCK_NOT_SUPPORTED",
            )
        return lock_fn(digest)

    def _can_delete_uncommitted_blob() -> tuple[bool, bool]:
        """Return (safe_to_delete, delete_skipped_safety)."""
        try:
            canonical_row = repository.get_by_sha256(sha256)
            if canonical_row is not None:
                return False, True
            return True, False
        except Exception:
            return False, True

    # Acquire real SHA-256 advisory lock (fail-closed if unsupported) to eliminate
    # local TOCTOU races between dedup lookup, exists(), put(), and SQL commit.
    with _require_sha256_lock(blob_store, sha256):
        # 2. Deterministic SHA-256 deduplication check (never duplicates blob or SQL row).
        existing = repository.get_by_sha256(sha256)
        if existing is not None:
            audit_port.record(
                CustodyAuditRecord(
                    event="MEDIA_DUPLICATE_DETECTED",
                    actor=actor,
                    outcome="INFO",
                    asset_id=str(existing["asset_id"]),
                    detail=f"sha256={sha256} status={existing['storage_status']}",
                    timestamp_utc=_utc_now_iso(),
                )
            )
            return existing, True

        # 3. Write bytes with mandatory read-back verification before marking stored.
        object_key_hint = f"{sha256[:2]}/{sha256}"
        existed_in_store = blob_store.exists(object_key=object_key_hint)
        write_result: BlobWriteResult | None = None
        try:
            write_result = blob_store.put(data=data, expected_sha256=sha256)
            assert_verified_write_result(
                write_result,
                expected_sha256=sha256,
                expected_byte_size=len(data),
            )
        except BlobStorageError as exc:
            compensated = False
            skipped_safety = False
            if write_result is not None and not existed_in_store:
                try:
                    assert_no_public_url(write_result.object_key)
                    safe_to_del, skipped_safety = _can_delete_uncommitted_blob()
                    if safe_to_del:
                        compensated = _safe_compensate_delete(blob_store, write_result.object_key)
                except BlobStorageError:
                    skipped_safety = True
            audit_port.record(
                CustodyAuditRecord(
                    event="MEDIA_STORAGE_COMPENSATED" if compensated else "MEDIA_STORAGE_FAILED",
                    actor=actor,
                    outcome="INFO" if compensated else "DENIED",
                    asset_id=asset_id,
                    detail=(
                        f"sha256={sha256} code={exc.code} "
                        f"compensated={str(compensated).lower()} "
                        f"delete_skipped_safety={str(skipped_safety).lower()}"
                    ),
                    timestamp_utc=_utc_now_iso(),
                )
            )
            raise

        record_to_save = {
            **asset_record,
            "sha256": sha256,
            "byte_size": write_result.byte_size,
            "storage_status": write_result.storage_status.value,
            "storage_backend": write_result.storage_backend,
            "object_key": write_result.object_key,
            "read_back_verified": bool(write_result.read_back_verified),
            "processing_status": "STORED",
            "promotion_allowed": False,
        }

        # 4. Persist metadata in SQL (compensate newly written blob on SQL failure — no fake 2PC).
        try:
            saved = repository.save_received_asset(record_to_save, compartments=compartments)
        except Exception as db_exc:
            compensated = False
            canonical_exists_or_unknown = False
            if not existed_in_store:
                # Never delete a blob if another concurrent worker committed the canonical SHA-256 row,
                # or if the DB cannot confirm absence (fail safe against evidence loss).
                safe_to_del, canonical_exists_or_unknown = _can_delete_uncommitted_blob()
                if safe_to_del:
                    compensated = _safe_compensate_delete(blob_store, write_result.object_key)
            try:
                audit_port.record(
                    CustodyAuditRecord(
                        event="MEDIA_STORAGE_COMPENSATED" if compensated else "MEDIA_STORAGE_FAILED",
                        actor=actor,
                        outcome="INFO" if compensated else "DENIED",
                        asset_id=asset_id,
                        detail=(
                            f"sha256={sha256} db_error={db_exc.__class__.__name__} "
                            f"compensated={str(compensated).lower()} "
                            f"delete_skipped_safety={str(canonical_exists_or_unknown).lower()}"
                        ),
                        timestamp_utc=_utc_now_iso(),
                    )
                )
            except CustodyAuditError:
                raise
            raise

    deduplicated = str(saved["asset_id"]) != asset_id
    if deduplicated:
        # Another worker won the SHA-256 unique race; keep canonical blob intact.
        audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_DUPLICATE_DETECTED",
                actor=actor,
                outcome="INFO",
                asset_id=str(saved["asset_id"]),
                detail=f"sha256={sha256} status={saved['storage_status']}",
                timestamp_utc=_utc_now_iso(),
            )
        )
        return saved, True

    # 5. Final fail-closed audit for MEDIA_STORED.
    try:
        audit_port.record(
            CustodyAuditRecord(
                event="MEDIA_STORED",
                actor=actor,
                outcome="ALLOWED",
                asset_id=str(saved["asset_id"]),
                detail=(
                    f"sha256={sha256} backend={write_result.storage_backend} "
                    f"status={write_result.storage_status.value} "
                    f"read_back={str(write_result.read_back_verified).lower()}"
                ),
                timestamp_utc=_utc_now_iso(),
            )
        )
    except CustodyAuditError:
        compensated = False
        if not existed_in_store:
            compensated = _safe_compensate_delete(blob_store, write_result.object_key)
        update_fields: dict[str, Any] = {
            "storage_status": StorageStatus.FAILED.value,
            "processing_status": "COMPENSATED" if compensated else "FAILED",
            "read_back_verified": False,
            "error_code": "AUDIT_LOG_FAILED",
            "error_detail": "Falha fail-closed ao auditar armazenamento do activo.",
        }
        if compensated:
            update_fields["object_key"] = None
        try:
            repository.update_storage_and_processing(str(saved["asset_id"]), **update_fields)
        except Exception:
            pass
        raise

    return saved, False
