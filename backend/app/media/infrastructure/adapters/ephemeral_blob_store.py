"""Ephemeral local filesystem blob store adapter (CAS layout by SHA-256).

Always reports `StorageStatus.EPHEMERAL` and never claims durable persistence.
Performs mandatory read-back verification (length + SHA-256) on every write and read.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from ...domain.contracts import (
    BlobIntegrityError,
    BlobReadResult,
    BlobStorageError,
    BlobWriteResult,
    StorageStatus,
)
from ...domain.policies import DEFAULT_MAX_PDF_BYTES, is_valid_sha256_hex


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EphemeralLocalBlobStore:
    """Content-addressable temporary local store strictly confined to `base_dir`."""

    backend_name = "local-ephemeral-fs"

    def __init__(
        self,
        base_dir: str | Path,
        *,
        max_bytes: int = DEFAULT_MAX_PDF_BYTES,
    ) -> None:
        self._base_dir = Path(os.path.realpath(str(base_dir)))
        self._base_dir.mkdir(parents=True, exist_ok=True)
        self._max_bytes = max_bytes

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def _resolve_confined(self, object_key: str) -> Path:
        if not isinstance(object_key, str) or not object_key or "\x00" in object_key:
            raise BlobStorageError("Chave de objecto inválida.", code="INVALID_OBJECT_KEY")
        parts = object_key.split("/")
        if len(parts) != 2 or not is_valid_sha256_hex(parts[1]) or parts[0] != parts[1][:2]:
            raise BlobStorageError(
                "Formato de chave de objecto inválido (esperado <prefixo>/<sha256>).",
                code="INVALID_OBJECT_KEY",
            )
        candidate = Path(os.path.realpath(str(self._base_dir / parts[0] / parts[1])))
        base_str = str(self._base_dir)
        cand_str = str(candidate)
        if not cand_str.startswith(base_str + os.sep):
            raise BlobStorageError(
                "Acesso bloqueado fora do directório de armazenamento.",
                code="PATH_TRAVERSAL_BLOCKED",
            )
        return candidate

    def _object_key_for_hash(self, sha256_hex: str) -> str:
        return f"{sha256_hex[:2]}/{sha256_hex}"

    def put(self, *, data: bytes, expected_sha256: str) -> BlobWriteResult:
        if not is_valid_sha256_hex(expected_sha256):
            raise BlobStorageError("SHA-256 esperado inválido.", code="INVALID_SHA256")
        if len(data) == 0:
            raise BlobStorageError("Conteúdo vazio não pode ser armazenado.", code="EMPTY_BLOB")
        if len(data) > self._max_bytes:
            raise BlobStorageError(
                f"Conteúdo excede o limite de armazenamento ({self._max_bytes} bytes).",
                code="BLOB_TOO_LARGE",
            )

        actual_sha256 = _sha256_hex(data)
        if actual_sha256 != expected_sha256:
            raise BlobIntegrityError(
                "SHA-256 dos bytes recebidos diverge do valor esperado antes da gravação.",
                code="SHA256_MISMATCH",
            )

        object_key = self._object_key_for_hash(actual_sha256)
        target = self._resolve_confined(object_key)
        tmp_path: Path | None = None
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".sinse-tmp-", dir=str(target.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                raise
            os.replace(str(tmp_path), str(target))
            tmp_path = None
        except BlobStorageError:
            raise
        except OSError as exc:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise BlobStorageError(
                f"Falha ao gravar objecto em armazenamento efémero: {exc.__class__.__name__}.",
                code="STORAGE_WRITE_FAILED",
            ) from exc

        # Mandatory read-back verification before declaring even EPHEMERAL storage success.
        read_back = self.get(object_key=object_key, expected_sha256=expected_sha256)
        if read_back.byte_size != len(data):
            raise BlobIntegrityError(
                "Tamanho lido no read-back diverge dos bytes originais.",
                code="READ_BACK_SIZE_MISMATCH",
            )
        return BlobWriteResult(
            storage_status=StorageStatus.EPHEMERAL,
            storage_backend=self.backend_name,
            object_key=object_key,
            sha256=read_back.sha256,
            byte_size=read_back.byte_size,
            read_back_verified=True,
        )

    def get(self, *, object_key: str, expected_sha256: str | None = None) -> BlobReadResult:
        if expected_sha256 is not None and not is_valid_sha256_hex(expected_sha256):
            raise BlobStorageError("SHA-256 esperado inválido.", code="INVALID_SHA256")
        target = self._resolve_confined(object_key)
        try:
            data = target.read_bytes()
        except FileNotFoundError as exc:
            raise BlobStorageError("Objecto não encontrado no armazenamento.", code="BLOB_NOT_FOUND") from exc
        except OSError as exc:
            raise BlobStorageError(
                f"Falha ao ler objecto do armazenamento: {exc.__class__.__name__}.",
                code="STORAGE_READ_FAILED",
            ) from exc

        actual_sha256 = _sha256_hex(data)
        key_sha256 = object_key.split("/")[1]
        if actual_sha256 != key_sha256:
            raise BlobIntegrityError(
                "Integridade comprometida: SHA-256 do read-back diverge da chave do objecto.",
                code="READ_BACK_SHA256_MISMATCH",
            )
        if expected_sha256 is not None and actual_sha256 != expected_sha256:
            raise BlobIntegrityError(
                "Integridade comprometida: SHA-256 do read-back diverge do hash esperado.",
                code="READ_BACK_SHA256_MISMATCH",
            )
        return BlobReadResult(
            object_key=object_key,
            data=data,
            sha256=actual_sha256,
            byte_size=len(data),
        )

    def exists(self, *, object_key: str) -> bool:
        try:
            target = self._resolve_confined(object_key)
        except BlobStorageError:
            return False
        return target.is_file()

    def delete(self, *, object_key: str) -> bool:
        """Compensating removal for uncommitted ephemeral blobs strictly inside base_dir."""
        target = self._resolve_confined(object_key)
        try:
            if target.is_file():
                target.unlink()
                return True
        except OSError:
            return False
        return False

    def acquire_sha256_lock(self, sha256_hex: str):
        """Return a cross-process advisory flock context manager confined to base_dir/.locks."""
        import contextlib
        import fcntl

        if not is_valid_sha256_hex(sha256_hex):
            raise BlobStorageError("SHA-256 inválido para lock.", code="INVALID_SHA256")
        locks_dir = self._base_dir / ".locks"
        locks_dir.mkdir(parents=True, exist_ok=True)
        lock_path = Path(os.path.realpath(str(locks_dir / f"{sha256_hex}.lock")))
        if not str(lock_path).startswith(str(self._base_dir) + os.sep):
            raise BlobStorageError("Caminho de lock fora do directório permitido.", code="PATH_TRAVERSAL_BLOCKED")

        @contextlib.contextmanager
        def _lock_ctx():
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

        return _lock_ctx()
