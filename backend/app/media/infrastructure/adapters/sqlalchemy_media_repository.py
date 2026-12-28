"""SQLAlchemy repository adapter implementing MediaAssetRepository (schema 0007).

Enforces invariants before SQL writes (mirrored by PostgreSQL CHECK constraints):
- Never sets `promotion_allowed = True`.
- Never stores `storage_status = 'PERSISTED'` without a verified CAS `object_key` and
  `read_back_verified = True`.
- Never accepts public URLs as `object_key`.
- Resolves SHA-256 uniqueness conflicts deterministically by returning the canonical row.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable

from ...domain.contracts import BlobIntegrityError, BlobStorageError, StorageStatus
from ...domain.policies import is_valid_sha256_hex
from .storage_resolver import assert_no_public_url

_ALLOWED_UPDATE_FIELDS = frozenset(
    {
        "storage_status",
        "storage_backend",
        "object_key",
        "read_back_verified",
        "processing_status",
        "extraction_status",
        "ocr_status",
        "transcription_status",
        "extractor_mode",
        "extractor_name",
        "extractor_version",
        "technical_metadata_json",
        "provenance_json",
        "error_code",
        "error_detail",
        "job_id",
        "received_audit_event_id",
        "stored_audit_event_id",
        "finished_at_utc",
    }
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _validate_asset_persistence_invariants(record: dict[str, Any]) -> None:
    raw_promotion = record.get("promotion_allowed")
    if raw_promotion is not None and raw_promotion is not False:
        raise BlobStorageError(
            "Promoção automática é proibida na Etapa 1 (promotion_allowed deve ser False).",
            code="AUTO_PROMOTION_FORBIDDEN",
        )
    sha256 = str(record.get("sha256", "")).lower()
    if not is_valid_sha256_hex(sha256):
        raise BlobStorageError("SHA-256 inválido.", code="INVALID_SHA256")
    byte_size = record.get("byte_size")
    if not isinstance(byte_size, int) or isinstance(byte_size, bool) or byte_size <= 0:
        raise BlobStorageError("byte_size deve ser inteiro positivo.", code="INVALID_BYTE_SIZE")
    object_key = record.get("object_key")
    if object_key is not None:
        assert_no_public_url(str(object_key))
        if str(object_key) != f"{sha256[:2]}/{sha256}":
            raise BlobIntegrityError(
                "object_key CAS diverge do SHA-256 do activo.",
                code="OBJECT_KEY_SHA256_MISMATCH",
            )
    storage_status = str(record.get("storage_status", ""))
    raw_rbv = record.get("read_back_verified", False)
    if not isinstance(raw_rbv, bool):
        raise BlobIntegrityError(
            "read_back_verified deve ser booleano estrito.",
            code="INVALID_READ_BACK_FLAG",
        )
    read_back_verified = raw_rbv
    if storage_status == StorageStatus.PERSISTED.value:
        if object_key is None or not read_back_verified:
            raise BlobIntegrityError(
                "Proibido persistir storage_status='PERSISTED' sem object_key CAS e read_back_verified=True.",
                code="PERSISTED_WITHOUT_READ_BACK",
            )


def _row_to_dict(row: Any) -> dict[str, Any]:
    return {
        "asset_id": row.asset_id,
        "filename": row.filename,
        "media_kind": row.media_kind,
        "asset_origin": row.asset_origin,
        "storage_status": row.storage_status,
        "storage_backend": row.storage_backend,
        "object_key": row.object_key,
        "sha256": row.sha256,
        "byte_size": int(row.byte_size),
        "mime_verified": row.mime_verified,
        "read_back_verified": bool(row.read_back_verified),
        "processing_status": row.processing_status,
        "extraction_status": row.extraction_status,
        "ocr_status": row.ocr_status,
        "transcription_status": row.transcription_status,
        "extractor_mode": row.extractor_mode,
        "extractor_name": row.extractor_name,
        "extractor_version": row.extractor_version,
        "classification_rank": int(row.classification_rank),
        "is_synthetic": bool(row.is_synthetic),
        "promotion_allowed": bool(row.promotion_allowed),
        "provenance_json": dict(row.provenance_json or {}),
        "technical_metadata_json": dict(row.technical_metadata_json or {}),
        "error_code": row.error_code,
        "error_detail": row.error_detail,
        "created_by_user_id": str(row.created_by_user_id) if row.created_by_user_id else None,
        "created_by_actor": row.created_by_actor,
        "job_id": str(row.job_id) if row.job_id else None,
        "received_audit_event_id": (
            str(row.received_audit_event_id) if row.received_audit_event_id else None
        ),
        "stored_audit_event_id": (
            str(row.stored_audit_event_id) if row.stored_audit_event_id else None
        ),
        "received_at_utc": row.received_at_utc.isoformat() if row.received_at_utc else None,
        "updated_at_utc": row.updated_at_utc.isoformat() if row.updated_at_utc else None,
        "finished_at_utc": row.finished_at_utc.isoformat() if row.finished_at_utc else None,
    }


def _to_uuid(value: Any) -> uuid.UUID | None:
    if value is None:
        return None
    if isinstance(value, uuid.UUID):
        return value
    text = str(value).strip()
    return uuid.UUID(text) if text else None


class SqlAlchemyMediaAssetRepository:
    """PostgreSQL/SQLAlchemy adapter for schema 0007 media tables."""

    def __init__(self, session_factory: Callable[[], Any]) -> None:
        self._session_factory = session_factory

    def get_by_asset_id(self, asset_id: str) -> dict[str, Any] | None:
        from sqlalchemy import select
        from ....models import MediaAssetModel

        session = self._session_factory()
        try:
            row = session.execute(
                select(MediaAssetModel).where(MediaAssetModel.asset_id == asset_id.strip())
            ).scalar_one_or_none()
            return _row_to_dict(row) if row is not None else None
        finally:
            session.close()

    def get_by_sha256(self, sha256: str) -> dict[str, Any] | None:
        from sqlalchemy import select
        from ....models import MediaAssetModel

        norm_sha = sha256.strip().lower()
        if not is_valid_sha256_hex(norm_sha):
            return None
        session = self._session_factory()
        try:
            row = session.execute(
                select(MediaAssetModel).where(MediaAssetModel.sha256 == norm_sha)
            ).scalar_one_or_none()
            return _row_to_dict(row) if row is not None else None
        finally:
            session.close()

    def save_received_asset(
        self,
        record: dict[str, Any],
        *,
        compartments: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        from sqlalchemy import select
        from sqlalchemy.exc import IntegrityError
        from ....models import MediaAssetCompartmentModel, MediaAssetModel

        _validate_asset_persistence_invariants(record)
        norm_sha = str(record["sha256"]).lower()
        asset_origin = str(record["asset_origin"])
        now = _utc_now()
        session = self._session_factory()
        try:
            row = MediaAssetModel(
                asset_id=str(record["asset_id"]),
                filename=str(record["filename"])[:220],
                media_kind=str(record.get("media_kind", "PDF")),
                asset_origin=asset_origin,
                storage_status=str(record["storage_status"]),
                storage_backend=str(record["storage_backend"])[:64],
                object_key=record.get("object_key"),
                sha256=norm_sha,
                byte_size=int(record["byte_size"]),
                mime_verified=record.get("mime_verified"),
                read_back_verified=bool(record.get("read_back_verified", False)),
                processing_status=str(record.get("processing_status", "STORED")),
                extraction_status=str(record.get("extraction_status", "NOT_CONFIGURED")),
                ocr_status=record.get("ocr_status"),
                transcription_status=record.get("transcription_status"),
                extractor_mode=str(record.get("extractor_mode", "NONE")),
                extractor_name=str(record.get("extractor_name", "unconfigured"))[:80],
                extractor_version=str(record.get("extractor_version", "0"))[:40],
                classification_rank=int(record.get("classification_rank", 1)),
                is_synthetic=(asset_origin == "SYNTHETIC"),
                promotion_allowed=False,
                provenance_json=dict(record.get("provenance_json") or {}),
                technical_metadata_json=dict(record.get("technical_metadata_json") or {}),
                error_code=record.get("error_code"),
                error_detail=(
                    str(record["error_detail"])[:500] if record.get("error_detail") else None
                ),
                created_by_user_id=_to_uuid(record.get("created_by_user_id")),
                created_by_actor=str(record["created_by_actor"])[:120],
                job_id=_to_uuid(record.get("job_id")),
                received_audit_event_id=_to_uuid(record.get("received_audit_event_id")),
                stored_audit_event_id=_to_uuid(record.get("stored_audit_event_id")),
                received_at_utc=now,
                updated_at_utc=now,
            )
            session.add(row)
            session.flush()
            for comp in sorted({c.strip().upper() for c in compartments if c and c.strip()}):
                session.add(
                    MediaAssetCompartmentModel(
                        asset_id=row.asset_id,
                        compartment_code=comp,
                        assigned_by_actor=row.created_by_actor,
                        assigned_at_utc=now,
                    )
                )
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)
        except IntegrityError:
            session.rollback()
            canonical = session.execute(
                select(MediaAssetModel).where(MediaAssetModel.sha256 == norm_sha)
            ).scalar_one_or_none()
            if canonical is not None:
                return _row_to_dict(canonical)
            raise
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def update_storage_and_processing(self, asset_id: str, **updates: Any) -> dict[str, Any]:
        from sqlalchemy import select
        from ....models import MediaAssetModel

        unknown = sorted(k for k in updates.keys() if k not in _ALLOWED_UPDATE_FIELDS)
        if unknown:
            raise BlobStorageError(
                f"Campos não permitidos na actualização do activo: {', '.join(unknown)}.",
                code="INVALID_ASSET_UPDATE",
            )
        session = self._session_factory()
        try:
            row = session.execute(
                select(MediaAssetModel).where(MediaAssetModel.asset_id == asset_id.strip())
            ).scalar_one_or_none()
            if row is None:
                raise BlobStorageError("Activo de mídia não encontrado.", code="MEDIA_NOT_FOUND")
            candidate = _row_to_dict(row)
            candidate.update(updates)
            candidate["promotion_allowed"] = False
            _validate_asset_persistence_invariants(candidate)
            for key, value in updates.items():
                if key in {"job_id", "received_audit_event_id", "stored_audit_event_id"}:
                    setattr(row, key, _to_uuid(value))
                elif key == "error_detail" and value is not None:
                    setattr(row, key, str(value)[:500])
                else:
                    setattr(row, key, value)
            row.promotion_allowed = False
            row.updated_at_utc = _utc_now()
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_assets(self, *, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        from sqlalchemy import select
        from ....models import MediaAssetModel

        bounded_limit = max(1, min(int(limit), 100))
        bounded_offset = max(0, int(offset))
        session = self._session_factory()
        try:
            rows = (
                session.execute(
                    select(MediaAssetModel)
                    .order_by(MediaAssetModel.received_at_utc.desc())
                    .limit(bounded_limit)
                    .offset(bounded_offset)
                )
                .scalars()
                .all()
            )
            return [_row_to_dict(r) for r in rows]
        finally:
            session.close()

    def list_compartments(self, asset_id: str) -> tuple[str, ...]:
        from sqlalchemy import select
        from ....models import MediaAssetCompartmentModel

        session = self._session_factory()
        try:
            rows = (
                session.execute(
                    select(MediaAssetCompartmentModel.compartment_code)
                    .where(MediaAssetCompartmentModel.asset_id == asset_id.strip())
                    .order_by(MediaAssetCompartmentModel.compartment_code.asc())
                )
                .scalars()
                .all()
            )
            return tuple(str(r) for r in rows)
        finally:
            session.close()

    def record_attestation(
        self,
        asset_id: str,
        *,
        attestor_actor: str,
        note: str | None = None,
        audit_event_id: str | None = None,
    ) -> None:
        from ....models import MediaAssetAttestationModel

        clean_actor = attestor_actor.strip()
        if not clean_actor:
            raise BlobStorageError("attestor_actor obrigatório.", code="INVALID_ATTESTATION")
        session = self._session_factory()
        try:
            session.add(
                MediaAssetAttestationModel(
                    attestation_id=uuid.uuid4(),
                    asset_id=asset_id.strip(),
                    attestor_actor=clean_actor[:120],
                    note=note[:500] if note is not None else None,
                    audit_event_id=_to_uuid(audit_event_id),
                    recorded_at_utc=_utc_now(),
                )
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def list_attestations(self, asset_id: str) -> tuple[str, ...]:
        from sqlalchemy import select
        from ....models import MediaAssetAttestationModel

        session = self._session_factory()
        try:
            rows = (
                session.execute(
                    select(MediaAssetAttestationModel.attestor_actor)
                    .where(MediaAssetAttestationModel.asset_id == asset_id.strip())
                    .order_by(MediaAssetAttestationModel.recorded_at_utc.desc())
                )
                .scalars()
                .all()
            )
            return tuple(str(r) for r in rows)
        finally:
            session.close()
