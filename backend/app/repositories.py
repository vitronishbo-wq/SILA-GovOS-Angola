from __future__ import annotations

import copy
import json
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from .domain import (
    JOB_STATUSES,
    JOB_TERMINAL_STATUSES,
    PAGINATION_DEFAULT_LIMIT,
    PAGINATION_MAX_LIMIT,
    validate_metadata_payload,
)

if TYPE_CHECKING:
    from sqlalchemy.orm import Session


class PersistenceConfigError(RuntimeError):
    """Raised when persistent storage is missing and memory adapter is not explicitly authorized."""


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


class CoreRepository(ABC):
    @abstractmethod
    def list_metadata(self, entity_type: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]: ...

    @abstractmethod
    def list_metadata_page(
        self,
        entity_type: str | None = None,
        include_archived: bool = False,
        limit: int = PAGINATION_DEFAULT_LIMIT,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]: ...

    @abstractmethod
    def get_metadata(self, record_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def create_metadata(self, payload: dict[str, Any], actor: str) -> dict[str, Any]: ...

    @abstractmethod
    def update_metadata(self, record_id: str, payload: dict[str, Any], actor: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def archive_metadata(self, record_id: str, actor: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def list_metadata_history(self, record_id: str) -> list[dict[str, Any]]: ...

    @abstractmethod
    def create_job(self, job_type: str, actor: str) -> dict[str, Any]: ...

    @abstractmethod
    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        progress: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any] | None: ...

    @abstractmethod
    def get_job(self, job_id: str) -> dict[str, Any] | None: ...

    @abstractmethod
    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]: ...

    @abstractmethod
    def cancel_job(self, job_id: str) -> dict[str, Any] | None: ...


class MemoryCoreRepository(CoreRepository):
    """Explicit DEV/TEST only repository. Never allowed implicitly in production."""

    def __init__(self, *, app_env: str, allow_memory_repo: bool) -> None:
        if app_env.lower() == "production" or not allow_memory_repo:
            raise PersistenceConfigError(
                "MemoryCoreRepository permitido apenas em DEV/TEST com SINSE_ALLOW_MEMORY_REPO=true."
            )
        self._records: dict[str, dict[str, Any]] = {}
        self._history: dict[str, list[dict[str, Any]]] = {}
        self._jobs: dict[str, dict[str, Any]] = {}

    def list_metadata(self, entity_type: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        rows = list(self._records.values())
        if not include_archived:
            rows = [r for r in rows if not r["archived"]]
        if entity_type:
            et = entity_type.strip().lower()
            rows = [r for r in rows if r["entityType"].lower() == et]
        rows.sort(key=lambda r: r["updatedAt"], reverse=True)
        return [copy.deepcopy(r) for r in rows]

    def list_metadata_page(
        self,
        entity_type: str | None = None,
        include_archived: bool = False,
        limit: int = PAGINATION_DEFAULT_LIMIT,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        rows = self.list_metadata(entity_type=entity_type, include_archived=include_archived)
        total = len(rows)
        safe_limit = max(1, min(PAGINATION_MAX_LIMIT, int(limit)))
        safe_offset = max(0, int(offset))
        return rows[safe_offset : safe_offset + safe_limit], total

    def get_metadata(self, record_id: str) -> dict[str, Any] | None:
        row = self._records.get(record_id)
        return copy.deepcopy(row) if row else None

    def create_metadata(self, payload: dict[str, Any], actor: str, *, commit: bool = True) -> dict[str, Any]:
        _ = commit
        norm_type, attributes = validate_metadata_payload(
            payload.get("entityType", ""),
            payload.get("attributes") or {},
        )
        now = _iso_now()
        record_id = str(uuid.uuid4())
        record = {
            "id": record_id,
            "recordKey": payload["recordKey"].strip(),
            "version": 1,
            "entityType": norm_type,
            "entityRef": payload["entityRef"].strip(),
            "provenance": payload["provenance"].strip(),
            "sourceRef": payload["sourceRef"].strip(),
            "windowStart": payload.get("windowStart"),
            "windowEnd": payload.get("windowEnd"),
            "tags": [t.strip() for t in (payload.get("tags") or []) if isinstance(t, str) and t.strip()],
            "attributes": attributes,
            "archived": False,
            "createdBy": actor,
            "createdAt": now,
            "updatedBy": actor,
            "updatedAt": now,
        }
        self._records[record_id] = record
        self._history[record_id] = [
            {
                "id": str(uuid.uuid4()),
                "recordId": record_id,
                "version": 1,
                "changeType": "created",
                "snapshot": copy.deepcopy(record),
                "changedBy": actor,
                "changedAt": now,
            }
        ]
        return copy.deepcopy(record)

    def update_metadata(self, record_id: str, payload: dict[str, Any], actor: str, *, commit: bool = True) -> dict[str, Any] | None:
        _ = commit
        existing = self._records.get(record_id)
        if not existing:
            return None
        if existing["archived"]:
            raise ValueError("Registo arquivado é imutável.")
        target_type = payload.get("entityType", existing["entityType"])
        target_attrs = payload.get("attributes", existing["attributes"])
        norm_type, attributes = validate_metadata_payload(target_type, target_attrs)
        now = _iso_now()
        updated = {
            **existing,
            "recordKey": payload.get("recordKey", existing["recordKey"]).strip(),
            "entityType": norm_type,
            "entityRef": payload.get("entityRef", existing["entityRef"]).strip(),
            "provenance": payload.get("provenance", existing["provenance"]).strip(),
            "sourceRef": payload.get("sourceRef", existing["sourceRef"]).strip(),
            "windowStart": payload.get("windowStart", existing["windowStart"]),
            "windowEnd": payload.get("windowEnd", existing["windowEnd"]),
            "tags": [t.strip() for t in (payload["tags"] or []) if isinstance(t, str) and t.strip()]
            if "tags" in payload
            else existing["tags"],
            "attributes": attributes,
            "version": existing["version"] + 1,
            "updatedBy": actor,
            "updatedAt": now,
        }
        self._records[record_id] = updated
        self._history.setdefault(record_id, []).append(
            {
                "id": str(uuid.uuid4()),
                "recordId": record_id,
                "version": updated["version"],
                "changeType": "updated",
                "snapshot": copy.deepcopy(updated),
                "changedBy": actor,
                "changedAt": now,
            }
        )
        return copy.deepcopy(updated)

    def archive_metadata(self, record_id: str, actor: str, *, commit: bool = True) -> dict[str, Any] | None:
        _ = commit
        existing = self._records.get(record_id)
        if not existing:
            return None
        now = _iso_now()
        archived = {**existing, "archived": True, "version": existing["version"] + 1, "updatedBy": actor, "updatedAt": now}
        self._records[record_id] = archived
        self._history.setdefault(record_id, []).append(
            {
                "id": str(uuid.uuid4()),
                "recordId": record_id,
                "version": archived["version"],
                "changeType": "archived",
                "snapshot": copy.deepcopy(archived),
                "changedBy": actor,
                "changedAt": now,
            }
        )
        return copy.deepcopy(archived)

    def list_metadata_history(self, record_id: str) -> list[dict[str, Any]]:
        return [copy.deepcopy(entry) for entry in self._history.get(record_id, [])]

    def create_job(self, job_type: str, actor: str, *, commit: bool = True) -> dict[str, Any]:
        _ = commit
        now = _iso_now()
        job_id = str(uuid.uuid4())
        job = {
            "id": job_id,
            "type": job_type,
            "status": "queued",
            "progress": 0,
            "createdBy": actor,
            "createdAt": now,
            "updatedAt": now,
            "startedAt": None,
            "finishedAt": None,
            "error": None,
            "result": None,
        }
        self._jobs[job_id] = job
        return copy.deepcopy(job)

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        progress: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        commit: bool = True,
    ) -> dict[str, Any] | None:
        _ = commit
        job = self._jobs.get(job_id)
        if not job:
            return None
        if job["status"] in JOB_TERMINAL_STATUSES:
            return copy.deepcopy(job)
        now = _iso_now()
        if status:
            if status not in JOB_STATUSES:
                raise ValueError(f"Estado de tarefa inválido: {status}")
            job["status"] = status
            if status == "running" and not job["startedAt"]:
                job["startedAt"] = now
            if status in JOB_TERMINAL_STATUSES:
                job["finishedAt"] = now
        if progress is not None:
            job["progress"] = max(0, min(100, int(progress)))
        if result is not None:
            job["result"] = result
        if error is not None:
            job["error"] = error
        job["updatedAt"] = now
        return copy.deepcopy(job)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        job = self._jobs.get(job_id)
        return copy.deepcopy(job) if job else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        rows = sorted(self._jobs.values(), key=lambda j: j["createdAt"], reverse=True)
        return [copy.deepcopy(j) for j in rows[: max(1, min(200, limit))]]

    def cancel_job(self, job_id: str, *, commit: bool = True) -> dict[str, Any] | None:
        return self.update_job(job_id, status="cancelled", error="Cancelado pelo operador.", commit=commit)

    def reconcile_stale_jobs(
        self,
        *,
        max_age_seconds: float = 300.0,
        job_type: str | None = None,
        now_utc: datetime | None = None,
        commit: bool = True,
    ) -> list[dict[str, Any]]:
        now = now_utc or datetime.now(timezone.utc)
        cutoff = max(1.0, float(max_age_seconds))
        recovered: list[dict[str, Any]] = []
        for job_id, job in list(self._jobs.items()):
            if job["status"] in JOB_TERMINAL_STATUSES:
                continue
            if job["status"] not in {"queued", "running"}:
                continue
            if job_type and job["type"] != job_type:
                continue
            ref_raw = str(job.get("updatedAt") or job.get("startedAt") or job.get("createdAt") or "")
            if not ref_raw:
                continue
            ref_dt = datetime.fromisoformat(ref_raw.replace("Z", "+00:00"))
            if ref_dt.tzinfo is None:
                ref_dt = ref_dt.replace(tzinfo=timezone.utc)
            if (now - ref_dt).total_seconds() < cutoff:
                continue
            updated = self.update_job(
                job_id,
                status="failed",
                progress=100,
                error="JOB_STALE_TIMEOUT",
                commit=commit,
            )
            if updated is not None:
                recovered.append(updated)
        return recovered


class SqlAlchemyCoreRepository(CoreRepository):
    """Production PostgreSQL repository using parameterized SQLAlchemy 2.0 queries."""

    def __init__(self, db: Session) -> None:
        self._db = db

    @staticmethod
    def _serialize_record(row: Any) -> dict[str, Any]:
        return {
            "id": str(row.id),
            "recordKey": row.record_key,
            "version": row.version,
            "entityType": row.entity_type,
            "entityRef": row.entity_ref,
            "provenance": row.provenance,
            "sourceRef": row.source_ref,
            "windowStart": row.window_start.isoformat() if row.window_start else None,
            "windowEnd": row.window_end.isoformat() if row.window_end else None,
            "tags": json.loads(row.tags_json or "[]"),
            "attributes": json.loads(row.attributes_json or "{}"),
            "archived": row.archived,
            "createdBy": row.created_by,
            "createdAt": row.created_at.isoformat(),
            "updatedBy": row.updated_by,
            "updatedAt": row.updated_at.isoformat(),
        }

    @staticmethod
    def _serialize_job(row: Any) -> dict[str, Any]:
        return {
            "id": str(row.id),
            "type": row.job_type,
            "status": row.status,
            "progress": row.progress,
            "createdBy": row.created_by,
            "createdAt": row.created_at.isoformat(),
            "updatedAt": row.updated_at.isoformat(),
            "startedAt": row.started_at.isoformat() if row.started_at else None,
            "finishedAt": row.finished_at.isoformat() if row.finished_at else None,
            "error": row.error,
            "result": json.loads(row.result_json) if row.result_json else None,
        }

    def list_metadata(self, entity_type: str | None = None, include_archived: bool = False) -> list[dict[str, Any]]:
        from sqlalchemy import select
        from .models import MetadataRecord as MetadataRecordModel

        stmt = select(MetadataRecordModel)
        if not include_archived:
            stmt = stmt.where(MetadataRecordModel.archived.is_(False))
        if entity_type:
            stmt = stmt.where(MetadataRecordModel.entity_type == entity_type.strip().lower())
        stmt = stmt.order_by(MetadataRecordModel.updated_at.desc())
        return [self._serialize_record(row) for row in self._db.scalars(stmt)]

    def list_metadata_page(
        self,
        entity_type: str | None = None,
        include_archived: bool = False,
        limit: int = PAGINATION_DEFAULT_LIMIT,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        from sqlalchemy import func, select
        from .models import MetadataRecord as MetadataRecordModel

        filters = []
        if not include_archived:
            filters.append(MetadataRecordModel.archived.is_(False))
        if entity_type:
            filters.append(MetadataRecordModel.entity_type == entity_type.strip().lower())
        safe_limit = max(1, min(PAGINATION_MAX_LIMIT, int(limit)))
        safe_offset = max(0, int(offset))

        count_stmt = select(func.count()).select_from(MetadataRecordModel)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(self._db.scalar(count_stmt) or 0)

        stmt = select(MetadataRecordModel)
        if filters:
            stmt = stmt.where(*filters)
        stmt = stmt.order_by(MetadataRecordModel.updated_at.desc()).offset(safe_offset).limit(safe_limit)
        return [self._serialize_record(row) for row in self._db.scalars(stmt)], total

    def get_metadata(self, record_id: str) -> dict[str, Any] | None:
        from .models import MetadataRecord as MetadataRecordModel

        try:
            uid = uuid.UUID(record_id)
        except ValueError:
            return None
        row = self._db.get(MetadataRecordModel, uid)
        return self._serialize_record(row) if row else None

    def create_metadata(self, payload: dict[str, Any], actor: str, *, commit: bool = True) -> dict[str, Any]:
        from .models import MetadataRecord as MetadataRecordModel
        from .models import MetadataVersion as MetadataVersionModel

        norm_type, attributes = validate_metadata_payload(
            payload.get("entityType", ""),
            payload.get("attributes") or {},
        )
        now = datetime.now(timezone.utc)
        row = MetadataRecordModel(
            record_key=payload["recordKey"].strip(),
            version=1,
            entity_type=norm_type,
            entity_ref=payload["entityRef"].strip(),
            provenance=payload["provenance"].strip(),
            source_ref=payload["sourceRef"].strip(),
            window_start=_parse_dt(payload.get("windowStart")),
            window_end=_parse_dt(payload.get("windowEnd")),
            tags_json=json.dumps([t.strip() for t in (payload.get("tags") or []) if isinstance(t, str) and t.strip()]),
            attributes_json=json.dumps(attributes),
            archived=False,
            created_by=actor,
            created_at=now,
            updated_by=actor,
            updated_at=now,
        )
        self._db.add(row)
        self._db.flush()
        snap = self._serialize_record(row)
        self._db.add(
            MetadataVersionModel(
                record_id=row.id,
                version=1,
                change_type="created",
                snapshot_json=json.dumps(snap),
                changed_by=actor,
                changed_at=now,
            )
        )
        if commit:
            self._db.commit()
        else:
            self._db.flush()
        return snap

    def update_metadata(self, record_id: str, payload: dict[str, Any], actor: str, *, commit: bool = True) -> dict[str, Any] | None:
        from .models import MetadataRecord as MetadataRecordModel
        from .models import MetadataVersion as MetadataVersionModel

        try:
            uid = uuid.UUID(record_id)
        except ValueError:
            return None
        row = self._db.get(MetadataRecordModel, uid)
        if not row:
            return None
        if row.archived:
            raise ValueError("Registo arquivado é imutável.")
        target_type = payload.get("entityType", row.entity_type)
        target_attrs = payload.get("attributes", json.loads(row.attributes_json or "{}"))
        norm_type, attributes = validate_metadata_payload(target_type, target_attrs)
        now = datetime.now(timezone.utc)
        row.record_key = payload.get("recordKey", row.record_key).strip()
        row.entity_type = norm_type
        row.entity_ref = payload.get("entityRef", row.entity_ref).strip()
        row.provenance = payload.get("provenance", row.provenance).strip()
        row.source_ref = payload.get("sourceRef", row.source_ref).strip()
        if "windowStart" in payload:
            row.window_start = _parse_dt(payload.get("windowStart"))
        if "windowEnd" in payload:
            row.window_end = _parse_dt(payload.get("windowEnd"))
        if "tags" in payload:
            row.tags_json = json.dumps(
                [t.strip() for t in (payload["tags"] or []) if isinstance(t, str) and t.strip()]
            )
        row.attributes_json = json.dumps(attributes)
        row.version += 1
        row.updated_by = actor
        row.updated_at = now
        snap = self._serialize_record(row)
        self._db.add(
            MetadataVersionModel(
                record_id=row.id,
                version=row.version,
                change_type="updated",
                snapshot_json=json.dumps(snap),
                changed_by=actor,
                changed_at=now,
            )
        )
        if commit:
            self._db.commit()
        else:
            self._db.flush()
        return snap

    def archive_metadata(self, record_id: str, actor: str, *, commit: bool = True) -> dict[str, Any] | None:
        from .models import MetadataRecord as MetadataRecordModel
        from .models import MetadataVersion as MetadataVersionModel

        try:
            uid = uuid.UUID(record_id)
        except ValueError:
            return None
        row = self._db.get(MetadataRecordModel, uid)
        if not row:
            return None
        now = datetime.now(timezone.utc)
        row.archived = True
        row.version += 1
        row.updated_by = actor
        row.updated_at = now
        snap = self._serialize_record(row)
        self._db.add(
            MetadataVersionModel(
                record_id=row.id,
                version=row.version,
                change_type="archived",
                snapshot_json=json.dumps(snap),
                changed_by=actor,
                changed_at=now,
            )
        )
        if commit:
            self._db.commit()
        else:
            self._db.flush()
        return snap

    def list_metadata_history(self, record_id: str) -> list[dict[str, Any]]:
        from sqlalchemy import select
        from .models import MetadataVersion as MetadataVersionModel

        try:
            uid = uuid.UUID(record_id)
        except ValueError:
            return []
        stmt = (
            select(MetadataVersionModel)
            .where(MetadataVersionModel.record_id == uid)
            .order_by(MetadataVersionModel.version.asc())
        )
        return [
            {
                "id": str(v.id),
                "recordId": str(v.record_id),
                "version": v.version,
                "changeType": v.change_type,
                "snapshot": json.loads(v.snapshot_json),
                "changedBy": v.changed_by,
                "changedAt": v.changed_at.isoformat(),
            }
            for v in self._db.scalars(stmt)
        ]

    def create_job(self, job_type: str, actor: str, *, commit: bool = True) -> dict[str, Any]:
        from .models import TaskJob as TaskJobModel

        now = datetime.now(timezone.utc)
        row = TaskJobModel(job_type=job_type, status="queued", progress=0, created_by=actor, created_at=now, updated_at=now)
        self._db.add(row)
        if commit:
            self._db.commit()
        else:
            self._db.flush()
        return self._serialize_job(row)

    def update_job(
        self,
        job_id: str,
        *,
        status: str | None = None,
        progress: int | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        commit: bool = True,
    ) -> dict[str, Any] | None:
        from .models import TaskJob as TaskJobModel

        try:
            uid = uuid.UUID(job_id)
        except ValueError:
            return None
        row = self._db.get(TaskJobModel, uid)
        if not row:
            return None
        if row.status in JOB_TERMINAL_STATUSES:
            return self._serialize_job(row)
        now = datetime.now(timezone.utc)
        if status:
            if status not in JOB_STATUSES:
                raise ValueError(f"Estado de tarefa inválido: {status}")
            row.status = status
            if status == "running" and row.started_at is None:
                row.started_at = now
            if status in JOB_TERMINAL_STATUSES:
                row.finished_at = now
        if progress is not None:
            row.progress = max(0, min(100, int(progress)))
        if result is not None:
            row.result_json = json.dumps(result)
        if error is not None:
            row.error = error
        row.updated_at = now
        if commit:
            self._db.commit()
        else:
            self._db.flush()
        return self._serialize_job(row)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        from .models import TaskJob as TaskJobModel

        try:
            uid = uuid.UUID(job_id)
        except ValueError:
            return None
        row = self._db.get(TaskJobModel, uid)
        return self._serialize_job(row) if row else None

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        from sqlalchemy import select
        from .models import TaskJob as TaskJobModel

        stmt = select(TaskJobModel).order_by(TaskJobModel.created_at.desc()).limit(max(1, min(200, limit)))
        return [self._serialize_job(row) for row in self._db.scalars(stmt)]

    def cancel_job(self, job_id: str, *, commit: bool = True) -> dict[str, Any] | None:
        return self.update_job(job_id, status="cancelled", error="Cancelado pelo operador.", commit=commit)

    def reconcile_stale_jobs(
        self,
        *,
        max_age_seconds: float = 300.0,
        job_type: str | None = None,
        now_utc: datetime | None = None,
        commit: bool = True,
    ) -> list[dict[str, Any]]:
        from datetime import timedelta
        from sqlalchemy import select
        from .models import TaskJob as TaskJobModel

        now = now_utc or datetime.now(timezone.utc)
        cutoff_dt = now - timedelta(seconds=max(1.0, float(max_age_seconds)))
        stmt = select(TaskJobModel).where(
            TaskJobModel.status.in_(("queued", "running")),
            TaskJobModel.updated_at <= cutoff_dt,
        )
        if job_type:
            stmt = stmt.where(TaskJobModel.job_type == job_type)
        recovered: list[dict[str, Any]] = []
        for row in self._db.scalars(stmt):
            row.status = "failed"
            row.progress = 100
            row.error = "JOB_STALE_TIMEOUT"
            row.finished_at = now
            row.updated_at = now
            recovered.append(self._serialize_job(row))
        if recovered:
            if commit:
                self._db.commit()
            else:
                self._db.flush()
        return recovered


def commit_with_mandatory_audit(db: Any, audit_row: Any) -> None:
    """Persist staged repository writes and mandatory audit row in one transaction.

    Rolls back the entire SQLAlchemy transaction (including any prior flushed
    data mutations on ``db``) if adding or committing ``audit_row`` fails.
    """
    try:
        db.add(audit_row)
        db.commit()
    except Exception:
        rollback_fn = getattr(db, "rollback", None)
        if callable(rollback_fn):
            try:
                rollback_fn()
            except Exception:
                pass
        raise


def resolve_fail_closed_memory_flag(*, database_url: str, app_env: str, allow_memory_repo: bool) -> bool:
    """Fail-closed selector: raises PersistenceConfigError if DB missing in prod or memory flag unset."""
    if database_url.strip():
        return False
    if app_env.lower() == "production":
        raise PersistenceConfigError("DATABASE_URL obrigatória em produção (fail-closed).")
    if not allow_memory_repo:
        raise PersistenceConfigError(
            "Persistência não configurada: defina DATABASE_URL ou SINSE_ALLOW_MEMORY_REPO=true em DEV/TEST."
        )
    return True
