"""SQLAlchemy 2.0 adapter implementing DossierRepositoryPort & TriageRepositoryPort.

Aligned strictly with:
- docs/SPEC_0005_DOSSIERS_TRIAGE.md
- backend/alembic/versions/0006_dossiers_triage.py
- backend/app/dossiers_triage_ports.py

Architecture guarantees:
- Lazy SQLAlchemy imports (safe to import in stdlib-only offline test environments).
- Single-session transactional audit: every mutation stages its data change AND
  its AuditEvent row on the SAME Session before a single atomic commit.
- Any failure writing or committing the audit record triggers immediate
  session.rollback() and raises DossierTriageAuditError (HTTP 503 AUDIT_LOG_FAILED).
- Enforces strict pagination (default=25, max=100; rejects out-of-range).
- Enforces declarative + application-level is_synthetic isolation, cross-dossier
  reference rejection, anti-loop, forbidden relation types, lifecycle coherence,
  and DISCARDED_RETENTION_POLICY payload redaction.
- Does NOT run DDL, create engines, register routes, or alter active head 0004.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from .dossiers import EvidenceBucket, ValidationState
from .dossiers_triage_ports import (
    AUDIT_LOG_FAILED_CODE,
    CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE,
    CLASSIFICATION_POLICY_VIOLATION_CODE,
    DOSSIER_TRIAGE_PAGE_DEFAULT,
    AuditEntry,
    CrossDossierReferenceError,
    DossierArtifactCreateInput,
    DossierArtifactDTO,
    DossierClassificationForbiddenError,
    DossierCompartmentAssignInput,
    DossierCompartmentDTO,
    DossierCreateInput,
    DossierDetailDTO,
    DossierDTO,
    DossierEdgeCreateInput,
    DossierEdgeDTO,
    DossierNodeCreateInput,
    DossierNodeDTO,
    DossierRepositoryPort,
    DossierTemporalEventCreateInput,
    DossierTemporalEventDTO,
    DossierTriageAuditError,
    DossierTriageConflictError,
    DossierTriageNotFoundError,
    DossierTriageValidationError,
    DossierUpdateInput,
    PageResult,
    SyntheticIsolationError,
    TransactionalAuditHook,
    TriageDiscardInput,
    TriageItemCreateInput,
    TriageItemDTO,
    TriagePromoteInput,
    TriageRepositoryPort,
    TriageStatus,
    build_discarded_payload_envelope,
    validate_bool,
    validate_classification_rank,
    validate_compartment_code,
    validate_discarded_payload_envelope,
    validate_evidence_bucket,
    validate_explicit_basis,
    validate_non_blank_text,
    validate_pagination,
    validate_relation_type,
    validate_safe_id,
    validate_sha256_hex,
    validate_triage_status,
    validate_utc_datetime,
    validate_uuid_str,
    validate_validation_state,
)


def _ensure_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _safe_json_detail(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _default_session_audit_writer(db: Any, entry: AuditEntry) -> None:
    from .models import AuditEvent

    db.add(
        AuditEvent(
            event=entry.event,
            actor=entry.actor,
            outcome=entry.outcome,
            ip_address=entry.ip_address,
            detail=entry.detail,
        )
    )


def _is_integrity_error(exc: Exception) -> bool:
    cls_name = exc.__class__.__name__.lower()
    if "integrityerror" in cls_name:
        return True
    try:
        from sqlalchemy.exc import IntegrityError

        return isinstance(exc, IntegrityError)
    except ImportError:
        return False


class SqlAlchemyDossierTriageRepository(DossierRepositoryPort, TriageRepositoryPort):
    """Durable PostgreSQL 16 repository adapter for candidate schema 0005."""

    def __init__(
        self,
        db: Any,
        *,
        audit_writer: TransactionalAuditHook | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._db = db
        self._audit_writer: TransactionalAuditHook = (
            audit_writer if audit_writer is not None else _default_session_audit_writer
        )
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(timezone.utc))

    def _now_utc(self) -> datetime:
        return validate_utc_datetime(self._clock(), "clock", allow_none=False)  # type: ignore[return-value]

    def _safe_rollback(self) -> None:
        rollback_fn = getattr(self._db, "rollback", None)
        if callable(rollback_fn):
            try:
                rollback_fn()
            except Exception:
                pass

    def _flush_data(self) -> None:
        try:
            self._db.flush()
        except Exception as exc:
            self._safe_rollback()
            if _is_integrity_error(exc):
                raise DossierTriageConflictError(
                    "Violação de integridade referencial ou unicidade."
                ) from exc
            raise

    def _commit_with_audit(self, entry: AuditEntry) -> None:
        """Stage mandatory audit row on the SAME session and commit atomically."""
        try:
            self._audit_writer(self._db, entry)
            self._db.commit()
        except Exception as exc:
            self._safe_rollback()
            if isinstance(exc, DossierTriageAuditError):
                raise
            raise DossierTriageAuditError(
                "Falha ao persistir auditoria obrigatória; transacção integralmente revertida.",
                status_code=503,
                code=AUDIT_LOG_FAILED_CODE,
            ) from exc

    # ------------------------------------------------------------------
    # Serializers (ORM -> Immutable Domain DTOs)
    # ------------------------------------------------------------------

    @staticmethod
    def _to_dossier_dto(row: Any) -> DossierDTO:
        return DossierDTO(
            dossier_id=row.dossier_id,
            title=row.title,
            classification_rank=int(row.classification_rank),
            validation_state=ValidationState(row.validation_state),
            correlation_id=row.correlation_id,
            is_synthetic=bool(row.is_synthetic),
            created_by_user_id=str(row.created_by_user_id),
            created_at_utc=_ensure_utc(row.created_at_utc),  # type: ignore[arg-type]
            updated_at_utc=_ensure_utc(row.updated_at_utc),  # type: ignore[arg-type]
            archived_at_utc=_ensure_utc(row.archived_at_utc),
        )

    @staticmethod
    def _to_artifact_dto(row: Any) -> DossierArtifactDTO:
        return DossierArtifactDTO(
            artifact_id=row.artifact_id,
            dossier_id=row.dossier_id,
            source_triage_item_id=row.source_triage_item_id,
            source=row.source,
            artifact_type=row.artifact_type,
            bucket=EvidenceBucket(row.bucket),
            classification_rank=int(row.classification_rank),
            provenance_date_utc=_ensure_utc(row.provenance_date_utc),
            validation_state=ValidationState(row.validation_state),
            correlation_id=row.correlation_id,
            is_synthetic=bool(row.is_synthetic),
            summary=row.summary,
            created_at_utc=_ensure_utc(row.created_at_utc),  # type: ignore[arg-type]
        )

    @staticmethod
    def _to_node_dto(row: Any, artifact_ids: tuple[str, ...] = ()) -> DossierNodeDTO:
        return DossierNodeDTO(
            node_id=row.node_id,
            dossier_id=row.dossier_id,
            label=row.label,
            node_type=row.node_type,
            source=row.source,
            classification_rank=int(row.classification_rank),
            provenance_date_utc=_ensure_utc(row.provenance_date_utc),
            validation_state=ValidationState(row.validation_state),
            correlation_id=row.correlation_id,
            is_synthetic=bool(row.is_synthetic),
            created_at_utc=_ensure_utc(row.created_at_utc),  # type: ignore[arg-type]
            artifact_ids=artifact_ids,
        )

    @staticmethod
    def _to_edge_dto(row: Any) -> DossierEdgeDTO:
        return DossierEdgeDTO(
            edge_id=row.edge_id,
            dossier_id=row.dossier_id,
            source_node_id=row.source_node_id,
            target_node_id=row.target_node_id,
            relation_type=row.relation_type,
            explicit_basis=row.explicit_basis,
            evidence_artifact_id=row.evidence_artifact_id,
            source=row.source,
            classification_rank=int(row.classification_rank),
            validation_state=ValidationState(row.validation_state),
            is_synthetic=bool(row.is_synthetic),
            created_at_utc=_ensure_utc(row.created_at_utc),  # type: ignore[arg-type]
        )

    @staticmethod
    def _to_event_dto(row: Any) -> DossierTemporalEventDTO:
        return DossierTemporalEventDTO(
            event_id=row.event_id,
            dossier_id=row.dossier_id,
            node_id=row.node_id,
            artifact_id=row.artifact_id,
            occurred_at_utc=_ensure_utc(row.occurred_at_utc),
            label=row.label,
            source=row.source,
            bucket=EvidenceBucket(row.bucket),
            classification_rank=int(row.classification_rank),
            validation_state=ValidationState(row.validation_state),
            correlation_id=row.correlation_id,
            is_synthetic=bool(row.is_synthetic),
            created_at_utc=_ensure_utc(row.created_at_utc),  # type: ignore[arg-type]
        )

    @staticmethod
    def _to_compartment_dto(row: Any) -> DossierCompartmentDTO:
        return DossierCompartmentDTO(
            dossier_id=row.dossier_id,
            compartment_code=row.compartment_code,
            assigned_by_user_id=str(row.assigned_by_user_id),
            assigned_at_utc=_ensure_utc(row.assigned_at_utc),  # type: ignore[arg-type]
        )

    @staticmethod
    def _to_triage_dto(row: Any) -> TriageItemDTO:
        raw_payload = dict(row.payload_json) if isinstance(row.payload_json, dict) else {}
        return TriageItemDTO(
            item_id=row.item_id,
            provider_id=row.provider_id,
            source_id=row.source_id,
            correlation_id=row.correlation_id,
            query_hash=str(row.query_hash).strip(),
            triage_status=TriageStatus(row.triage_status),
            classification_rank=int(row.classification_rank),
            is_synthetic=bool(row.is_synthetic),
            payload_json=raw_payload,
            promoted_dossier_id=row.promoted_dossier_id,
            decision_by_user_id=str(row.decision_by_user_id) if row.decision_by_user_id is not None else None,
            decision_reason=row.decision_reason,
            ingested_at_utc=_ensure_utc(row.ingested_at_utc),  # type: ignore[arg-type]
            decided_at_utc=_ensure_utc(row.decided_at_utc),
        )

    # ------------------------------------------------------------------
    # DossierRepositoryPort
    # ------------------------------------------------------------------

    def create_dossier(
        self,
        data: DossierCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierDTO:
        from .models import Dossier

        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        title = validate_non_blank_text(data.title, "title", max_len=280)
        rank = validate_classification_rank(data.classification_rank)
        state = validate_validation_state(data.validation_state)
        corr_id = validate_non_blank_text(data.correlation_id, "correlation_id", max_len=128)
        created_by = uuid.UUID(validate_uuid_str(data.created_by_user_id, "created_by_user_id"))
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")

        if self._db.get(Dossier, dossier_id) is not None:
            raise DossierTriageConflictError(f"Dossier '{dossier_id}' já existe.")

        now = self._now_utc()
        row = Dossier(
            dossier_id=dossier_id,
            title=title,
            classification_rank=rank,
            validation_state=state.value,
            correlation_id=corr_id,
            is_synthetic=is_synthetic,
            created_by_user_id=created_by,
            created_at_utc=now,
            updated_at_utc=now,
            archived_at_utc=None,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_dossier_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="dossier.create",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "dossier_id": dossier_id,
                        "classification_rank": rank,
                        "validation_state": state.value,
                        "correlation_id": corr_id,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def get_dossier(self, dossier_id: str) -> DossierDTO | None:
        from .models import Dossier

        clean_id = validate_safe_id(dossier_id, "dossier_id")
        row = self._db.get(Dossier, clean_id)
        return self._to_dossier_dto(row) if row is not None else None

    def get_dossier_detail(self, dossier_id: str) -> DossierDetailDTO | None:
        from sqlalchemy import select
        from .models import (
            Dossier,
            DossierArtifactModel,
            DossierEdge,
            DossierNode,
            DossierNodeArtifact,
            DossierRequiredCompartment,
            DossierTemporalEvent,
        )

        clean_id = validate_safe_id(dossier_id, "dossier_id")
        dossier_row = self._db.get(Dossier, clean_id)
        if dossier_row is None:
            return None

        art_rows = list(
            self._db.scalars(
                select(DossierArtifactModel)
                .where(DossierArtifactModel.dossier_id == clean_id)
                .order_by(DossierArtifactModel.created_at_utc.asc(), DossierArtifactModel.artifact_id.asc())
            )
        )
        node_rows = list(
            self._db.scalars(
                select(DossierNode)
                .where(DossierNode.dossier_id == clean_id)
                .order_by(DossierNode.created_at_utc.asc(), DossierNode.node_id.asc())
            )
        )
        link_rows = list(
            self._db.scalars(
                select(DossierNodeArtifact).where(DossierNodeArtifact.dossier_id == clean_id)
            )
        )
        node_artifacts: dict[str, list[str]] = {}
        for link in link_rows:
            node_artifacts.setdefault(link.node_id, []).append(link.artifact_id)

        edge_rows = list(
            self._db.scalars(
                select(DossierEdge)
                .where(DossierEdge.dossier_id == clean_id)
                .order_by(DossierEdge.created_at_utc.asc(), DossierEdge.edge_id.asc())
            )
        )
        event_rows = list(
            self._db.scalars(
                select(DossierTemporalEvent)
                .where(DossierTemporalEvent.dossier_id == clean_id)
                .order_by(
                    DossierTemporalEvent.occurred_at_utc.asc().nulls_last(),
                    DossierTemporalEvent.event_id.asc(),
                )
            )
        )
        comp_rows = list(
            self._db.scalars(
                select(DossierRequiredCompartment)
                .where(DossierRequiredCompartment.dossier_id == clean_id)
                .order_by(DossierRequiredCompartment.compartment_code.asc())
            )
        )
        return DossierDetailDTO(
            dossier=self._to_dossier_dto(dossier_row),
            artifacts=tuple(self._to_artifact_dto(r) for r in art_rows),
            nodes=tuple(
                self._to_node_dto(r, tuple(sorted(node_artifacts.get(r.node_id, ()))))
                for r in node_rows
            ),
            edges=tuple(self._to_edge_dto(r) for r in edge_rows),
            temporal_events=tuple(self._to_event_dto(r) for r in event_rows),
            required_compartments=tuple(self._to_compartment_dto(r) for r in comp_rows),
        )

    def list_dossiers(
        self,
        *,
        limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT,
        offset: int = 0,
        is_synthetic: bool | None = None,
        include_archived: bool = False,
        min_rank: int | None = None,
        max_rank: int | None = None,
        created_by_user_id: str | None = None,
        allowed_compartments: frozenset[str] | None = None,
    ) -> PageResult[DossierDTO]:
        page = validate_pagination(limit, offset)
        from sqlalchemy import func, select
        from .models import Dossier

        filters: list[Any] = []
        if is_synthetic is not None:
            syn_flag = validate_bool(is_synthetic, "is_synthetic")
            filters.append(Dossier.is_synthetic.is_(syn_flag))
        if not include_archived:
            filters.append(Dossier.archived_at_utc.is_(None))
        if min_rank is not None:
            rmin = validate_classification_rank(min_rank, "min_rank")
            filters.append(Dossier.classification_rank >= rmin)
        if max_rank is not None:
            rmax = validate_classification_rank(max_rank, "max_rank")
            filters.append(Dossier.classification_rank <= rmax)
        if min_rank is not None and max_rank is not None and min_rank > max_rank:
            raise DossierTriageValidationError("min_rank não pode exceder max_rank.")
        if created_by_user_id is not None:
            owner_uuid = uuid.UUID(validate_uuid_str(created_by_user_id, "created_by_user_id"))
            filters.append(Dossier.created_by_user_id == owner_uuid)
        if allowed_compartments is not None:
            from sqlalchemy import exists
            from .models import DossierRequiredCompartment

            missing_comp_stmt = select(DossierRequiredCompartment.dossier_id).where(
                DossierRequiredCompartment.dossier_id == Dossier.dossier_id
            )
            if allowed_compartments:
                missing_comp_stmt = missing_comp_stmt.where(
                    DossierRequiredCompartment.compartment_code.notin_(sorted(allowed_compartments))
                )
            filters.append(~exists(missing_comp_stmt))

        count_stmt = select(func.count()).select_from(Dossier)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(self._db.scalar(count_stmt) or 0)

        stmt = select(Dossier)
        if filters:
            stmt = stmt.where(*filters)
        stmt = (
            stmt.order_by(Dossier.updated_at_utc.desc(), Dossier.dossier_id.asc())
            .offset(page.offset)
            .limit(page.limit)
        )
        items = tuple(self._to_dossier_dto(r) for r in self._db.scalars(stmt))
        return PageResult(items=items, total=total, limit=page.limit, offset=page.offset)

    def _load_dossier_for_update(self, clean_id: str) -> Any:
        """Load dossier row using SELECT ... FOR UPDATE on SQLAlchemy sessions."""
        from .models import Dossier

        scalars_fn = getattr(self._db, "scalars", None)
        if callable(scalars_fn):
            try:
                from sqlalchemy import select
            except ImportError:
                select = None  # type: ignore[assignment]
            if select is not None:
                stmt = select(Dossier).where(Dossier.dossier_id == clean_id)
                with_for_update_fn = getattr(stmt, "with_for_update", None)
                if callable(with_for_update_fn):
                    stmt = with_for_update_fn()
                    result = scalars_fn(stmt)
                    first_fn = getattr(result, "first", None)
                    if callable(first_fn):
                        return first_fn()
        get_fn = self._db.get
        try:
            return get_fn(Dossier, clean_id, with_for_update=True)
        except TypeError:
            return get_fn(Dossier, clean_id)

    def _record_denied_dossier_update(
        self,
        *,
        dossier_id: str,
        actor: str,
        ip_address: str,
        reason_code: str,
        current_rank: int | None = None,
        requested_rank: int | None = None,
    ) -> None:
        """Persist mandatory denied audit event (fail-closed -> 503 AUDIT_LOG_FAILED)."""
        detail_payload: dict[str, Any] = {
            "dossier_id": dossier_id,
            "reason_code": reason_code,
        }
        if current_rank is not None:
            detail_payload["current_classification_rank"] = current_rank
        if requested_rank is not None:
            detail_payload["requested_classification_rank"] = requested_rank
        self._commit_with_audit(
            AuditEntry(
                event="dossier.update.denied",
                actor=actor,
                outcome="DENIED",
                ip_address=ip_address,
                detail=_safe_json_detail(detail_payload),
            )
        )

    def _deny_dossier_update(
        self,
        *,
        dossier_id: str,
        actor: str,
        ip_address: str,
        reason_code: str,
        message: str,
        current_rank: int | None = None,
        requested_rank: int | None = None,
    ) -> None:
        self._record_denied_dossier_update(
            dossier_id=dossier_id,
            actor=actor,
            ip_address=ip_address,
            reason_code=reason_code,
            current_rank=current_rank,
            requested_rank=requested_rank,
        )
        raise DossierClassificationForbiddenError(message, code=reason_code)

    def update_dossier(
        self,
        dossier_id: str,
        data: DossierUpdateInput,
        *,
        actor: str,
        ip_address: str = "internal",
        subject_clearance_rank: int | None = None,
        classification_field_provided: bool = False,
        archived_at_provided: bool = False,
        title_field_provided: bool = False,
    ) -> DossierDTO | None:
        from .models import Dossier

        clean_id = validate_safe_id(dossier_id, "dossier_id")

        if title_field_provided and data.title is None:
            raise DossierTriageValidationError("title não pode ser nulo.")

        # Validate partial/inconsistent PATCH attempts BEFORE acquiring mutations
        if (classification_field_provided and data.classification_rank is None) or isinstance(
            data.classification_rank, bool
        ):
            self._deny_dossier_update(
                dossier_id=clean_id,
                actor=actor,
                ip_address=ip_address,
                reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                message="Tentativa de contorno via classification_rank nulo ou inválido.",
            )

        if (archived_at_provided or data.archived_at_utc is not None) and not data.set_archived:
            self._deny_dossier_update(
                dossier_id=clean_id,
                actor=actor,
                ip_address=ip_address,
                reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                message="PATCH inconsistente: archived_at_utc exige set_archived=true.",
            )

        ceiling: int | None = None
        if subject_clearance_rank is not None:
            if isinstance(subject_clearance_rank, bool) or not isinstance(subject_clearance_rank, int):
                self._deny_dossier_update(
                    dossier_id=clean_id,
                    actor=actor,
                    ip_address=ip_address,
                    reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                    message="Credenciação do sujeito inválida.",
                )
            ceiling = subject_clearance_rank
            if ceiling < 0 or ceiling > 4:
                self._deny_dossier_update(
                    dossier_id=clean_id,
                    actor=actor,
                    ip_address=ip_address,
                    reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                    message="Credenciação do sujeito fora do intervalo permitido.",
                )

        # Acquire row-level lock (SELECT ... FOR UPDATE) before reading persisted rank
        row = self._load_dossier_for_update(clean_id)
        if row is None:
            return None

        current_rank = int(row.classification_rank)
        if ceiling is not None and current_rank > ceiling:
            self._deny_dossier_update(
                dossier_id=clean_id,
                actor=actor,
                ip_address=ip_address,
                reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                message="Credenciação insuficiente para alterar o dossier solicitado.",
                current_rank=current_rank,
            )

        requested_rank: int | None = None
        if data.classification_rank is not None:
            requested_rank = validate_classification_rank(data.classification_rank)
            if requested_rank < current_rank:
                self._deny_dossier_update(
                    dossier_id=clean_id,
                    actor=actor,
                    ip_address=ip_address,
                    reason_code=CLASSIFICATION_DOWNGRADE_FORBIDDEN_CODE,
                    message="Rebaixamento de classificação proibido.",
                    current_rank=current_rank,
                    requested_rank=requested_rank,
                )
            if ceiling is not None and requested_rank > ceiling:
                self._deny_dossier_update(
                    dossier_id=clean_id,
                    actor=actor,
                    ip_address=ip_address,
                    reason_code=CLASSIFICATION_POLICY_VIOLATION_CODE,
                    message="Credenciação insuficiente para elevar classificação do dossier.",
                    current_rank=current_rank,
                    requested_rank=requested_rank,
                )

        now = self._now_utc()
        created_at = _ensure_utc(row.created_at_utc)
        if created_at is None:
            raise DossierTriageValidationError("created_at_utc do dossier ausente ou inválido.")
        if now < created_at:
            raise DossierTriageValidationError("updated_at_utc não pode anteceder created_at_utc.")

        # Validate all staged field values before mutating ORM attributes
        new_title = (
            validate_non_blank_text(data.title, "title", max_len=280)
            if data.title is not None
            else None
        )
        new_state = (
            validate_validation_state(data.validation_state).value
            if data.validation_state is not None
            else None
        )
        new_archived_dt: datetime | None = None
        if data.set_archived:
            new_archived_dt = (
                validate_utc_datetime(data.archived_at_utc, "archived_at_utc", allow_none=True)
                if data.archived_at_utc is not None
                else now
            )
            if new_archived_dt is not None and new_archived_dt < created_at:
                raise DossierTriageValidationError("archived_at_utc não pode anteceder created_at_utc.")

        # Atomic compare-and-swap guard BEFORE mutating ORM attributes (avoids autoflush self-conflict)
        if requested_rank is not None and requested_rank != current_rank and callable(
            getattr(self._db, "execute", None)
        ):
            try:
                from sqlalchemy import update as sa_update
            except ImportError:
                sa_update = None  # type: ignore[assignment]
            if sa_update is not None:
                cas_values: dict[str, Any] = {
                    "classification_rank": requested_rank,
                    "updated_at_utc": now,
                }
                if new_title is not None:
                    cas_values["title"] = new_title
                if new_state is not None:
                    cas_values["validation_state"] = new_state
                if data.set_archived:
                    cas_values["archived_at_utc"] = new_archived_dt
                cas_stmt = (
                    sa_update(Dossier)
                    .where(
                        Dossier.dossier_id == clean_id,
                        Dossier.classification_rank == current_rank,
                    )
                    .values(**cas_values)
                )
                cas_res = self._db.execute(cas_stmt)
                rowcount = getattr(cas_res, "rowcount", None)
                if rowcount is not None and rowcount != 1:
                    self._safe_rollback()
                    raise DossierTriageConflictError(
                        "Conflito concorrente ao actualizar classificação do dossier."
                    )

        if new_title is not None:
            row.title = new_title
        if requested_rank is not None:
            row.classification_rank = requested_rank
        if new_state is not None:
            row.validation_state = new_state
        if data.set_archived:
            row.archived_at_utc = new_archived_dt
        row.updated_at_utc = now

        self._flush_data()
        dto = self._to_dossier_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="dossier.update",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "dossier_id": clean_id,
                        "previous_classification_rank": current_rank,
                        "classification_rank": dto.classification_rank,
                        "validation_state": dto.validation_state.value,
                        "archived": dto.archived_at_utc is not None,
                        "is_synthetic": dto.is_synthetic,
                    }
                ),
            )
        )
        return dto

    def attach_artifact(
        self,
        data: DossierArtifactCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierArtifactDTO:
        from .models import Dossier, DossierArtifactModel, TriageItem

        artifact_id = validate_safe_id(data.artifact_id, "artifact_id")
        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        source = validate_non_blank_text(data.source, "source", max_len=128)
        artifact_type = validate_non_blank_text(data.artifact_type, "artifact_type", max_len=64)
        bucket = validate_evidence_bucket(data.bucket)
        rank = validate_classification_rank(data.classification_rank)
        state = validate_validation_state(data.validation_state)
        corr_id = validate_non_blank_text(data.correlation_id, "correlation_id", max_len=128)
        summary = validate_non_blank_text(data.summary, "summary", max_len=500)
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")
        prov_dt = validate_utc_datetime(data.provenance_date_utc, "provenance_date_utc", allow_none=True)

        source_item_id: str | None = None
        if data.source_triage_item_id is not None:
            source_item_id = validate_safe_id(data.source_triage_item_id, "source_triage_item_id")

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier '{dossier_id}' não encontrado.")
        if bool(dossier_row.is_synthetic) != is_synthetic:
            raise SyntheticIsolationError(
                "Isolamento sintético violado: artefacto e dossier possuem is_synthetic incompatível."
            )

        if source_item_id is not None:
            triage_row = self._db.get(TriageItem, source_item_id)
            if triage_row is None:
                raise DossierTriageNotFoundError(f"Item de triagem '{source_item_id}' não encontrado.")
            if bool(triage_row.is_synthetic) != is_synthetic:
                raise SyntheticIsolationError(
                    "Isolamento sintético violado: artefacto e triage_item possuem is_synthetic incompatível."
                )

        if self._db.get(DossierArtifactModel, artifact_id) is not None:
            raise DossierTriageConflictError(f"Artefacto '{artifact_id}' já existe.")

        now = self._now_utc()
        row = DossierArtifactModel(
            artifact_id=artifact_id,
            dossier_id=dossier_id,
            source_triage_item_id=source_item_id,
            source=source,
            artifact_type=artifact_type,
            bucket=bucket.value,
            classification_rank=rank,
            provenance_date_utc=prov_dt,
            validation_state=state.value,
            correlation_id=corr_id,
            is_synthetic=is_synthetic,
            summary=summary,
            created_at_utc=now,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_artifact_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="artifact.attach",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "artifact_id": artifact_id,
                        "dossier_id": dossier_id,
                        "bucket": bucket.value,
                        "classification_rank": rank,
                        "source_triage_item_id": source_item_id,
                        "correlation_id": corr_id,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def create_node(
        self,
        data: DossierNodeCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierNodeDTO:
        from .models import Dossier, DossierNode

        node_id = validate_safe_id(data.node_id, "node_id")
        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        label = validate_non_blank_text(data.label, "label", max_len=200)
        node_type = validate_non_blank_text(data.node_type, "node_type", max_len=64)
        source = validate_non_blank_text(data.source, "source", max_len=128)
        rank = validate_classification_rank(data.classification_rank)
        state = validate_validation_state(data.validation_state)
        corr_id = validate_non_blank_text(data.correlation_id, "correlation_id", max_len=128)
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")
        prov_dt = validate_utc_datetime(data.provenance_date_utc, "provenance_date_utc", allow_none=True)

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier '{dossier_id}' não encontrado.")
        if bool(dossier_row.is_synthetic) != is_synthetic:
            raise SyntheticIsolationError(
                "Isolamento sintético violado: nó e dossier possuem is_synthetic incompatível."
            )

        if self._db.get(DossierNode, node_id) is not None:
            raise DossierTriageConflictError(f"Nó '{node_id}' já existe.")

        now = self._now_utc()
        row = DossierNode(
            node_id=node_id,
            dossier_id=dossier_id,
            label=label,
            node_type=node_type,
            source=source,
            classification_rank=rank,
            provenance_date_utc=prov_dt,
            validation_state=state.value,
            correlation_id=corr_id,
            is_synthetic=is_synthetic,
            created_at_utc=now,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_node_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="node.create",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "node_id": node_id,
                        "dossier_id": dossier_id,
                        "node_type": node_type,
                        "classification_rank": rank,
                        "correlation_id": corr_id,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def link_node_artifact(
        self,
        *,
        node_id: str,
        artifact_id: str,
        dossier_id: str,
        is_synthetic: bool,
        actor: str,
        ip_address: str = "internal",
    ) -> None:
        from .models import DossierArtifactModel, DossierNode, DossierNodeArtifact

        clean_node = validate_safe_id(node_id, "node_id")
        clean_art = validate_safe_id(artifact_id, "artifact_id")
        clean_dos = validate_safe_id(dossier_id, "dossier_id")
        syn_flag = validate_bool(is_synthetic, "is_synthetic")

        node_row = self._db.get(DossierNode, clean_node)
        if node_row is None:
            raise DossierTriageNotFoundError(f"Nó '{clean_node}' não encontrado.")
        art_row = self._db.get(DossierArtifactModel, clean_art)
        if art_row is None:
            raise DossierTriageNotFoundError(f"Artefacto '{clean_art}' não encontrado.")

        if bool(node_row.is_synthetic) != syn_flag or bool(art_row.is_synthetic) != syn_flag:
            raise SyntheticIsolationError(
                "Isolamento sintético violado na associação nó-artefacto."
            )
        if node_row.dossier_id != clean_dos or art_row.dossier_id != clean_dos:
            raise CrossDossierReferenceError(
                "Associação nó-artefacto cruzada entre dossiers distintos não permitida."
            )

        if self._db.get(DossierNodeArtifact, (clean_node, clean_art)) is not None:
            raise DossierTriageConflictError("Associação nó-artefacto já existe.")

        row = DossierNodeArtifact(
            node_id=clean_node,
            artifact_id=clean_art,
            dossier_id=clean_dos,
            is_synthetic=syn_flag,
        )
        self._db.add(row)
        self._flush_data()

        self._commit_with_audit(
            AuditEntry(
                event="node_artifact.link",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "dossier_id": clean_dos,
                        "node_id": clean_node,
                        "artifact_id": clean_art,
                        "is_synthetic": syn_flag,
                    }
                ),
            )
        )

    def create_edge(
        self,
        data: DossierEdgeCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierEdgeDTO:
        from .models import Dossier, DossierArtifactModel, DossierEdge, DossierNode

        edge_id = validate_safe_id(data.edge_id, "edge_id")
        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        src_node_id = validate_safe_id(data.source_node_id, "source_node_id")
        tgt_node_id = validate_safe_id(data.target_node_id, "target_node_id")
        if src_node_id == tgt_node_id:
            raise DossierTriageValidationError("Aresta auto-referenciada (self-loop) proibida.")

        relation_type = validate_relation_type(data.relation_type)
        explicit_basis = validate_explicit_basis(data.explicit_basis)
        ev_art_id = validate_safe_id(data.evidence_artifact_id, "evidence_artifact_id")
        source = validate_non_blank_text(data.source, "source", max_len=128)
        rank = validate_classification_rank(data.classification_rank)
        state = validate_validation_state(data.validation_state)
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier '{dossier_id}' não encontrado.")
        if bool(dossier_row.is_synthetic) != is_synthetic:
            raise SyntheticIsolationError(
                "Isolamento sintético violado: aresta e dossier possuem is_synthetic incompatível."
            )

        src_row = self._db.get(DossierNode, src_node_id)
        tgt_row = self._db.get(DossierNode, tgt_node_id)
        art_row = self._db.get(DossierArtifactModel, ev_art_id)
        if src_row is None or tgt_row is None:
            raise DossierTriageNotFoundError("Nó de origem ou destino não encontrado.")
        if art_row is None:
            raise DossierTriageNotFoundError(f"Artefacto de evidência '{ev_art_id}' não encontrado.")

        if (
            bool(src_row.is_synthetic) != is_synthetic
            or bool(tgt_row.is_synthetic) != is_synthetic
            or bool(art_row.is_synthetic) != is_synthetic
        ):
            raise SyntheticIsolationError(
                "Isolamento sintético violado em nós/artefacto referenciados pela aresta."
            )
        if src_row.dossier_id != dossier_id or tgt_row.dossier_id != dossier_id or art_row.dossier_id != dossier_id:
            raise CrossDossierReferenceError(
                "Aresta com referência cruzada para nós ou artefacto de outro dossier não permitida."
            )

        if self._db.get(DossierEdge, edge_id) is not None:
            raise DossierTriageConflictError(f"Aresta '{edge_id}' já existe.")

        now = self._now_utc()
        row = DossierEdge(
            edge_id=edge_id,
            dossier_id=dossier_id,
            source_node_id=src_node_id,
            target_node_id=tgt_node_id,
            relation_type=relation_type,
            explicit_basis=explicit_basis,
            evidence_artifact_id=ev_art_id,
            source=source,
            classification_rank=rank,
            validation_state=state.value,
            is_synthetic=is_synthetic,
            created_at_utc=now,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_edge_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="edge.create",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "edge_id": edge_id,
                        "dossier_id": dossier_id,
                        "source_node_id": src_node_id,
                        "target_node_id": tgt_node_id,
                        "relation_type": relation_type,
                        "evidence_artifact_id": ev_art_id,
                        "classification_rank": rank,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def create_temporal_event(
        self,
        data: DossierTemporalEventCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierTemporalEventDTO:
        from .models import Dossier, DossierArtifactModel, DossierNode, DossierTemporalEvent

        event_id = validate_safe_id(data.event_id, "event_id")
        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        artifact_id = validate_safe_id(data.artifact_id, "artifact_id")
        node_id = validate_safe_id(data.node_id, "node_id") if data.node_id is not None else None
        occurred_dt = validate_utc_datetime(data.occurred_at_utc, "occurred_at_utc", allow_none=True)
        label = validate_non_blank_text(data.label, "label", max_len=240)
        source = validate_non_blank_text(data.source, "source", max_len=128)
        bucket = validate_evidence_bucket(data.bucket)
        rank = validate_classification_rank(data.classification_rank)
        state = validate_validation_state(data.validation_state)
        corr_id = validate_non_blank_text(data.correlation_id, "correlation_id", max_len=128)
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier '{dossier_id}' não encontrado.")
        if bool(dossier_row.is_synthetic) != is_synthetic:
            raise SyntheticIsolationError(
                "Isolamento sintético violado: evento temporal e dossier incompatíveis."
            )

        art_row = self._db.get(DossierArtifactModel, artifact_id)
        if art_row is None:
            raise DossierTriageNotFoundError(f"Artefacto '{artifact_id}' não encontrado.")
        if bool(art_row.is_synthetic) != is_synthetic:
            raise SyntheticIsolationError(
                "Isolamento sintético violado: evento temporal e artefacto incompatíveis."
            )
        if art_row.dossier_id != dossier_id:
            raise CrossDossierReferenceError(
                "Evento temporal com artefacto de outro dossier não permitido."
            )

        if node_id is not None:
            node_row = self._db.get(DossierNode, node_id)
            if node_row is None:
                raise DossierTriageNotFoundError(f"Nó '{node_id}' não encontrado.")
            if bool(node_row.is_synthetic) != is_synthetic:
                raise SyntheticIsolationError(
                    "Isolamento sintético violado: evento temporal e nó incompatíveis."
                )
            if node_row.dossier_id != dossier_id:
                raise CrossDossierReferenceError(
                    "Evento temporal com nó de outro dossier não permitido."
                )

        if self._db.get(DossierTemporalEvent, event_id) is not None:
            raise DossierTriageConflictError(f"Evento temporal '{event_id}' já existe.")

        now = self._now_utc()
        row = DossierTemporalEvent(
            event_id=event_id,
            dossier_id=dossier_id,
            node_id=node_id,
            artifact_id=artifact_id,
            occurred_at_utc=occurred_dt,
            label=label,
            source=source,
            bucket=bucket.value,
            classification_rank=rank,
            validation_state=state.value,
            correlation_id=corr_id,
            is_synthetic=is_synthetic,
            created_at_utc=now,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_event_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="event.create",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "event_id": event_id,
                        "dossier_id": dossier_id,
                        "artifact_id": artifact_id,
                        "node_id": node_id,
                        "bucket": bucket.value,
                        "classification_rank": rank,
                        "correlation_id": corr_id,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def assign_required_compartment(
        self,
        data: DossierCompartmentAssignInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> DossierCompartmentDTO:
        from .models import Dossier, DossierRequiredCompartment

        dossier_id = validate_safe_id(data.dossier_id, "dossier_id")
        code = validate_compartment_code(data.compartment_code)
        assigned_by = uuid.UUID(validate_uuid_str(data.assigned_by_user_id, "assigned_by_user_id"))

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier '{dossier_id}' não encontrado.")

        if self._db.get(DossierRequiredCompartment, (dossier_id, code)) is not None:
            raise DossierTriageConflictError(
                f"Compartimento '{code}' já atribuído ao dossier '{dossier_id}'."
            )

        now = self._now_utc()
        row = DossierRequiredCompartment(
            dossier_id=dossier_id,
            compartment_code=code,
            assigned_by_user_id=assigned_by,
            assigned_at_utc=now,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_compartment_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="dossier.compartment.assign",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "dossier_id": dossier_id,
                        "compartment_code": code,
                        "is_synthetic": bool(dossier_row.is_synthetic),
                    }
                ),
            )
        )
        return dto

    # ------------------------------------------------------------------
    # TriageRepositoryPort
    # ------------------------------------------------------------------

    def enqueue_triage_item(
        self,
        data: TriageItemCreateInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO:
        from .models import TriageItem

        item_id = validate_safe_id(data.item_id, "item_id")
        provider_id = validate_non_blank_text(data.provider_id, "provider_id", max_len=64)
        source_id = validate_non_blank_text(data.source_id, "source_id", max_len=128)
        corr_id = validate_non_blank_text(data.correlation_id, "correlation_id", max_len=128)
        query_hash = validate_sha256_hex(data.query_hash, "query_hash")
        rank = validate_classification_rank(data.classification_rank)
        is_synthetic = validate_bool(data.is_synthetic, "is_synthetic")
        if not isinstance(data.payload_json, dict):
            raise DossierTriageValidationError("payload_json deve ser um objecto JSON.")

        if self._db.get(TriageItem, item_id) is not None:
            raise DossierTriageConflictError(f"Item de triagem '{item_id}' já existe.")

        now = self._now_utc()
        row = TriageItem(
            item_id=item_id,
            provider_id=provider_id,
            source_id=source_id,
            correlation_id=corr_id,
            query_hash=query_hash,
            triage_status=TriageStatus.QUARANTINED.value,
            classification_rank=rank,
            is_synthetic=is_synthetic,
            payload_json=dict(data.payload_json),
            promoted_dossier_id=None,
            decision_by_user_id=None,
            decision_reason=None,
            ingested_at_utc=now,
            decided_at_utc=None,
        )
        self._db.add(row)
        self._flush_data()
        dto = self._to_triage_dto(row)

        self._commit_with_audit(
            AuditEntry(
                event="triage.enqueue",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "item_id": item_id,
                        "provider_id": provider_id,
                        "source_id": source_id,
                        "query_hash": query_hash,
                        "classification_rank": rank,
                        "correlation_id": corr_id,
                        "is_synthetic": is_synthetic,
                    }
                ),
            )
        )
        return dto

    def get_triage_item(self, item_id: str) -> TriageItemDTO | None:
        from .models import TriageItem

        clean_id = validate_safe_id(item_id, "item_id")
        row = self._db.get(TriageItem, clean_id)
        return self._to_triage_dto(row) if row is not None else None

    def list_triage_items(
        self,
        *,
        limit: int = DOSSIER_TRIAGE_PAGE_DEFAULT,
        offset: int = 0,
        status: TriageStatus | None = None,
        is_synthetic: bool | None = None,
        correlation_id: str | None = None,
        min_rank: int | None = None,
        max_rank: int | None = None,
        owner_user_id: str | None = None,
        allowed_compartments: frozenset[str] | None = None,
    ) -> PageResult[TriageItemDTO]:
        page = validate_pagination(limit, offset)
        from sqlalchemy import func, select
        from .models import TriageItem

        filters: list[Any] = []
        if status is not None:
            norm_status = validate_triage_status(status)
            filters.append(TriageItem.triage_status == norm_status.value)
        if is_synthetic is not None:
            syn_flag = validate_bool(is_synthetic, "is_synthetic")
            filters.append(TriageItem.is_synthetic.is_(syn_flag))
        if correlation_id is not None:
            clean_corr = validate_non_blank_text(correlation_id, "correlation_id", max_len=128)
            filters.append(TriageItem.correlation_id == clean_corr)
        if min_rank is not None:
            rmin = validate_classification_rank(min_rank, "min_rank")
            filters.append(TriageItem.classification_rank >= rmin)
        if max_rank is not None:
            rmax = validate_classification_rank(max_rank, "max_rank")
            filters.append(TriageItem.classification_rank <= rmax)
        if min_rank is not None and max_rank is not None and min_rank > max_rank:
            raise DossierTriageValidationError("min_rank não pode exceder max_rank.")

        if owner_user_id is not None:
            from sqlalchemy import and_, exists, or_
            from .models import Dossier, DossierRequiredCompartment

            owner_str = validate_uuid_str(owner_user_id, "owner_user_id")
            owner_uuid = uuid.UUID(owner_str)
            quarantined_cond = and_(
                TriageItem.triage_status == TriageStatus.QUARANTINED.value,
                func.coalesce(TriageItem.payload_json["owner_user_id"].astext, owner_str)
                == owner_str,
            )
            promoted_dossier_stmt = select(Dossier.dossier_id).where(
                Dossier.dossier_id == TriageItem.promoted_dossier_id,
                Dossier.created_by_user_id == owner_uuid,
            )
            if max_rank is not None:
                promoted_dossier_stmt = promoted_dossier_stmt.where(
                    Dossier.classification_rank <= validate_classification_rank(max_rank, "max_rank")
                )
            if allowed_compartments is not None:
                missing_comp_stmt = select(DossierRequiredCompartment.dossier_id).where(
                    DossierRequiredCompartment.dossier_id == Dossier.dossier_id
                )
                if allowed_compartments:
                    missing_comp_stmt = missing_comp_stmt.where(
                        DossierRequiredCompartment.compartment_code.notin_(
                            sorted(allowed_compartments)
                        )
                    )
                promoted_dossier_stmt = promoted_dossier_stmt.where(~exists(missing_comp_stmt))
            promoted_cond = and_(
                TriageItem.triage_status == TriageStatus.PROMOTED.value,
                exists(promoted_dossier_stmt),
            )
            discarded_cond = and_(
                TriageItem.triage_status == TriageStatus.DISCARDED.value,
                TriageItem.decision_by_user_id == owner_uuid,
            )
            filters.append(or_(quarantined_cond, promoted_cond, discarded_cond))

        count_stmt = select(func.count()).select_from(TriageItem)
        if filters:
            count_stmt = count_stmt.where(*filters)
        total = int(self._db.scalar(count_stmt) or 0)

        stmt = select(TriageItem)
        if filters:
            stmt = stmt.where(*filters)
        stmt = (
            stmt.order_by(TriageItem.ingested_at_utc.desc(), TriageItem.item_id.asc())
            .offset(page.offset)
            .limit(page.limit)
        )
        items = tuple(self._to_triage_dto(r) for r in self._db.scalars(stmt))
        return PageResult(items=items, total=total, limit=page.limit, offset=page.offset)

    @staticmethod
    def _derived_triage_id(prefix: str, item_id: str) -> str:
        candidate = f"{prefix}:{item_id}"
        if len(candidate) <= 128:
            return candidate
        digest = hashlib.sha256(item_id.encode("utf-8")).hexdigest()[:24]
        return f"{prefix}:{digest}"

    def promote_triage_item(
        self,
        data: TriagePromoteInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO:
        from .models import (
            Dossier,
            DossierArtifactModel,
            DossierNode,
            DossierNodeArtifact,
            DossierTemporalEvent,
            TriageItem,
        )

        item_id = validate_safe_id(data.item_id, "item_id")
        dossier_id = validate_safe_id(data.promoted_dossier_id, "promoted_dossier_id")
        decision_by = uuid.UUID(validate_uuid_str(data.decision_by_user_id, "decision_by_user_id"))
        reason = (
            validate_non_blank_text(data.decision_reason, "decision_reason", max_len=280)
            if data.decision_reason is not None
            else None
        )

        item_row = self._db.get(TriageItem, item_id)
        if item_row is None:
            raise DossierTriageNotFoundError(f"Item de triagem '{item_id}' não encontrado.")
        if item_row.triage_status != TriageStatus.QUARANTINED.value:
            raise DossierTriageConflictError(
                f"Item '{item_id}' em estado '{item_row.triage_status}' não pode ser promovido."
            )

        dossier_row = self._db.get(Dossier, dossier_id)
        if dossier_row is None:
            raise DossierTriageNotFoundError(f"Dossier destino '{dossier_id}' não encontrado.")
        if bool(dossier_row.is_synthetic) != bool(item_row.is_synthetic):
            raise SyntheticIsolationError(
                "Isolamento sintético violado: não é permitido promover item sintético para dossier operacional (ou vice-versa)."
            )

        now = self._now_utc()
        ingested_at = _ensure_utc(item_row.ingested_at_utc)
        if ingested_at is None:
            raise DossierTriageValidationError("ingested_at_utc do item de triagem ausente ou inválido.")
        if now < ingested_at:
            raise DossierTriageValidationError("decided_at_utc não pode anteceder ingested_at_utc.")

        item_row.triage_status = TriageStatus.PROMOTED.value
        item_row.promoted_dossier_id = dossier_id
        item_row.decision_by_user_id = decision_by
        item_row.decision_reason = reason
        item_row.decided_at_utc = now

        # Atomically materialize promoted triage provenance inside the target dossier.
        # Strict honesty: UNVERIFIED_CONTENT / UNVERIFIED, same is_synthetic, zero raw payload/PII dump.
        artifact_id = self._derived_triage_id("art:tri", item_id)
        node_id = self._derived_triage_id("nod:tri", item_id)
        event_id = self._derived_triage_id("evt:tri", item_id)
        source_val = str(item_row.source_id)[:128]
        provider_val = str(item_row.provider_id)[:64]
        qhash_prefix = str(item_row.query_hash)[:12]
        item_rank = int(item_row.classification_rank)
        item_synthetic = bool(item_row.is_synthetic)
        summary_base = f"Item OSINT promovido da triagem ({provider_val}, qHash:{qhash_prefix})."
        summary_val = (f"{summary_base} Motivo: {reason}" if reason else summary_base)[:500]
        label_val = f"{provider_val}:{item_id}"[:200]
        event_label = f"Promoção de triagem ({provider_val}) · {item_id}"[:240]

        if self._db.get(DossierArtifactModel, artifact_id) is None:
            self._db.add(
                DossierArtifactModel(
                    artifact_id=artifact_id,
                    dossier_id=dossier_id,
                    source_triage_item_id=item_id,
                    source=source_val,
                    artifact_type=provider_val,
                    bucket=EvidenceBucket.UNVERIFIED_CONTENT.value,
                    classification_rank=item_rank,
                    provenance_date_utc=ingested_at,
                    validation_state=ValidationState.UNVERIFIED.value,
                    correlation_id=item_row.correlation_id,
                    is_synthetic=item_synthetic,
                    summary=summary_val,
                    created_at_utc=now,
                )
            )
        if self._db.get(DossierNode, node_id) is None:
            self._db.add(
                DossierNode(
                    node_id=node_id,
                    dossier_id=dossier_id,
                    label=label_val,
                    node_type=provider_val,
                    source=source_val,
                    classification_rank=item_rank,
                    provenance_date_utc=ingested_at,
                    validation_state=ValidationState.UNVERIFIED.value,
                    correlation_id=item_row.correlation_id,
                    is_synthetic=item_synthetic,
                    created_at_utc=now,
                )
            )
        self._flush_data()

        if self._db.get(DossierNodeArtifact, (node_id, artifact_id)) is None:
            self._db.add(
                DossierNodeArtifact(
                    node_id=node_id,
                    artifact_id=artifact_id,
                    dossier_id=dossier_id,
                    is_synthetic=item_synthetic,
                )
            )
        if self._db.get(DossierTemporalEvent, event_id) is None:
            self._db.add(
                DossierTemporalEvent(
                    event_id=event_id,
                    dossier_id=dossier_id,
                    node_id=node_id,
                    artifact_id=artifact_id,
                    occurred_at_utc=ingested_at,
                    label=event_label,
                    source=source_val,
                    bucket=EvidenceBucket.UNVERIFIED_CONTENT.value,
                    classification_rank=item_rank,
                    validation_state=ValidationState.UNVERIFIED.value,
                    correlation_id=item_row.correlation_id,
                    is_synthetic=item_synthetic,
                    created_at_utc=now,
                )
            )

        self._flush_data()
        dto = self._to_triage_dto(item_row)

        self._commit_with_audit(
            AuditEntry(
                event="triage.promote",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "item_id": item_id,
                        "promoted_dossier_id": dossier_id,
                        "materialized_artifact_id": artifact_id,
                        "materialized_node_id": node_id,
                        "materialized_event_id": event_id,
                        "correlation_id": dto.correlation_id,
                        "is_synthetic": dto.is_synthetic,
                    }
                ),
            )
        )
        return dto

    def discard_triage_item(
        self,
        data: TriageDiscardInput,
        *,
        actor: str,
        ip_address: str = "internal",
    ) -> TriageItemDTO:
        from .models import TriageItem

        item_id = validate_safe_id(data.item_id, "item_id")
        decision_by = uuid.UUID(validate_uuid_str(data.decision_by_user_id, "decision_by_user_id"))
        reason = (
            validate_non_blank_text(data.decision_reason, "decision_reason", max_len=280)
            if data.decision_reason is not None
            else None
        )

        item_row = self._db.get(TriageItem, item_id)
        if item_row is None:
            raise DossierTriageNotFoundError(f"Item de triagem '{item_id}' não encontrado.")
        if item_row.triage_status != TriageStatus.QUARANTINED.value:
            raise DossierTriageConflictError(
                f"Item '{item_id}' em estado '{item_row.triage_status}' não pode ser descartado."
            )

        now = self._now_utc()
        ingested_at = _ensure_utc(item_row.ingested_at_utc)
        if ingested_at is None:
            raise DossierTriageValidationError("ingested_at_utc do item de triagem ausente ou inválido.")
        if now < ingested_at:
            raise DossierTriageValidationError("decided_at_utc não pode anteceder ingested_at_utc.")

        redacted_envelope = build_discarded_payload_envelope(
            item_row.payload_json if isinstance(item_row.payload_json, dict) else {},
            redacted_at_utc=now,
        )
        validate_discarded_payload_envelope(redacted_envelope)

        item_row.triage_status = TriageStatus.DISCARDED.value
        item_row.promoted_dossier_id = None
        item_row.decision_by_user_id = decision_by
        item_row.decision_reason = reason
        item_row.decided_at_utc = now
        item_row.payload_json = redacted_envelope

        self._flush_data()
        dto = self._to_triage_dto(item_row)

        self._commit_with_audit(
            AuditEntry(
                event="triage.discard",
                actor=actor,
                outcome="ALLOWED",
                ip_address=ip_address,
                detail=_safe_json_detail(
                    {
                        "item_id": item_id,
                        "redaction_reason": redacted_envelope["reason"],
                        "original_sha256": redacted_envelope["original_sha256"],
                        "correlation_id": dto.correlation_id,
                        "is_synthetic": dto.is_synthetic,
                    }
                ),
            )
        )
        return dto
