"""PostgreSQL / SQLAlchemy adapter for watchlists, append-only versions, outbox, and dead-letter.

All write operations are strictly atomic (single DB transaction including audit_events
and immutable version/transition/dead-letter ledger inserts).
Worker claiming uses PostgreSQL FOR UPDATE SKIP LOCKED with expired-lease crash recovery.
GET polling is strictly read-only and NEVER mutates PROCESSAMENTO -> ENTREGUE.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from sqlalchemy import and_, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ....models import (
    AuditEvent,
    WatchlistAlertModel,
    WatchlistAlertTransitionModel,
    WatchlistDeadLetterModel,
    WatchlistModel,
    WatchlistOutboxModel,
    WatchlistVersionModel,
)
from ...domain import (
    ALERT_STATUSES,
    CLASSIFICATION_BY_RANK,
    WATCHLIST_SCOPES,
    WATCHLIST_SEVERITIES,
    WATCHLIST_STATUSES,
    ClaimedOutboxItem,
    WatchlistDomainError,
    assert_public_clearance_ceiling,
    compute_alert_dedupe_key,
    compute_retry_backoff_seconds,
    is_record_eligible_for_operational_alert,
    record_matches_watchlist,
    validate_alert_transition,
    validate_identifier,
    validate_keywords,
)
from ...metrics import (
    OutboxMetricRecord,
    QueueAlertThresholds,
    compute_outbox_metrics,
)
from ...ports import WatchlistRepository


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_uuid(raw: str | None) -> uuid.UUID | None:
    if not raw:
        return None
    return uuid.UUID(str(raw))


class _CreateConflictRetry(Exception):
    """Internal control-flow signal to roll back and retry after a concurrent conflict."""


class _AlertConflictSavepoint(Exception):
    """Internal control-flow signal to roll back the insert savepoint on dedupe conflict."""


def _watchlist_to_dict(row: WatchlistModel, *, match_count: int = 0) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "scope": row.scope,
        "entityType": row.entity_type or "",
        "keywords": list(row.keywords_json or []),
        "severity": row.severity,
        "status": row.status,
        "statusReason": row.status_reason,
        "intervalSeconds": int(row.interval_seconds),
        "version": int(row.version),
        "classificationRank": int(row.classification_rank),
        "classificationLevel": CLASSIFICATION_BY_RANK.get(int(row.classification_rank), "PUBLICO"),
        "isSynthetic": bool(row.is_synthetic),
        "storageMode": "postgresql",
        "matchCount": int(match_count),
        "clientRequestId": row.client_request_id,
        "createdBy": row.created_by_actor,
        "updatedBy": row.updated_by_actor,
        "lastEvaluatedAt": row.last_evaluated_at_utc.isoformat() if row.last_evaluated_at_utc else None,
        "createdAt": row.created_at_utc.isoformat(),
        "updatedAt": row.updated_at_utc.isoformat(),
    }


def _alert_to_dict(row: WatchlistAlertModel) -> dict[str, Any]:
    return {
        "id": row.id,
        "seq": int(row.seq),
        "dedupeKey": row.dedupe_key.strip(),
        "watchlistId": row.watchlist_id,
        "watchlistVersion": int(row.watchlist_version),
        "watchlistName": row.watchlist_name,
        "severity": row.severity,
        "status": row.status,
        "statusReason": row.status_reason,
        "sourceRecordId": row.source_record_id,
        "sourceRecordKey": row.source_record_key,
        "sourceRecordVersion": int(row.source_record_version),
        "matchedTerms": list(row.matched_terms_json or []),
        "summary": row.summary,
        "classificationRank": int(row.classification_rank),
        "classificationLevel": CLASSIFICATION_BY_RANK.get(int(row.classification_rank), "PUBLICO"),
        "isSynthetic": bool(row.is_synthetic),
        "storageMode": "postgresql",
        "deliveryCount": int(row.delivery_count),
        "createdAuditEventId": str(row.created_audit_event_id),
        "deliveryAuditEventId": str(row.delivery_audit_event_id) if row.delivery_audit_event_id else None,
        "ackAuditEventId": str(row.ack_audit_event_id) if row.ack_audit_event_id else None,
        "createdAt": row.created_at_utc.isoformat(),
        "deliveredAt": row.delivered_at_utc.isoformat() if row.delivered_at_utc else None,
        "acknowledgedAt": row.acknowledged_at_utc.isoformat() if row.acknowledged_at_utc else None,
        "acknowledgedBy": row.acknowledged_by_actor,
        "ackNote": row.acknowledgement_note,
        "acknowledgementNote": row.acknowledgement_note,
    }


def _new_audit(
    *,
    event: str,
    actor: str,
    outcome: str,
    detail: str,
    now: datetime,
    ip_address: str = "internal",
) -> AuditEvent:
    return AuditEvent(
        id=uuid.uuid4(),
        timestamp=now,
        event=event[:64],
        actor=actor[:120],
        outcome=outcome,
        ip_address=ip_address[:64],
        detail=detail[:2000],
    )


class SqlAlchemyWatchlistRepository(WatchlistRepository):
    """Real PostgreSQL repository implementing WatchlistRepository."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def create_watchlist(
        self,
        *,
        name: str,
        keywords: list[str],
        scope: str = "all",
        entity_type: str | None = None,
        severity: str = "MEDIUM",
        interval_seconds: int = 30,
        actor: str,
        actor_user_id: str | None = None,
        client_request_id: str | None = None,
        classification_rank: int | None = None,
        classification_level: str | None = None,
        is_synthetic: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        rank, _level = assert_public_clearance_ceiling(
            classification_rank=classification_rank,
            classification_level=classification_level,
        )
        clean_name = name.strip()
        if not clean_name or len(clean_name) > 160:
            raise WatchlistDomainError("name deve ter entre 1 e 160 caracteres.")
        clean_scope = scope.strip().lower()
        if clean_scope not in WATCHLIST_SCOPES:
            raise WatchlistDomainError("scope inválido.")
        clean_severity = severity.strip().upper()
        if clean_severity not in WATCHLIST_SEVERITIES:
            raise WatchlistDomainError("severity inválida.")
        clean_keywords = validate_keywords(keywords)
        if not isinstance(interval_seconds, int) or interval_seconds < 5 or interval_seconds > 86400:
            raise WatchlistDomainError("interval_seconds deve estar entre 5 e 86400.")
        clean_req_id = client_request_id.strip()[:120] if client_request_id and client_request_id.strip() else None
        clean_actor = actor.strip()[:120]
        if not clean_actor:
            raise WatchlistDomainError("actor obrigatório.")

        now = _utc_now()
        max_attempts = 2

        for attempt in range(max_attempts):
            wl_id = f"wl-{uuid.uuid4().hex[:20]}"
            with self._session_factory() as session:
                try:
                    with session.begin():
                        if clean_req_id is not None:
                            existing = session.scalar(
                                select(WatchlistModel)
                                .where(
                                    WatchlistModel.created_by_actor == clean_actor,
                                    WatchlistModel.client_request_id == clean_req_id,
                                )
                                .execution_options(populate_existing=True)
                            )
                            if existing is not None:
                                return _watchlist_to_dict(existing), True

                        insert_stmt = (
                            pg_insert(WatchlistModel)
                            .values(
                                id=wl_id,
                                name=clean_name,
                                scope=clean_scope,
                                entity_type=entity_type.strip()[:64] if entity_type and entity_type.strip() else None,
                                keywords_json=clean_keywords,
                                severity=clean_severity,
                                status="ACTIVO",
                                status_reason=None,
                                interval_seconds=interval_seconds,
                                version=1,
                                classification_rank=rank,
                                is_synthetic=bool(is_synthetic),
                                client_request_id=clean_req_id,
                                created_by_user_id=_as_uuid(actor_user_id),
                                created_by_actor=clean_actor,
                                updated_by_actor=clean_actor,
                                created_at_utc=now,
                                updated_at_utc=now,
                            )
                            .on_conflict_do_nothing(
                                index_elements=[WatchlistModel.created_by_actor, WatchlistModel.client_request_id],
                                index_where=WatchlistModel.client_request_id.is_not(None),
                            )
                            .returning(WatchlistModel.id)
                        )
                        inserted_id = session.execute(insert_stmt).scalar_one_or_none()
                        if inserted_id is None:
                            if clean_req_id is not None:
                                existing = session.scalar(
                                    select(WatchlistModel)
                                    .where(
                                        WatchlistModel.created_by_actor == clean_actor,
                                        WatchlistModel.client_request_id == clean_req_id,
                                    )
                                    .execution_options(populate_existing=True)
                                )
                                if existing is not None:
                                    return _watchlist_to_dict(existing), True
                            raise _CreateConflictRetry()

                        created = session.get(WatchlistModel, inserted_id, populate_existing=True)
                        if created is None:
                            raise _CreateConflictRetry()

                        audit = _new_audit(
                            event="WATCHLIST_CREATED",
                            actor=clean_actor,
                            outcome="ALLOWED",
                            detail=f"Watchlist criada ({created.id}, scope={clean_scope}, rank={rank}).",
                            now=now,
                        )
                        session.add(audit)
                        session.flush()

                        session.add(
                            WatchlistVersionModel(
                                id=uuid.uuid4(),
                                watchlist_id=created.id,
                                version=1,
                                change_type="created",
                                snapshot_json=_watchlist_to_dict(created),
                                changed_by_user_id=_as_uuid(actor_user_id),
                                changed_by_actor=clean_actor,
                                audit_event_id=audit.id,
                                changed_at_utc=now,
                            )
                        )
                        return _watchlist_to_dict(created), False
                except _CreateConflictRetry:
                    session.rollback()
                    if attempt + 1 < max_attempts:
                        continue
                    raise WatchlistDomainError(
                        "Conflito de concorrência ao criar watchlist.",
                        code="WATCHLIST_CREATE_CONFLICT",
                    )
                except IntegrityError as exc:
                    session.rollback()
                    if clean_req_id is not None:
                        with self._session_factory() as lookup_session:
                            existing = lookup_session.scalar(
                                select(WatchlistModel)
                                .where(
                                    WatchlistModel.created_by_actor == clean_actor,
                                    WatchlistModel.client_request_id == clean_req_id,
                                )
                                .execution_options(populate_existing=True)
                            )
                            if existing is not None:
                                return _watchlist_to_dict(existing), True
                    if attempt + 1 < max_attempts:
                        continue
                    raise WatchlistDomainError(
                        "Conflito de integridade ao criar watchlist.",
                        code="WATCHLIST_CREATE_CONFLICT",
                    ) from exc

        raise WatchlistDomainError(
            "Conflito de concorrência ao criar watchlist.",
            code="WATCHLIST_CREATE_CONFLICT",
        )

    def update_watchlist(
        self,
        watchlist_id: str,
        *,
        actor: str,
        actor_user_id: str | None = None,
        name: str | None = None,
        keywords: list[str] | None = None,
        scope: str | None = None,
        entity_type: str | None = None,
        severity: str | None = None,
        interval_seconds: int | None = None,
        classification_rank: int | None = None,
        classification_level: str | None = None,
        max_classification_rank: int = 1,
    ) -> dict[str, Any] | None:
        clean_id = validate_identifier(watchlist_id, field_name="watchlist_id")
        if classification_rank is not None or classification_level is not None:
            assert_public_clearance_ceiling(
                classification_rank=classification_rank,
                classification_level=classification_level,
            )
        clean_actor = actor.strip()[:120]
        if not clean_actor:
            raise WatchlistDomainError("actor obrigatório.")
        now = _utc_now()

        with self._session_factory() as session:
            with session.begin():
                row = session.scalar(
                    select(WatchlistModel).where(WatchlistModel.id == clean_id).with_for_update()
                )
                if row is None:
                    return None
                if int(row.classification_rank) > int(max_classification_rank):
                    raise WatchlistDomainError(
                        "Credenciação insuficiente para actualizar esta watchlist.",
                        code="CLEARANCE_PROVIDER_UNCONFIGURED",
                    )
                if name is not None:
                    stripped = name.strip()
                    if not stripped or len(stripped) > 160:
                        raise WatchlistDomainError("name deve ter entre 1 e 160 caracteres.")
                    row.name = stripped
                if keywords is not None:
                    row.keywords_json = validate_keywords(keywords)
                if scope is not None:
                    clean_scope = scope.strip().lower()
                    if clean_scope not in WATCHLIST_SCOPES:
                        raise WatchlistDomainError("scope inválido.")
                    row.scope = clean_scope
                if entity_type is not None:
                    row.entity_type = entity_type.strip()[:64] or None
                if severity is not None:
                    clean_severity = severity.strip().upper()
                    if clean_severity not in WATCHLIST_SEVERITIES:
                        raise WatchlistDomainError("severity inválida.")
                    row.severity = clean_severity
                if interval_seconds is not None:
                    if not isinstance(interval_seconds, int) or interval_seconds < 5 or interval_seconds > 86400:
                        raise WatchlistDomainError("interval_seconds deve estar entre 5 e 86400.")
                    row.interval_seconds = interval_seconds

                row.version = int(row.version) + 1
                row.updated_by_actor = clean_actor
                row.updated_at_utc = now

                audit = _new_audit(
                    event="WATCHLIST_UPDATED",
                    actor=clean_actor,
                    outcome="ALLOWED",
                    detail=f"Watchlist actualizada ({row.id}, v{row.version}).",
                    now=now,
                )
                session.add(audit)
                session.flush()
                snapshot = _watchlist_to_dict(row)
                session.add(
                    WatchlistVersionModel(
                        id=uuid.uuid4(),
                        watchlist_id=row.id,
                        version=row.version,
                        change_type="updated",
                        snapshot_json=snapshot,
                        changed_by_user_id=_as_uuid(actor_user_id),
                        changed_by_actor=clean_actor,
                        audit_event_id=audit.id,
                        changed_at_utc=now,
                    )
                )
                return snapshot

    def set_watchlist_active(
        self,
        watchlist_id: str,
        *,
        active: bool,
        actor: str,
        actor_user_id: str | None = None,
        reason: str | None = None,
        max_classification_rank: int = 1,
    ) -> dict[str, Any] | None:
        clean_id = validate_identifier(watchlist_id, field_name="watchlist_id")
        clean_actor = actor.strip()[:120]
        now = _utc_now()

        with self._session_factory() as session:
            with session.begin():
                row = session.scalar(
                    select(WatchlistModel).where(WatchlistModel.id == clean_id).with_for_update()
                )
                if row is None:
                    return None
                if int(row.classification_rank) > int(max_classification_rank):
                    raise WatchlistDomainError(
                        "Credenciação insuficiente para alterar o estado desta watchlist.",
                        code="CLEARANCE_PROVIDER_UNCONFIGURED",
                    )
                next_status = "ACTIVO" if active else "PAUSADO"
                row.status = next_status
                row.status_reason = reason.strip()[:280] if reason and reason.strip() else None
                row.version = int(row.version) + 1
                row.updated_by_actor = clean_actor
                row.updated_at_utc = now

                audit = _new_audit(
                    event="WATCHLIST_TOGGLED",
                    actor=clean_actor,
                    outcome="ALLOWED",
                    detail=f"Watchlist {row.id} alterada para {next_status} (v{row.version}).",
                    now=now,
                )
                session.add(audit)
                session.flush()
                snapshot = _watchlist_to_dict(row)
                session.add(
                    WatchlistVersionModel(
                        id=uuid.uuid4(),
                        watchlist_id=row.id,
                        version=row.version,
                        change_type="toggled",
                        snapshot_json=snapshot,
                        changed_by_user_id=_as_uuid(actor_user_id),
                        changed_by_actor=clean_actor,
                        audit_event_id=audit.id,
                        changed_at_utc=now,
                    )
                )
                return snapshot

    def enqueue_alert_with_outbox(
        self,
        *,
        watchlist_id: str,
        source_record_id: str,
        source_record_key: str,
        source_record_version: int,
        matched_terms: list[str],
        summary: str,
        actor: str,
        max_attempts: int = 5,
    ) -> tuple[dict[str, Any] | None, bool]:
        clean_wl_id = validate_identifier(watchlist_id, field_name="watchlist_id")
        clean_actor = actor.strip()[:120]
        safe_max_attempts = max(1, min(50, int(max_attempts)))
        now = _utc_now()
        max_retries = 2

        for attempt in range(max_retries):
            dedupe_key: str | None = None
            with self._session_factory() as session:
                try:
                    with session.begin():
                        wl = session.scalar(
                            select(WatchlistModel).where(WatchlistModel.id == clean_wl_id).with_for_update()
                        )
                        if wl is None:
                            return None, False

                        dedupe_key = compute_alert_dedupe_key(
                            watchlist_id=wl.id,
                            watchlist_version=int(wl.version),
                            source_record_id=source_record_id,
                            source_record_version=source_record_version,
                        )
                        existing_alert = session.scalar(
                            select(WatchlistAlertModel)
                            .where(WatchlistAlertModel.dedupe_key == dedupe_key)
                            .execution_options(populate_existing=True)
                        )
                        if existing_alert is not None:
                            return _alert_to_dict(existing_alert), True

                        audit: AuditEvent | None = None
                        inserted_id: str | None = None
                        try:
                            # created_audit_event_id is NOT NULL FK -> audit_events(id), so keep
                            # audit insert + alert insert inside a savepoint and roll back both on conflict.
                            with session.begin_nested():
                                audit = _new_audit(
                                    event="WATCHLIST_ALERT_ENQUEUED",
                                    actor=clean_actor,
                                    outcome="ALLOWED",
                                    detail=f"Alerta enfileirado em PROCESSAMENTO (wl={wl.id}, ref={source_record_key}).",
                                    now=now,
                                )
                                session.add(audit)
                                session.flush()

                                alert_id = f"al-{uuid.uuid4().hex[:20]}"
                                insert_alert = (
                                    pg_insert(WatchlistAlertModel)
                                    .values(
                                        id=alert_id,
                                        dedupe_key=dedupe_key,
                                        watchlist_id=wl.id,
                                        watchlist_version=int(wl.version),
                                        watchlist_name=wl.name,
                                        severity=wl.severity,
                                        status="PROCESSAMENTO",
                                        status_reason="Aguardando despacho do outbox transaccional.",
                                        source_record_id=source_record_id.strip()[:120],
                                        source_record_key=source_record_key.strip()[:120],
                                        source_record_version=int(source_record_version),
                                        matched_terms_json=[
                                            str(t).strip()[:80] for t in matched_terms[:32] if str(t).strip()
                                        ],
                                        summary=summary.strip()[:500],
                                        classification_rank=int(wl.classification_rank),
                                        is_synthetic=bool(wl.is_synthetic),
                                        delivery_count=0,
                                        created_audit_event_id=audit.id,
                                        created_at_utc=now,
                                    )
                                    .on_conflict_do_nothing(index_elements=[WatchlistAlertModel.dedupe_key])
                                    .returning(WatchlistAlertModel.id)
                                )
                                inserted_id = session.execute(insert_alert).scalar_one_or_none()
                                if inserted_id is None:
                                    raise _AlertConflictSavepoint()
                        except _AlertConflictSavepoint:
                            existing_alert = session.scalar(
                                select(WatchlistAlertModel)
                                .where(WatchlistAlertModel.dedupe_key == dedupe_key)
                                .execution_options(populate_existing=True)
                            )
                            if existing_alert is not None:
                                return _alert_to_dict(existing_alert), True
                            raise _CreateConflictRetry()

                        alert = session.get(WatchlistAlertModel, inserted_id, populate_existing=True)
                        if alert is None or audit is None:
                            raise _CreateConflictRetry()

                        validate_alert_transition(None, "PROCESSAMENTO", audit_event_id=str(audit.id))
                        session.add(
                            WatchlistAlertTransitionModel(
                                id=uuid.uuid4(),
                                alert_id=alert.id,
                                from_status=None,
                                to_status="PROCESSAMENTO",
                                worker_id=None,
                                actor=clean_actor,
                                reason="Alerta criado junto com item outbox PENDING.",
                                audit_event_id=audit.id,
                                transitioned_at_utc=now,
                            )
                        )

                        idempotency_key = f"alert-deliver:{dedupe_key}"
                        outbox_payload = {
                            "alertId": alert.id,
                            "seq": int(alert.seq),
                            "watchlistId": wl.id,
                            "watchlistVersion": int(wl.version),
                            "severity": wl.severity,
                            "sourceRecordKey": alert.source_record_key,
                            "classificationRank": int(wl.classification_rank),
                            "isSynthetic": bool(wl.is_synthetic),
                        }
                        session.add(
                            WatchlistOutboxModel(
                                id=uuid.uuid4(),
                                alert_id=alert.id,
                                watchlist_id=wl.id,
                                event_type="WATCHLIST_ALERT_DELIVER",
                                idempotency_key=idempotency_key,
                                payload_json=outbox_payload,
                                status="PENDING",
                                attempt_count=0,
                                max_attempts=safe_max_attempts,
                                next_attempt_at_utc=now,
                                created_at_utc=now,
                                updated_at_utc=now,
                            )
                        )
                        wl.last_evaluated_at_utc = now
                        wl.updated_at_utc = now
                        return _alert_to_dict(alert), False
                except _CreateConflictRetry:
                    session.rollback()
                    if attempt + 1 < max_retries:
                        continue
                    raise WatchlistDomainError(
                        "Conflito de concorrência ao enfileirar alerta.",
                        code="WATCHLIST_ALERT_CONFLICT",
                    )
                except IntegrityError as exc:
                    session.rollback()
                    if dedupe_key is not None:
                        with self._session_factory() as lookup_session:
                            existing_alert = lookup_session.scalar(
                                select(WatchlistAlertModel)
                                .where(WatchlistAlertModel.dedupe_key == dedupe_key)
                                .execution_options(populate_existing=True)
                            )
                            if existing_alert is not None:
                                return _alert_to_dict(existing_alert), True
                    if attempt + 1 < max_retries:
                        continue
                    raise WatchlistDomainError(
                        "Conflito de integridade ao enfileirar alerta.",
                        code="WATCHLIST_ALERT_CONFLICT",
                    ) from exc

        raise WatchlistDomainError(
            "Conflito de concorrência ao enfileirar alerta.",
            code="WATCHLIST_ALERT_CONFLICT",
        )

    def _dead_letter_row_locked(
        self,
        session: Session,
        outbox: WatchlistOutboxModel,
        *,
        worker_id: str,
        error_code: str,
        error_detail: str,
        now: datetime,
    ) -> None:
        clean_code = error_code.strip()[:64] or "OUTBOX_EXHAUSTED"
        clean_detail = error_detail.strip()[:500] or "Tentativas máximas esgotadas."

        audit = _new_audit(
            event="WATCHLIST_OUTBOX_DEAD_LETTERED",
            actor=worker_id[:120],
            outcome="DENIED",
            detail=(
                f"Outbox {outbox.id} movido para dead-letter após "
                f"{outbox.attempt_count}/{outbox.max_attempts} tentativas ({clean_code})."
            ),
            now=now,
        )
        session.add(audit)
        session.flush()

        outbox.status = "DEAD_LETTER"
        outbox.locked_by = None
        outbox.locked_at_utc = None
        outbox.lease_expires_at_utc = None
        outbox.last_error_code = clean_code
        outbox.last_error_detail = clean_detail
        outbox.processed_audit_event_id = audit.id
        outbox.dead_lettered_at_utc = now
        outbox.updated_at_utc = now

        dl_insert = (
            pg_insert(WatchlistDeadLetterModel)
            .values(
                id=uuid.uuid4(),
                outbox_id=outbox.id,
                alert_id=outbox.alert_id,
                watchlist_id=outbox.watchlist_id,
                event_type=outbox.event_type,
                idempotency_key=outbox.idempotency_key,
                final_attempt_count=max(1, int(outbox.attempt_count)),
                error_code=clean_code,
                error_detail=clean_detail,
                payload_snapshot_json=dict(outbox.payload_json or {}),
                audit_event_id=audit.id,
                moved_at_utc=now,
            )
            .on_conflict_do_nothing(index_elements=[WatchlistDeadLetterModel.outbox_id])
        )
        session.execute(dl_insert)

        alert = session.scalar(
            select(WatchlistAlertModel).where(WatchlistAlertModel.id == outbox.alert_id).with_for_update()
        )
        if alert is not None and alert.status != "ENTREGUE":
            prev_status = alert.status
            validate_alert_transition(prev_status, "ERRO", audit_event_id=str(audit.id))
            alert.status = "ERRO"
            alert.status_reason = clean_detail[:280]
            session.add(
                WatchlistAlertTransitionModel(
                    id=uuid.uuid4(),
                    alert_id=alert.id,
                    from_status=prev_status,
                    to_status="ERRO",
                    worker_id=worker_id[:120],
                    actor=worker_id[:120],
                    reason=clean_code,
                    audit_event_id=audit.id,
                    transitioned_at_utc=now,
                )
            )

    def claim_outbox_batch(
        self,
        *,
        worker_id: str,
        limit: int = 20,
        lease_seconds: int = 30,
    ) -> list[ClaimedOutboxItem]:
        clean_worker = worker_id.strip()[:120]
        if not clean_worker:
            raise WatchlistDomainError("worker_id obrigatório.")
        safe_limit = max(1, min(100, int(limit)))
        safe_lease = max(5, min(600, int(lease_seconds)))
        now = _utc_now()
        lease_expires = now + timedelta(seconds=safe_lease)

        claimed: list[ClaimedOutboxItem] = []
        with self._session_factory() as session:
            with session.begin():
                stmt = (
                    select(WatchlistOutboxModel)
                    .where(
                        or_(
                            and_(
                                WatchlistOutboxModel.status == "PENDING",
                                WatchlistOutboxModel.next_attempt_at_utc <= now,
                            ),
                            and_(
                                WatchlistOutboxModel.status == "PROCESSING",
                                WatchlistOutboxModel.lease_expires_at_utc <= now,
                            ),
                        )
                    )
                    .order_by(
                        WatchlistOutboxModel.next_attempt_at_utc.asc(),
                        WatchlistOutboxModel.created_at_utc.asc(),
                    )
                    .limit(safe_limit)
                    .with_for_update(skip_locked=True)
                )
                rows = list(session.scalars(stmt).all())
                for row in rows:
                    if int(row.attempt_count) >= int(row.max_attempts):
                        self._dead_letter_row_locked(
                            session,
                            row,
                            worker_id=clean_worker,
                            error_code="LEASE_EXPIRED_MAX_ATTEMPTS",
                            error_detail="Worker anterior expirou na tentativa máxima; movido para dead-letter.",
                            now=now,
                        )
                        continue

                    row.status = "PROCESSING"
                    row.attempt_count = int(row.attempt_count) + 1
                    row.locked_by = clean_worker
                    row.locked_at_utc = now
                    row.lease_expires_at_utc = lease_expires
                    row.updated_at_utc = now
                    claimed.append(
                        ClaimedOutboxItem(
                            id=str(row.id),
                            alert_id=row.alert_id,
                            watchlist_id=row.watchlist_id,
                            event_type=row.event_type,
                            idempotency_key=row.idempotency_key,
                            payload=dict(row.payload_json or {}),
                            attempt_count=int(row.attempt_count),
                            max_attempts=int(row.max_attempts),
                            locked_by=clean_worker,
                            lease_expires_at_iso=lease_expires.isoformat(),
                        )
                    )
        return claimed

    def mark_outbox_delivered(
        self,
        *,
        outbox_id: str,
        worker_id: str,
        detail: str = "Alerta entregue via outbox transaccional.",
    ) -> dict[str, Any] | None:
        clean_worker = worker_id.strip()[:120]
        now = _utc_now()
        oid = uuid.UUID(str(outbox_id))

        with self._session_factory() as session:
            with session.begin():
                outbox = session.scalar(
                    select(WatchlistOutboxModel).where(WatchlistOutboxModel.id == oid).with_for_update()
                )
                if outbox is None or outbox.status != "PROCESSING" or outbox.locked_by != clean_worker:
                    return None

                alert = session.scalar(
                    select(WatchlistAlertModel).where(WatchlistAlertModel.id == outbox.alert_id).with_for_update()
                )
                if alert is None:
                    return None

                audit = _new_audit(
                    event="WATCHLIST_ALERTS_DELIVERED",
                    actor=clean_worker,
                    outcome="ALLOWED",
                    detail=f"{detail} (alert={alert.id}, outbox={outbox.id}, attempt={outbox.attempt_count}).",
                    now=now,
                )
                session.add(audit)
                session.flush()

                prev_status = alert.status
                if prev_status != "ENTREGUE":
                    validate_alert_transition(prev_status, "ENTREGUE", audit_event_id=str(audit.id))
                    alert.status = "ENTREGUE"
                    alert.status_reason = None
                    alert.delivered_at_utc = now
                    alert.delivery_count = int(alert.delivery_count) + 1
                    alert.delivery_audit_event_id = audit.id

                    session.add(
                        WatchlistAlertTransitionModel(
                            id=uuid.uuid4(),
                            alert_id=alert.id,
                            from_status=prev_status,
                            to_status="ENTREGUE",
                            worker_id=clean_worker,
                            actor=clean_worker,
                            reason="Entrega confirmada pelo worker de outbox.",
                            audit_event_id=audit.id,
                            transitioned_at_utc=now,
                        )
                    )

                outbox.status = "DELIVERED"
                outbox.locked_by = None
                outbox.locked_at_utc = None
                outbox.lease_expires_at_utc = None
                outbox.last_error_code = None
                outbox.last_error_detail = None
                outbox.processed_audit_event_id = audit.id
                outbox.delivered_at_utc = now
                outbox.updated_at_utc = now

                return _alert_to_dict(alert)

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
        clean_worker = worker_id.strip()[:120]
        clean_code = error_code.strip()[:64] or "DELIVERY_FAILED"
        clean_detail = error_detail.strip()[:500] or "Falha ao entregar alerta."
        now = _utc_now()
        oid = uuid.UUID(str(outbox_id))

        with self._session_factory() as session:
            with session.begin():
                outbox = session.scalar(
                    select(WatchlistOutboxModel).where(WatchlistOutboxModel.id == oid).with_for_update()
                )
                if outbox is None or outbox.status != "PROCESSING" or outbox.locked_by != clean_worker:
                    return "LEASE_LOST"

                if int(outbox.attempt_count) >= int(outbox.max_attempts):
                    self._dead_letter_row_locked(
                        session,
                        outbox,
                        worker_id=clean_worker,
                        error_code=clean_code,
                        error_detail=clean_detail,
                        now=now,
                    )
                    return "DEAD_LETTER"

                backoff = compute_retry_backoff_seconds(
                    int(outbox.attempt_count),
                    base_seconds=base_backoff_seconds,
                    max_seconds=max_backoff_seconds,
                )
                outbox.status = "PENDING"
                outbox.locked_by = None
                outbox.locked_at_utc = None
                outbox.lease_expires_at_utc = None
                outbox.last_error_code = clean_code
                outbox.last_error_detail = clean_detail
                outbox.next_attempt_at_utc = now + timedelta(seconds=backoff)
                outbox.updated_at_utc = now
                return "RETRIED"

    def poll_alerts(
        self,
        *,
        since_seq: int = 0,
        limit: int = 25,
        status: str | None = None,
        watchlist_id: str | None = None,
        max_classification_rank: int = 1,
    ) -> dict[str, Any]:
        """Strictly read-only cursor poll over persisted watchlist_alerts."""
        if not isinstance(since_seq, int) or since_seq < 0:
            raise WatchlistDomainError("since_seq deve ser inteiro >= 0.")
        safe_limit = max(1, min(100, int(limit)))
        safe_max_rank = int(max_classification_rank)

        with self._session_factory() as session:
            stmt = select(WatchlistAlertModel).where(
                WatchlistAlertModel.seq > since_seq,
                WatchlistAlertModel.classification_rank <= safe_max_rank,
            )
            count_stmt = select(func.count(WatchlistAlertModel.id)).where(
                WatchlistAlertModel.classification_rank <= safe_max_rank,
            )
            if status:
                norm_status = status.strip().upper()
                if norm_status not in ALERT_STATUSES:
                    raise WatchlistDomainError("status de alerta inválido.")
                stmt = stmt.where(WatchlistAlertModel.status == norm_status)
                count_stmt = count_stmt.where(WatchlistAlertModel.status == norm_status)
            if watchlist_id:
                clean_wl = validate_identifier(watchlist_id, field_name="watchlist_id")
                stmt = stmt.where(WatchlistAlertModel.watchlist_id == clean_wl)
                count_stmt = count_stmt.where(WatchlistAlertModel.watchlist_id == clean_wl)

            stmt = stmt.order_by(WatchlistAlertModel.seq.asc()).limit(safe_limit + 1)
            rows = list(session.scalars(stmt).all())
            has_more = len(rows) > safe_limit
            page = rows[:safe_limit]
            total = int(session.scalar(count_stmt) or 0)
            high_water = int(
                session.scalar(
                    select(func.coalesce(func.max(WatchlistAlertModel.seq), 0)).where(
                        WatchlistAlertModel.classification_rank <= safe_max_rank
                    )
                )
                or 0
            )
            next_cursor = int(page[-1].seq) if page else since_seq
            return {
                "items": [_alert_to_dict(r) for r in page],
                "nextCursor": next_cursor,
                "highWaterSeq": high_water,
                "hasMore": has_more,
                "total": total,
            }

    def acknowledge_alert(
        self,
        *,
        alert_id: str,
        actor: str,
        note: str | None = None,
        max_classification_rank: int = 1,
    ) -> tuple[dict[str, Any] | None, bool]:
        clean_id = validate_identifier(alert_id, field_name="alert_id")
        clean_actor = actor.strip()[:120]
        clean_note = note.strip()[:500] if note and note.strip() else None
        now = _utc_now()

        with self._session_factory() as session:
            with session.begin():
                alert = session.scalar(
                    select(WatchlistAlertModel).where(WatchlistAlertModel.id == clean_id).with_for_update()
                )
                if alert is None:
                    return None, False
                if int(alert.classification_rank) > int(max_classification_rank):
                    raise WatchlistDomainError(
                        "Credenciação insuficiente para reconhecer este alerta.",
                        code="CLEARANCE_PROVIDER_UNCONFIGURED",
                    )
                if alert.acknowledged_at_utc is not None:
                    return _alert_to_dict(alert), True

                audit = _new_audit(
                    event="WATCHLIST_ALERT_ACKNOWLEDGED",
                    actor=clean_actor,
                    outcome="ALLOWED",
                    detail=f"Alerta {alert.id} reconhecido por {clean_actor}.",
                    now=now,
                )
                session.add(audit)
                session.flush()

                alert.acknowledged_at_utc = now
                alert.acknowledged_by_actor = clean_actor
                alert.acknowledgement_note = clean_note
                alert.ack_audit_event_id = audit.id
                return _alert_to_dict(alert), False

    def list_watchlists(
        self,
        *,
        status: str | None = None,
        query: str | None = None,
        limit: int = 25,
        offset: int = 0,
        max_classification_rank: int = 1,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(100, int(limit)))
        safe_offset = max(0, int(offset))
        with self._session_factory() as session:
            stmt = select(WatchlistModel).where(
                WatchlistModel.classification_rank <= int(max_classification_rank)
            )
            count_stmt = select(func.count(WatchlistModel.id)).where(
                WatchlistModel.classification_rank <= int(max_classification_rank)
            )
            if status:
                norm_status = status.strip().upper()
                if norm_status not in WATCHLIST_STATUSES:
                    raise WatchlistDomainError("status de watchlist inválido.")
                stmt = stmt.where(WatchlistModel.status == norm_status)
                count_stmt = count_stmt.where(WatchlistModel.status == norm_status)
            if query and query.strip():
                like_pat = f"%{query.strip().lower()}%"
                stmt = stmt.where(func.lower(WatchlistModel.name).like(like_pat))
                count_stmt = count_stmt.where(func.lower(WatchlistModel.name).like(like_pat))

            total = int(session.scalar(count_stmt) or 0)
            rows = list(
                session.scalars(
                    stmt.order_by(WatchlistModel.updated_at_utc.desc())
                    .offset(safe_offset)
                    .limit(safe_limit)
                ).all()
            )
            ids = [r.id for r in rows]
            match_counts: dict[str, int] = {}
            if ids:
                count_rows = session.execute(
                    select(WatchlistAlertModel.watchlist_id, func.count(WatchlistAlertModel.id))
                    .where(
                        WatchlistAlertModel.watchlist_id.in_(ids),
                        WatchlistAlertModel.classification_rank <= int(max_classification_rank),
                    )
                    .group_by(WatchlistAlertModel.watchlist_id)
                ).all()
                match_counts = {str(wl_id): int(cnt) for wl_id, cnt in count_rows}
            return {
                "items": [_watchlist_to_dict(r, match_count=match_counts.get(r.id, 0)) for r in rows],
                "total": total,
                "limit": safe_limit,
                "offset": safe_offset,
            }

    def get_watchlist_detail(
        self,
        watchlist_id: str,
        *,
        max_classification_rank: int = 1,
        recent_alerts_limit: int = 25,
    ) -> dict[str, Any] | None:
        clean_id = validate_identifier(watchlist_id, field_name="watchlist_id")
        with self._session_factory() as session:
            wl = session.get(WatchlistModel, clean_id)
            if wl is None:
                return None
            if int(wl.classification_rank) > int(max_classification_rank):
                raise WatchlistDomainError(
                    "Credenciação insuficiente para consultar esta watchlist.",
                    code="CLEARANCE_PROVIDER_UNCONFIGURED",
                )
            versions = list(
                session.scalars(
                    select(WatchlistVersionModel)
                    .where(WatchlistVersionModel.watchlist_id == clean_id)
                    .order_by(WatchlistVersionModel.version.asc())
                ).all()
            )
            alerts = list(
                session.scalars(
                    select(WatchlistAlertModel)
                    .where(
                        WatchlistAlertModel.watchlist_id == clean_id,
                        WatchlistAlertModel.classification_rank <= int(max_classification_rank),
                    )
                    .order_by(WatchlistAlertModel.seq.desc())
                    .limit(max(1, min(100, int(recent_alerts_limit))))
                ).all()
            )
            total_matches = int(
                session.scalar(
                    select(func.count(WatchlistAlertModel.id)).where(
                        WatchlistAlertModel.watchlist_id == clean_id,
                        WatchlistAlertModel.classification_rank <= int(max_classification_rank),
                    )
                )
                or 0
            )
            dl_count = int(
                session.scalar(
                    select(func.count(WatchlistDeadLetterModel.id)).where(
                        WatchlistDeadLetterModel.watchlist_id == clean_id
                    )
                )
                or 0
            )
            detail = _watchlist_to_dict(wl, match_count=total_matches)
            detail["versionHistory"] = [
                {
                    "version": int(v.version),
                    "changeType": v.change_type,
                    "changedBy": v.changed_by_actor,
                    "changedAt": v.changed_at_utc.isoformat(),
                    "auditEventId": str(v.audit_event_id),
                    "snapshot": dict(v.snapshot_json or {}),
                }
                for v in versions
            ]
            detail["recentAlerts"] = [_alert_to_dict(a) for a in alerts]
            detail["deadLetterCount"] = dl_count
            return detail

    def mark_outbox_blocked(
        self,
        *,
        outbox_id: str,
        worker_id: str,
        reason_code: str,
        detail: str,
    ) -> str:
        clean_worker = worker_id.strip()[:120]
        clean_code = reason_code.strip()[:64] or "CLEARANCE_BLOCKED"
        clean_detail = detail.strip()[:500] or "Entrega bloqueada por política de credenciação."
        now = _utc_now()
        oid = uuid.UUID(str(outbox_id))

        with self._session_factory() as session:
            with session.begin():
                outbox = session.scalar(
                    select(WatchlistOutboxModel).where(WatchlistOutboxModel.id == oid).with_for_update()
                )
                if outbox is None or outbox.status != "PROCESSING" or outbox.locked_by != clean_worker:
                    return "LEASE_LOST"

                audit = _new_audit(
                    event="WATCHLIST_OUTBOX_BLOCKED",
                    actor=clean_worker,
                    outcome="DENIED",
                    detail=f"Outbox {outbox.id} bloqueado ({clean_code}): {clean_detail}",
                    now=now,
                )
                session.add(audit)
                session.flush()

                outbox.status = "DEAD_LETTER"
                outbox.attempt_count = int(outbox.max_attempts)
                outbox.locked_by = None
                outbox.locked_at_utc = None
                outbox.lease_expires_at_utc = None
                outbox.last_error_code = clean_code
                outbox.last_error_detail = clean_detail
                outbox.processed_audit_event_id = audit.id
                outbox.dead_lettered_at_utc = now
                outbox.updated_at_utc = now

                session.execute(
                    pg_insert(WatchlistDeadLetterModel)
                    .values(
                        id=uuid.uuid4(),
                        outbox_id=outbox.id,
                        alert_id=outbox.alert_id,
                        watchlist_id=outbox.watchlist_id,
                        event_type=outbox.event_type,
                        idempotency_key=outbox.idempotency_key,
                        final_attempt_count=max(1, int(outbox.attempt_count)),
                        error_code=clean_code,
                        error_detail=clean_detail,
                        payload_snapshot_json=dict(outbox.payload_json or {}),
                        audit_event_id=audit.id,
                        moved_at_utc=now,
                    )
                    .on_conflict_do_nothing(index_elements=[WatchlistDeadLetterModel.outbox_id])
                )

                alert = session.scalar(
                    select(WatchlistAlertModel).where(WatchlistAlertModel.id == outbox.alert_id).with_for_update()
                )
                if alert is not None and alert.status != "ENTREGUE":
                    prev = alert.status
                    validate_alert_transition(prev, "BLOQUEADO", audit_event_id=str(audit.id))
                    alert.status = "BLOQUEADO"
                    alert.status_reason = clean_detail[:280]
                    session.add(
                        WatchlistAlertTransitionModel(
                            id=uuid.uuid4(),
                            alert_id=alert.id,
                            from_status=prev,
                            to_status="BLOQUEADO",
                            worker_id=clean_worker,
                            actor=clean_worker,
                            reason=clean_code,
                            audit_event_id=audit.id,
                            transitioned_at_utc=now,
                        )
                    )
                return "BLOCKED"

    def evaluate_watchlist_records(
        self,
        *,
        watchlist_id: str,
        actor: str,
        metadata_records: list[dict[str, Any]],
        max_classification_rank: int = 1,
    ) -> dict[str, Any] | None:
        detail = self.get_watchlist_detail(
            watchlist_id, max_classification_rank=max_classification_rank, recent_alerts_limit=1
        )
        if detail is None:
            return None
        if detail["status"] != "ACTIVO":
            raise WatchlistDomainError(
                f"Watchlist não está ACTIVO (estado actual: {detail['status']}).",
                code="WATCHLIST_NOT_ACTIVE",
            )

        created_alerts: list[dict[str, Any]] = []
        deduplicated_count = 0
        skipped_ineligible_count = 0
        for rec in metadata_records:
            if not is_record_eligible_for_operational_alert(rec):
                skipped_ineligible_count += 1
                continue
            matched = record_matches_watchlist(
                scope=detail["scope"],
                entity_type_filter=detail.get("entityType"),
                keywords=list(detail.get("keywords") or []),
                record=rec,
            )
            if not matched:
                continue
            record_id = str(rec.get("id") or "").strip()
            record_key = str(rec.get("recordKey") or rec.get("record_key") or record_id).strip()
            record_ver = int(rec.get("version") or 1)
            if not record_id or not record_key:
                skipped_ineligible_count += 1
                continue
            alert, was_dup = self.enqueue_alert_with_outbox(
                watchlist_id=detail["id"],
                source_record_id=record_id,
                source_record_key=record_key,
                source_record_version=record_ver,
                matched_terms=matched,
                summary=f"Correspondência em {record_key} ({', '.join(matched[:5])}).",
                actor=actor,
            )
            if alert is None:
                continue
            if was_dup:
                deduplicated_count += 1
            else:
                created_alerts.append(alert)

        refreshed = self.get_watchlist_detail(
            watchlist_id, max_classification_rank=max_classification_rank, recent_alerts_limit=1
        )
        return {
            "watchlist": refreshed or detail,
            "evaluatedRecords": len(metadata_records),
            "skippedIneligibleCount": skipped_ineligible_count,
            "deduplicatedCount": deduplicated_count,
            "createdAlerts": created_alerts,
        }

    def collect_outbox_metrics_snapshot(
        self,
        *,
        limit: int = 5000,
        thresholds: QueueAlertThresholds | None = None,
        observed_at_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Read-only bounded snapshot of watchlist_outbox operational metadata.

        Reads strictly non-sensitive scheduling/status columns (never payload_json,
        idempotency_key, or error details) and flags truncation honestly.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise WatchlistDomainError("limit de métricas da outbox deve ser inteiro >= 1.")
        safe_limit = min(10000, limit)
        now_dt = observed_at_utc if observed_at_utc is not None else _utc_now()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        observed_iso = now_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

        def _dt_to_iso(val: datetime | None) -> str | None:
            if val is None:
                return None
            aware = val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
            return aware.isoformat().replace("+00:00", "Z")

        with self._session_factory() as session:
            stmt = (
                select(
                    WatchlistOutboxModel.id,
                    WatchlistOutboxModel.status,
                    WatchlistOutboxModel.created_at_utc,
                    WatchlistOutboxModel.attempt_count,
                    WatchlistOutboxModel.locked_by,
                    WatchlistOutboxModel.lease_expires_at_utc,
                    WatchlistOutboxModel.delivered_at_utc,
                    WatchlistOutboxModel.dead_lettered_at_utc,
                )
                .order_by(WatchlistOutboxModel.created_at_utc.asc(), WatchlistOutboxModel.id.asc())
                .limit(safe_limit + 1)
            )
            rows = list(session.execute(stmt).all())

        truncated = len(rows) > safe_limit
        bounded_rows = rows[:safe_limit]
        records = [
            OutboxMetricRecord(
                id=str(row.id),
                status=str(row.status or ""),
                created_at_iso=_dt_to_iso(row.created_at_utc) or "",
                attempt_count=int(row.attempt_count or 0),
                locked_by=str(row.locked_by) if row.locked_by is not None else None,
                lease_expires_at_iso=_dt_to_iso(row.lease_expires_at_utc),
                delivered_at_iso=_dt_to_iso(row.delivered_at_utc),
                dead_lettered_at_iso=_dt_to_iso(row.dead_lettered_at_utc),
            )
            for row in bounded_rows
        ]
        snapshot = compute_outbox_metrics(
            records,
            observed_at_iso=observed_iso,
            thresholds=thresholds,
        )
        payload = snapshot.to_dict()
        payload["sampleLimit"] = safe_limit
        payload["sampledCount"] = len(records)
        payload["truncated"] = truncated
        return payload


