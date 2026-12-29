"""Clearance provider interfaces and safe implementations for SINSE ABAC/MAC.

Stdlib only at import time (no SQLAlchemy/DB imports until a real session is
explicitly passed to ``SqlAlchemyDraftClearanceProvider``).

Schema alignment note:
- ``SqlAlchemyDraftClearanceProvider`` targets the unapplied draft table
  ``subject_clearances`` documented in
  ``schemas/migrations_draft/0004_abac_clearance.sql``.
- It never creates, alters, or migrates tables automatically.
- When persistence is not configured or unavailable, providers return explicit
  fail-closed states (never fabricating ``CLEARANCE_PUBLICO`` or compartments).
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Final, Protocol

from .authz_abac import (
    COMPARTMENT_CODE_RE,
    MIN_BREAK_GLASS_REASON_LEN,
    CompartmentGrant,
    parse_clearance_rank,
    parse_utc_datetime,
)


class ClearanceProviderStatus(str, Enum):
    """Explicit operational state of a clearance resolution attempt."""

    CONFIGURED = "CONFIGURED"
    NOT_FOUND = "NOT_FOUND"
    UNCONFIGURED = "UNCONFIGURED"
    UNAVAILABLE = "UNAVAILABLE"


@dataclass(frozen=True, slots=True)
class ClearanceLoadResult:
    """Explicit fail-closed result returned by clearance providers."""

    status: ClearanceProviderStatus
    clearance_rank: int | None = None
    compartments: tuple[CompartmentGrant, ...] = ()
    is_technical_admin: bool | None = None
    reason_code: str = "CLEARANCE_PROVIDER_UNCONFIGURED"

    @property
    def is_usable(self) -> bool:
        return (
            self.status == ClearanceProviderStatus.CONFIGURED
            and self.clearance_rank is not None
        )

    def as_legacy_tuple(
        self,
    ) -> tuple[int, tuple[CompartmentGrant, ...], bool | None] | None:
        if not self.is_usable or self.clearance_rank is None:
            return None
        return (self.clearance_rank, self.compartments, self.is_technical_admin)


class ClearanceProviderProtocol(Protocol):
    """Structured clearance provider contract supporting explicit status reporting."""

    def load(self, user_id: str, role_id: str) -> ClearanceLoadResult: ...

    def status(self) -> dict[str, str]: ...


class UnconfiguredClearanceProvider:
    """Explicit fail-closed provider used until 0004_abac_clearance is active."""

    def __init__(self, reason_code: str = "CLEARANCE_PERSISTENCE_UNCONFIGURED") -> None:
        self._reason_code = reason_code

    def load(self, user_id: str, role_id: str) -> ClearanceLoadResult:
        _ = (user_id, role_id)
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.UNCONFIGURED,
            clearance_rank=None,
            compartments=(),
            is_technical_admin=None,
            reason_code=self._reason_code,
        )

    def __call__(
        self, user_id: str, role_id: str
    ) -> tuple[int, tuple[CompartmentGrant, ...], bool | None] | None:
        return self.load(user_id, role_id).as_legacy_tuple()

    def status(self) -> dict[str, str]:
        return {
            "provider": "unconfigured",
            "state": ClearanceProviderStatus.UNCONFIGURED.value,
            "reason_code": self._reason_code,
        }


class InMemoryClearanceProvider:
    """Explicit DEV/TEST provider storing synthetic clearance & compartment rows.

    Preserves full grant metadata (grantor, reason, grant/expiry/revocation UTC
    timestamps, break-glass flag) without inventing defaults for unknown users.
    """

    def __init__(
        self,
        records: Mapping[
            str,
            tuple[int | str, Iterable[CompartmentGrant], bool | None],
        ]
        | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, ClearanceLoadResult] = {}
        if records:
            for user_id, (rank, grants, is_admin) in records.items():
                self.set_clearance(
                    user_id=user_id,
                    clearance_rank=rank,
                    compartments=grants,
                    is_technical_admin=is_admin,
                )

    def set_clearance(
        self,
        *,
        user_id: str,
        clearance_rank: int | str,
        compartments: Iterable[CompartmentGrant] = (),
        is_technical_admin: bool | None = None,
    ) -> None:
        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("user_id inválido para InMemoryClearanceProvider.")
        parsed_rank = parse_clearance_rank(clearance_rank)
        if parsed_rank is None:
            raise ValueError("clearance_rank inválido (esperado 1..4 ou rótulo MAC).")
        if is_technical_admin is not None and not isinstance(is_technical_admin, bool):
            raise ValueError("is_technical_admin deve ser bool ou None.")
        grants_tuple = tuple(compartments)
        if not all(isinstance(g, CompartmentGrant) for g in grants_tuple):
            raise ValueError("compartments deve conter apenas CompartmentGrant.")
        entry = ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            clearance_rank=parsed_rank,
            compartments=grants_tuple,
            is_technical_admin=is_technical_admin,
            reason_code="CLEARANCE_LOADED",
        )
        with self._lock:
            self._records[user_id.strip().lower()] = entry

    def load(self, user_id: str, role_id: str) -> ClearanceLoadResult:
        if not isinstance(user_id, str) or not user_id.strip():
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.NOT_FOUND,
                reason_code="CLEARANCE_INVALID_USER_ID",
            )
        with self._lock:
            entry = self._records.get(user_id.strip().lower())
        if entry is None:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.NOT_FOUND,
                reason_code="CLEARANCE_RECORD_NOT_FOUND",
            )
        is_admin = (role_id == "administrator") or bool(entry.is_technical_admin)
        return ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            clearance_rank=entry.clearance_rank,
            compartments=entry.compartments,
            is_technical_admin=is_admin,
            reason_code="CLEARANCE_LOADED",
        )

    def __call__(
        self, user_id: str, role_id: str
    ) -> tuple[int, tuple[CompartmentGrant, ...], bool | None] | None:
        return self.load(user_id, role_id).as_legacy_tuple()

    def status(self) -> dict[str, str]:
        return {
            "provider": "in-memory-dev-test",
            "state": ClearanceProviderStatus.CONFIGURED.value,
            "reason_code": "CLEARANCE_MEMORY_READY",
        }


# Parameterized draft SQL matching schemas/migrations_draft/0004_abac_clearance.sql
# and users(id, active) from 0001_initial_foundation.
# Never executes DDL; returns all rows for user_id joined with grantor status
# so authz_abac and this adapter perform authoritative expiration, revocation,
# break-glass, active-grantor, and self-grant validation.
_DRAFT_SELECT_CLEARANCES_SQL = """
SELECT
    sc.clearance_rank,
    sc.compartment_code,
    sc.is_break_glass,
    sc.granted_by_user_id,
    sc.reason_ref,
    sc.granted_at_utc,
    sc.expires_at_utc,
    sc.revoked_at_utc,
    g.active AS grantor_active
FROM subject_clearances sc
INNER JOIN users g
    ON g.id = sc.granted_by_user_id
WHERE sc.user_id = :user_id
"""


CLEARANCE_POLICY_ROW_REJECTED_EVENT: str = "CLEARANCE_POLICY_ROW_REJECTED"
AUDIT_LOG_FAILED_CODE: str = "AUDIT_LOG_FAILED"


class ClearanceActivationError(ValueError):
    """Raised when explicit clearance provider activation preconditions are not met."""


class ClearanceAuditError(RuntimeError):
    """Raised when mandatory fail-closed clearance audit logging fails (HTTP 503 AUDIT_LOG_FAILED)."""

    def __init__(
        self,
        message: str = "Falha ao registar auditoria obrigatória de credenciação.",
        *,
        status_code: int = 503,
        code: str = AUDIT_LOG_FAILED_CODE,
    ) -> None:
        self.status_code = status_code
        self.code = code
        super().__init__(message)


def _coerce_utc(value: Any) -> datetime | None:
    if value is None:
        return None
    parsed = parse_utc_datetime(value)
    if parsed is not None:
        return parsed
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(timezone.utc)
    return None


def _execute_draft_select(session: Any, sql_stmt: Any, user_uuid: uuid.UUID, *, owns_session: bool) -> list[Any]:
    """Execute draft SELECT inside a SAVEPOINT when borrowing an active session.

    Prevents a missing ``subject_clearances`` table or query error from poisoning
    a shared PostgreSQL transaction (``InFailedSqlTransaction``) used later for
    mandatory audit logging.
    """
    if not owns_session:
        in_tx_fn = getattr(session, "in_transaction", None)
        begin_nested_fn = getattr(session, "begin_nested", None)
        if callable(in_tx_fn) and callable(begin_nested_fn) and in_tx_fn():
            with begin_nested_fn():
                return list(session.execute(sql_stmt, {"user_id": user_uuid}).mappings().all())
    try:
        return list(session.execute(sql_stmt, {"user_id": user_uuid}).mappings().all())
    except Exception:
        if owns_session:
            rollback_fn = getattr(session, "rollback", None)
            if callable(rollback_fn):
                try:
                    rollback_fn()
                except Exception:
                    pass
        raise


class SqlAlchemyDraftClearanceProvider:
    """Reference PostgreSQL adapter aligned with draft 0004_abac_clearance.sql.

    NOT activated automatically until migration 0004 is reviewed and applied.
    Reuses the application's existing ``SessionLocal`` factory (or an already
    open request-scoped ``Session`` via ``load_with_session``) — never creates
    a second SQLAlchemy engine or database connection configuration.
    """

    def __init__(
        self,
        session_factory: Any | None,
        *,
        clock: Callable[[], datetime] | None = None,
        authorized_break_glass_grantors: Iterable[str] | None = None,
        audit_writer: Callable[[str, str, str, str, str], None] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._audit_writer = audit_writer
        self._allowed_grantors: frozenset[str] = (
            frozenset(
                g.strip().lower()
                for g in authorized_break_glass_grantors
                if isinstance(g, str) and g.strip()
            )
            if authorized_break_glass_grantors is not None
            else frozenset()
        )

    def _emit_policy_rejection_audit(
        self,
        *,
        norm_user: str,
        policy_rejected_rows: int,
        rejection_reasons: list[str],
    ) -> None:
        if self._audit_writer is None:
            return
        detail = json.dumps(
            {
                "user_id": norm_user,
                "policy_rejected_rows": policy_rejected_rows,
                "rejection_reasons": sorted(set(rejection_reasons)),
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        try:
            self._audit_writer(
                CLEARANCE_POLICY_ROW_REJECTED_EVENT,
                f"user:{norm_user}",
                "DENIED",
                "internal",
                detail,
            )
        except Exception as exc:
            raise ClearanceAuditError(
                "Falha ao registar auditoria obrigatória CLEARANCE_POLICY_ROW_REJECTED.",
                status_code=503,
                code=AUDIT_LOG_FAILED_CODE,
            ) from exc

    def _parse_rows(
        self,
        rows: Iterable[Mapping[str, Any]],
        user_uuid: uuid.UUID,
        role_id: str,
    ) -> ClearanceLoadResult:
        max_rank: int | None = None
        grants: list[CompartmentGrant] = []
        valid_inactive_rows = 0
        structural_integrity_errors = 0
        policy_rejected_rows = 0
        policy_rejection_reasons: list[str] = []
        now_utc = _coerce_utc(self._clock()) or datetime.now(timezone.utc)
        norm_user = str(user_uuid).strip().lower()

        for row in rows:
            # Defensively isolate rows by user_id when present (e.g. direct calls or faulty joins).
            if "user_id" in row:
                raw_row_user = row.get("user_id")
                try:
                    row_user_uuid = uuid.UUID(str(raw_row_user).strip())
                except (ValueError, TypeError):
                    structural_integrity_errors += 1
                    continue
                if str(row_user_uuid).strip().lower() != norm_user:
                    continue

            row_rank = parse_clearance_rank(row.get("clearance_rank"))
            if row_rank is None:
                structural_integrity_errors += 1
                continue

            granted_raw = row.get("granted_at_utc")
            expires_raw = row.get("expires_at_utc")
            revoked_raw = row.get("revoked_at_utc")

            granted_dt = _coerce_utc(granted_raw)
            if granted_dt is None:
                structural_integrity_errors += 1
                continue

            # Fail-closed: non-null malformed/naive expiry or revocation timestamps
            # taint the subject's clearance state and must deny authorization.
            if expires_raw is not None:
                expires_dt = _coerce_utc(expires_raw)
                if expires_dt is None or expires_dt <= granted_dt:
                    structural_integrity_errors += 1
                    continue
            else:
                expires_dt = None

            if revoked_raw is not None:
                revoked_dt = _coerce_utc(revoked_raw)
                if revoked_dt is None or revoked_dt < granted_dt:
                    structural_integrity_errors += 1
                    continue
            else:
                revoked_dt = None

            # Draft 0004 CHECK: compartment_code NULL or ^[A-Z0-9][A-Z0-9_-]{1,63}$.
            raw_comp = row.get("compartment_code")
            norm_comp: str | None = None
            if raw_comp is not None:
                if not isinstance(raw_comp, str):
                    structural_integrity_errors += 1
                    continue
                cleaned_comp = raw_comp.strip().upper()
                if not COMPARTMENT_CODE_RE.match(cleaned_comp):
                    structural_integrity_errors += 1
                    continue
                norm_comp = cleaned_comp

            # Draft 0004 CHECK: reason_ref NOT NULL and length(btrim(reason_ref)) >= 4.
            reason_raw = row.get("reason_ref")
            reason_ok = (
                isinstance(reason_raw, str)
                and len(reason_raw.strip()) >= MIN_BREAK_GLASS_REASON_LEN
            )
            if not reason_ok:
                structural_integrity_errors += 1
                continue

            # Draft 0004 CHECK: granted_by_user_id NOT NULL.
            grantor_raw = row.get("granted_by_user_id")
            norm_grantor = (
                str(grantor_raw).strip().lower()
                if grantor_raw is not None and str(grantor_raw).strip()
                else None
            )
            if norm_grantor is None:
                structural_integrity_errors += 1
                continue

            raw_bg = row.get("is_break_glass")
            if not isinstance(raw_bg, bool):
                structural_integrity_errors += 1
                continue
            is_bg = raw_bg

            # Policy-disqualified (structurally well-formed) rows never grant rank or compartment.
            if norm_grantor == norm_user:
                policy_rejected_rows += 1
                policy_rejection_reasons.append("SELF_GRANT")
                continue

            if row.get("grantor_active") is not True:
                policy_rejected_rows += 1
                policy_rejection_reasons.append("INACTIVE_GRANTOR")
                continue

            if is_bg and (expires_dt is None or norm_grantor not in self._allowed_grantors):
                policy_rejected_rows += 1
                policy_rejection_reasons.append(
                    "BREAK_GLASS_MISSING_EXPIRY"
                    if expires_dt is None
                    else "BREAK_GLASS_UNAUTHORIZED"
                )
                continue

            if norm_comp is not None:
                grants.append(
                    CompartmentGrant(
                        compartment_code=norm_comp,
                        granted_at_utc=granted_dt,
                        expires_at_utc=expires_dt,
                        revoked_at_utc=revoked_dt,
                        is_break_glass=is_bg,
                        granted_by_user_id=str(grantor_raw),
                        reason_ref=reason_raw.strip(),
                    )
                )

            # Only count active, unrevoked, unexpired rows toward effective max clearance_rank.
            row_is_active = (
                granted_dt <= now_utc
                and (revoked_dt is None or revoked_dt > now_utc)
                and (expires_dt is None or expires_dt > now_utc)
            )
            if row_is_active:
                if max_rank is None or row_rank > max_rank:
                    max_rank = row_rank
            else:
                valid_inactive_rows += 1

        # Never grant authorization by silently discarding relevant structural integrity failures.
        if structural_integrity_errors > 0:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNAVAILABLE,
                compartments=(),
                reason_code="CLEARANCE_INTEGRITY_ERROR",
            )

        # ADR-0001 Alternative C: emit mandatory append-only audit trail whenever
        # policy-disqualified rows are rejected (fail-closed with 503 AUDIT_LOG_FAILED on writer error).
        if policy_rejected_rows > 0:
            self._emit_policy_rejection_audit(
                norm_user=norm_user,
                policy_rejected_rows=policy_rejected_rows,
                rejection_reasons=policy_rejection_reasons,
            )

        if max_rank is None:
            # Never mask policy-invalid-only rows as NOT_FOUND.
            if valid_inactive_rows == 0 and policy_rejected_rows > 0:
                return ClearanceLoadResult(
                    status=ClearanceProviderStatus.UNAVAILABLE,
                    compartments=tuple(grants),
                    reason_code="CLEARANCE_INTEGRITY_ERROR",
                )
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.NOT_FOUND,
                compartments=tuple(grants),
                reason_code="CLEARANCE_NO_ACTIVE_RANK",
            )

        return ClearanceLoadResult(
            status=ClearanceProviderStatus.CONFIGURED,
            clearance_rank=max_rank,
            compartments=tuple(grants),
            is_technical_admin=(role_id == "administrator"),
            reason_code="CLEARANCE_LOADED",
        )

    def load_with_session(
        self,
        session: Any | None,
        user_id: str,
        role_id: str,
    ) -> ClearanceLoadResult:
        owns_session = session is None
        if owns_session and self._session_factory is None:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNCONFIGURED,
                reason_code="CLEARANCE_DB_NOT_CONFIGURED",
            )
        try:
            user_uuid = uuid.UUID(str(user_id).strip())
        except (ValueError, TypeError):
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.NOT_FOUND,
                reason_code="CLEARANCE_INVALID_USER_ID",
            )

        try:
            from sqlalchemy import text
        except ImportError:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNAVAILABLE,
                reason_code="CLEARANCE_SQLALCHEMY_UNAVAILABLE",
            )

        active_session = session
        if owns_session:
            try:
                active_session = self._session_factory()
            except Exception:
                return ClearanceLoadResult(
                    status=ClearanceProviderStatus.UNAVAILABLE,
                    reason_code="CLEARANCE_DB_UNAVAILABLE",
                )

        try:
            rows = _execute_draft_select(
                active_session,
                text(_DRAFT_SELECT_CLEARANCES_SQL),
                user_uuid,
                owns_session=owns_session,
            )
        except Exception:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.UNAVAILABLE,
                reason_code="CLEARANCE_TABLE_UNAVAILABLE",
            )
        finally:
            if owns_session:
                close_fn = getattr(active_session, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass

        if not rows:
            return ClearanceLoadResult(
                status=ClearanceProviderStatus.NOT_FOUND,
                reason_code="CLEARANCE_RECORD_NOT_FOUND",
            )

        return self._parse_rows(rows, user_uuid, role_id)

    def load(self, user_id: str, role_id: str) -> ClearanceLoadResult:
        return self.load_with_session(None, user_id, role_id)

    def __call__(
        self, user_id: str, role_id: str
    ) -> tuple[int, tuple[CompartmentGrant, ...], bool | None] | None:
        return self.load(user_id, role_id).as_legacy_tuple()

    def status(self) -> dict[str, str]:
        if self._session_factory is None:
            return {
                "provider": "sqlalchemy-draft-0004",
                "state": ClearanceProviderStatus.UNCONFIGURED.value,
                "reason_code": "CLEARANCE_DB_NOT_CONFIGURED",
            }
        return {
            "provider": "sqlalchemy-draft-0004",
            "state": ClearanceProviderStatus.CONFIGURED.value,
            "reason_code": "CLEARANCE_DRAFT_READY_UNVERIFIED",
        }


def build_draft_sqlalchemy_clearance_provider(
    session_factory: Any | None,
    *,
    authorized_break_glass_grantors: Iterable[str] | None = None,
    clock: Callable[[], datetime] | None = None,
    audit_writer: Callable[[str, str, str, str, str], None] | None = None,
) -> SqlAlchemyDraftClearanceProvider:
    """Create a draft 0004 provider bound to the existing SessionLocal factory.

    Never creates a second SQLAlchemy engine or DB connection configuration.
    """
    return SqlAlchemyDraftClearanceProvider(
        session_factory,
        clock=clock,
        authorized_break_glass_grantors=authorized_break_glass_grantors,
        audit_writer=audit_writer,
    )


def activate_clearance_provider(
    mode: str = "unconfigured",
    *,
    session_factory: Any | None = None,
    authorized_break_glass_grantors: Iterable[str] | None = None,
    schema_0004_approved: bool = False,
    allow_in_memory: bool = False,
    clock: Callable[[], datetime] | None = None,
    audit_writer: Callable[[str, str, str, str, str], None] | None = None,
) -> ClearanceProviderProtocol:
    """Explicit opt-in factory preventing accidental env-only activation.

    - ``unconfigured`` (default): returns ``UnconfiguredClearanceProvider``.
    - ``sqlalchemy-draft-0004``: requires BOTH ``schema_0004_approved=True`` AND
      a non-None ``session_factory``; otherwise raises ``ClearanceActivationError``.
    - ``in-memory``: requires ``allow_in_memory=True`` (DEV/TEST only).
    """
    clean_mode = mode.strip().lower() if isinstance(mode, str) else ""
    if clean_mode == "unconfigured":
        return UnconfiguredClearanceProvider()
    if clean_mode == "sqlalchemy-draft-0004":
        if not schema_0004_approved:
            raise ClearanceActivationError(
                "Ativação bloqueada: migração 0004_abac_clearance ainda não aprovada/aplicada."
            )
        if session_factory is None:
            raise ClearanceActivationError(
                "Ativação bloqueada: session_factory existente (SessionLocal) obrigatória."
            )
        return build_draft_sqlalchemy_clearance_provider(
            session_factory,
            authorized_break_glass_grantors=authorized_break_glass_grantors,
            clock=clock,
            audit_writer=audit_writer,
        )
    if clean_mode == "in-memory":
        if not allow_in_memory:
            raise ClearanceActivationError(
                "Ativação bloqueada: provider em memória exige allow_in_memory=True."
            )
        return InMemoryClearanceProvider()
    raise ClearanceActivationError(f"Modo de clearance provider inválido: '{clean_mode}'.")


REQUIRED_CLEARANCE_ALEMBIC_REVISION: str = "0004_abac_clearance"
SUPPORTED_CLEARANCE_ALEMBIC_REVISIONS: Final[frozenset[str]] = frozenset(
    {
        REQUIRED_CLEARANCE_ALEMBIC_REVISION,
        "0005_audit_events_append_only",
        "0006_dossiers_triage",
        "0007_media_assets_persistence",
        "0008_role_permission_bootstrap",
        "0009_watchlists_outbox_persistence",
    }
)
ENV_CLEARANCE_PROVIDER_ENABLED: str = "CLEARANCE_PROVIDER_ENABLED"


def parse_clearance_provider_enabled_flag(raw: str | None) -> bool:
    """Strictly parse CLEARANCE_PROVIDER_ENABLED (only None, 'false', or 'true').

    Any other value (including empty string, '1', 'yes', etc.) fails closed with
    ClearanceActivationError.
    """
    if raw is None:
        return False
    if not isinstance(raw, str):
        raise ClearanceActivationError(
            f"Valor inválido para {ENV_CLEARANCE_PROVIDER_ENABLED}: esperado 'true', 'false' ou ausente."
        )
    norm = raw.strip().lower()
    if norm == "false":
        return False
    if norm == "true":
        return True
    raise ClearanceActivationError(
        f"Valor inválido para {ENV_CLEARANCE_PROVIDER_ENABLED}: '{raw}'. "
        "Permitidos: 'true', 'false' ou ausente."
    )


def verify_clearance_provider_preconditions(
    *,
    session_factory: Any | None,
    audit_writer: Callable[[str, str, str, str, str], None] | None,
) -> None:
    """Fail-fast precondition check before activating SqlAlchemyDraftClearanceProvider.

    Requires:
      1. Non-None session_factory and callable audit_writer.
      2. Database Alembic head strictly equal to '0004_abac_clearance'.
      3. Presence of public.subject_clearances.
      4. Presence of public.audit_events and INSERT privilege for current_user.
    """
    if session_factory is None:
        raise ClearanceActivationError(
            f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true exige DATABASE_URL / session_factory configurada."
        )
    if audit_writer is None or not callable(audit_writer):
        raise ClearanceActivationError(
            f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true exige audit_writer disponível."
        )
    try:
        from sqlalchemy import text
    except ImportError as exc:
        raise ClearanceActivationError(
            f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: SQLAlchemy indisponível."
        ) from exc

    session: Any = None
    try:
        session = session_factory()
        revs = list(session.execute(text("SELECT version_num FROM alembic_version LIMIT 2")).scalars().all())
        if len(revs) != 1 or revs[0] not in SUPPORTED_CLEARANCE_ALEMBIC_REVISIONS:
            raise ClearanceActivationError(
                f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: schema Alembic deve ser "
                f"'{REQUIRED_CLEARANCE_ALEMBIC_REVISION}' ou descendente validado "
                f"(actual: {revs})."
            )
        sc_exists = bool(
            session.execute(text("SELECT to_regclass('public.subject_clearances') IS NOT NULL")).scalar()
        )
        if not sc_exists:
            raise ClearanceActivationError(
                f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: tabela public.subject_clearances ausente."
            )
        ae_exists = bool(
            session.execute(text("SELECT to_regclass('public.audit_events') IS NOT NULL")).scalar()
        )
        if not ae_exists:
            raise ClearanceActivationError(
                f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: tabela public.audit_events ausente."
            )
        ae_can_insert = bool(
            session.execute(
                text("SELECT has_table_privilege(current_user, 'public.audit_events', 'INSERT')")
            ).scalar()
        )
        if not ae_can_insert:
            raise ClearanceActivationError(
                f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: sem privilégio INSERT em public.audit_events."
            )
    except ClearanceActivationError:
        raise
    except Exception as exc:
        raise ClearanceActivationError(
            f"{ENV_CLEARANCE_PROVIDER_ENABLED}=true bloqueado: falha ao validar schema 0004/audit_events."
        ) from exc
    finally:
        if session is not None:
            close_fn = getattr(session, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass


def resolve_runtime_clearance_provider(
    *,
    raw_flag: str | None = None,
    use_env: bool = True,
    session_factory: Any | None = None,
    audit_writer: Callable[[str, str, str, str, str], None] | None = None,
    authorized_break_glass_grantors: Iterable[str] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ClearanceProviderProtocol:
    """Resolve runtime clearance provider strictly fail-closed.

    - Flag absent or 'false' -> UnconfiguredClearanceProvider().
    - Flag 'true' -> verifies 0004 schema & audit writer preconditions, then
      returns SqlAlchemyDraftClearanceProvider bound to session_factory.
    - Invalid flag or failed precondition -> raises ClearanceActivationError.
    """
    effective_raw = os.environ.get(ENV_CLEARANCE_PROVIDER_ENABLED) if use_env and raw_flag is None else raw_flag
    if not parse_clearance_provider_enabled_flag(effective_raw):
        return UnconfiguredClearanceProvider()
    verify_clearance_provider_preconditions(
        session_factory=session_factory,
        audit_writer=audit_writer,
    )
    return activate_clearance_provider(
        "sqlalchemy-draft-0004",
        session_factory=session_factory,
        authorized_break_glass_grantors=authorized_break_glass_grantors,
        schema_0004_approved=True,
        audit_writer=audit_writer,
        clock=clock,
    )



