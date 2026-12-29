"""Fail-closed runtime gating & startup precondition checks for schema 0006.

Mirrors the ADR-0001 ``CLEARANCE_PROVIDER_ENABLED`` pattern:
- ``DOSSIERS_STORAGE_ENABLED`` defaults to ``False`` (absent or ``"false"``).
- Any value other than absent, ``"false"``, or ``"true"`` fails closed with
  ``DossiersStorageActivationError``.
- ``"true"`` requires verified preconditions before serving traffic:
  1. Non-None SQLAlchemy ``session_factory``.
  2. Single Alembic revision equal to ``'0006_dossiers_triage'`` or a
     validated descendant (``'0007_media_assets_persistence'``,
     ``'0008_role_permission_bootstrap'``,
     ``'0009_watchlists_outbox_persistence'``).
  3. All 8 tables created by ``0006_dossiers_triage`` present in ``public``.
  4. ``public.audit_events`` present with ``INSERT`` privilege for ``current_user``.
"""
from __future__ import annotations

import os
import uuid
from typing import Any, Final

from .dossiers_triage_ports import DOSSIER_TRIAGE_PAGE_DEFAULT

ENV_DOSSIERS_STORAGE_ENABLED: Final[str] = "DOSSIERS_STORAGE_ENABLED"
REQUIRED_DOSSIERS_ALEMBIC_REVISION: Final[str] = "0006_dossiers_triage"
SUPPORTED_DOSSIERS_ALEMBIC_REVISIONS: Final[frozenset[str]] = frozenset(
    {
        REQUIRED_DOSSIERS_ALEMBIC_REVISION,
        "0007_media_assets_persistence",
        "0008_role_permission_bootstrap",
        "0009_watchlists_outbox_persistence",
    }
)
REQUIRED_DOSSIERS_TABLES: Final[tuple[str, ...]] = (
    "dossiers",
    "triage_items",
    "dossier_artifacts",
    "dossier_nodes",
    "dossier_node_artifacts",
    "dossier_edges",
    "dossier_temporal_events",
    "dossier_required_compartments",
)

DOSSIER_STORAGE_NOT_CONFIGURED_CODE: Final[str] = "DOSSIER_STORAGE_NOT_CONFIGURED"
TRIAGE_STORAGE_NOT_CONFIGURED_CODE: Final[str] = "TRIAGE_STORAGE_NOT_CONFIGURED"


class DossiersStorageActivationError(RuntimeError):
    """Raised when DOSSIERS_STORAGE_ENABLED is invalid or preconditions fail."""


class DossiersStorageDisabledError(RuntimeError):
    """Raised when a /api/dossiers* or /api/triage* route is hit while gated off."""

    def __init__(self, *, domain: str = "dossier", message: str | None = None) -> None:
        self.domain = domain
        self.code = (
            TRIAGE_STORAGE_NOT_CONFIGURED_CODE
            if domain == "triage"
            else DOSSIER_STORAGE_NOT_CONFIGURED_CODE
        )
        default_msg = (
            "Persistência durável de triagem desactivada (DOSSIERS_STORAGE_ENABLED=false)."
            if domain == "triage"
            else "Persistência durável de dossiers desactivada (DOSSIERS_STORAGE_ENABLED=false)."
        )
        super().__init__(message or default_msg)

    def to_response_payload(self, *, contract_version: str = "v1") -> dict[str, Any]:
        return {
            "contractVersion": contract_version,
            "requestId": str(uuid.uuid4()),
            "code": self.code,
            "error": str(self),
            "storage_mode": "unavailable",
            "storageMode": "unavailable",
            "repository_available": False,
            "is_synthetic": False,
            "actionsEnabled": False,
            "actionsDisabledReason": self.code,
            "items": [],
            "total": 0,
            "limit": DOSSIER_TRIAGE_PAGE_DEFAULT,
            "offset": 0,
        }


def parse_dossiers_storage_enabled_flag(raw: str | None) -> bool:
    """Strictly parse DOSSIERS_STORAGE_ENABLED (only None, 'false', or 'true')."""
    if raw is None:
        return False
    if not isinstance(raw, str):
        raise DossiersStorageActivationError(
            f"Valor inválido para {ENV_DOSSIERS_STORAGE_ENABLED}: esperado 'true', 'false' ou ausente."
        )
    norm = raw.strip().lower()
    if norm == "false":
        return False
    if norm == "true":
        return True
    raise DossiersStorageActivationError(
        f"Valor inválido para {ENV_DOSSIERS_STORAGE_ENABLED}: '{raw}'. "
        "Permitidos: 'true', 'false' ou ausente."
    )


def verify_dossiers_storage_preconditions(
    *,
    session_factory: Any | None,
) -> None:
    """Fail-fast precondition check before enabling durable 0006 routes."""
    if session_factory is None:
        raise DossiersStorageActivationError(
            f"{ENV_DOSSIERS_STORAGE_ENABLED}=true exige DATABASE_URL / session_factory configurada."
        )
    try:
        from sqlalchemy import text
    except ImportError as exc:
        raise DossiersStorageActivationError(
            f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: SQLAlchemy indisponível."
        ) from exc

    session: Any = None
    try:
        session = session_factory()
        revs = list(
            session.execute(text("SELECT version_num FROM alembic_version LIMIT 2")).scalars().all()
        )
        if len(revs) != 1 or revs[0] not in SUPPORTED_DOSSIERS_ALEMBIC_REVISIONS:
            raise DossiersStorageActivationError(
                f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: schema Alembic deve ser "
                f"único e em {sorted(SUPPORTED_DOSSIERS_ALEMBIC_REVISIONS)} (actual: {revs})."
            )
        for table_name in REQUIRED_DOSSIERS_TABLES:
            exists = bool(
                session.execute(
                    text("SELECT to_regclass(:regname) IS NOT NULL"),
                    {"regname": f"public.{table_name}"},
                ).scalar()
            )
            if not exists:
                raise DossiersStorageActivationError(
                    f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: tabela public.{table_name} ausente."
                )
        ae_exists = bool(
            session.execute(text("SELECT to_regclass('public.audit_events') IS NOT NULL")).scalar()
        )
        if not ae_exists:
            raise DossiersStorageActivationError(
                f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: tabela public.audit_events ausente."
            )
        ae_can_insert = bool(
            session.execute(
                text("SELECT has_table_privilege(current_user, 'public.audit_events', 'INSERT')")
            ).scalar()
        )
        if not ae_can_insert:
            raise DossiersStorageActivationError(
                f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: sem privilégio INSERT em public.audit_events."
            )
    except DossiersStorageActivationError:
        raise
    except Exception as exc:
        raise DossiersStorageActivationError(
            f"{ENV_DOSSIERS_STORAGE_ENABLED}=true bloqueado: falha ao validar schema 0006/audit_events."
        ) from exc
    finally:
        if session is not None:
            close_fn = getattr(session, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass


def resolve_dossiers_storage_enabled(
    *,
    raw_flag: str | None = None,
    use_env: bool = True,
    session_factory: Any | None = None,
) -> bool:
    """Resolve runtime DOSSIERS_STORAGE_ENABLED strictly fail-closed."""
    effective_raw = (
        os.environ.get(ENV_DOSSIERS_STORAGE_ENABLED)
        if use_env and raw_flag is None
        else raw_flag
    )
    enabled = parse_dossiers_storage_enabled_flag(effective_raw)
    if not enabled:
        return False
    verify_dossiers_storage_preconditions(session_factory=session_factory)
    return True
