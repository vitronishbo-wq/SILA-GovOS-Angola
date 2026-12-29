"""Abstract repository and delivery sink ports for watchlists (dependency inversion)."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from .domain import ClaimedOutboxItem


class AlertDeliverySink(ABC):
    """Downstream alert delivery target invoked by the outbox worker outside DB locks."""

    @abstractmethod
    def deliver(self, item: ClaimedOutboxItem) -> None:
        """Deliver the claimed alert idempotently using item.idempotency_key.

        Raises an exception to trigger bounded retry or dead-letter transition.
        """


class WatchlistRepository(ABC):
    """Persistence contract for watchlists, append-only versions, alerts, outbox, and dead-letter."""

    @abstractmethod
    def create_watchlist(
        self,
        *,
        name: str,
        keywords: list[str],
        scope: str,
        entity_type: str | None,
        severity: str,
        interval_seconds: int,
        actor: str,
        actor_user_id: str | None = None,
        client_request_id: str | None = None,
        classification_rank: int | None = None,
        classification_level: str | None = None,
        is_synthetic: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically create watchlist + version 1 + audit event.

        Returns (watchlist_dict, deduplicated).
        """

    @abstractmethod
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
    ) -> dict[str, Any] | None:
        """Atomically lock row, increment version, append watchlist_versions, and audit."""

    @abstractmethod
    def set_watchlist_active(
        self,
        watchlist_id: str,
        *,
        active: bool,
        actor: str,
        actor_user_id: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Atomically toggle ACTIVO <-> PAUSADO, append version snapshot, and audit."""

    @abstractmethod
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
        """Atomically insert alert (PROCESSAMENTO) + outbox (PENDING) + audit + initial transition.

        Returns (alert_dict, deduplicated). Returns (None, False) if watchlist not found.
        """

    @abstractmethod
    def claim_outbox_batch(
        self,
        *,
        worker_id: str,
        limit: int = 20,
        lease_seconds: int = 30,
    ) -> list[ClaimedOutboxItem]:
        """Claim PENDING or lease-expired PROCESSING outbox rows using FOR UPDATE SKIP LOCKED."""

    @abstractmethod
    def mark_outbox_delivered(
        self,
        *,
        outbox_id: str,
        worker_id: str,
        detail: str = "Alerta entregue via outbox transaccional.",
    ) -> dict[str, Any] | None:
        """Atomically persist audit_events + alert PROCESSAMENTO->ENTREGUE + transition ledger + outbox DELIVERED."""

    @abstractmethod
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
        """Retry with exponential backoff or atomically move to dead-letter + alert ERRO + audit.

        Returns 'RETRIED', 'DEAD_LETTER', or 'LEASE_LOST'.
        """

    @abstractmethod
    def poll_alerts(
        self,
        *,
        since_seq: int = 0,
        limit: int = 25,
        status: str | None = None,
        watchlist_id: str | None = None,
    ) -> dict[str, Any]:
        """Read-only cursor poll. MUST NOT mutate alert status during GET polling."""

    @abstractmethod
    def acknowledge_alert(
        self,
        *,
        alert_id: str,
        actor: str,
        note: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        """Idempotently acknowledge alert with audit trail. Returns (alert_dict, already_acked)."""
