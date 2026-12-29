"""Transactional outbox worker and lifecycle runner for watchlist alert delivery.

Claims rows via repository FOR UPDATE SKIP LOCKED, enforces clearance ceiling before
dispatch, executes AlertDeliverySink outside DB row locks, then commits either
PROCESSAMENTO -> ENTREGUE (audited), BLOQUEADO (audited), or bounded retry with
exponential backoff / dead-letter transition.
"""
from __future__ import annotations

import logging
import threading
from typing import Callable

from .domain import (
    WATCHLIST_CLEARANCE_CEILING_RANK,
    ClaimedOutboxItem,
    WorkerCycleResult,
)
from .ports import AlertDeliverySink, WatchlistRepository

logger = logging.getLogger("sinse.watchlists.worker")


class PersistedFeedDeliverySink(AlertDeliverySink):
    """Default sink confirming dispatch to the durable PostgreSQL cursor feed."""

    def deliver(self, item: ClaimedOutboxItem) -> None:
        if not item.idempotency_key or not item.alert_id:
            raise ValueError("Outbox item sem idempotency_key ou alert_id.")


class WatchlistOutboxWorker:
    """Stateless, horizontally scalable worker safe for concurrent instances."""

    def __init__(
        self,
        *,
        worker_id: str,
        repository: WatchlistRepository,
        sink: AlertDeliverySink,
        batch_size: int = 20,
        lease_seconds: int = 30,
        base_backoff_seconds: int = 5,
        max_backoff_seconds: int = 300,
        max_allowed_rank_provider: Callable[[], int] | None = None,
    ) -> None:
        clean_id = worker_id.strip()
        if not clean_id:
            raise ValueError("worker_id obrigatório.")
        self._worker_id = clean_id
        self._repository = repository
        self._sink = sink
        self._batch_size = max(1, min(100, int(batch_size)))
        self._lease_seconds = max(5, min(600, int(lease_seconds)))
        self._base_backoff_seconds = max(1, int(base_backoff_seconds))
        self._max_backoff_seconds = max(self._base_backoff_seconds, int(max_backoff_seconds))
        self._max_allowed_rank_provider = max_allowed_rank_provider

    @property
    def worker_id(self) -> str:
        return self._worker_id

    def run_once(self) -> WorkerCycleResult:
        claimed_items = self._repository.claim_outbox_batch(
            worker_id=self._worker_id,
            limit=self._batch_size,
            lease_seconds=self._lease_seconds,
        )
        delivered = 0
        retried = 0
        dead_lettered = 0
        blocked = 0
        max_rank = (
            int(self._max_allowed_rank_provider())
            if self._max_allowed_rank_provider is not None
            else WATCHLIST_CLEARANCE_CEILING_RANK
        )

        for item in claimed_items:
            raw_rank = item.payload.get("classificationRank", 1)
            item_rank = int(raw_rank) if isinstance(raw_rank, int) and not isinstance(raw_rank, bool) else 99
            if item_rank > max_rank:
                block_fn = getattr(self._repository, "mark_outbox_blocked", None)
                if callable(block_fn):
                    block_fn(
                        outbox_id=item.id,
                        worker_id=self._worker_id,
                        reason_code="CLEARANCE_PROVIDER_UNCONFIGURED",
                        detail=f"Classificação rank={item_rank} excede o tecto permitido ({max_rank}).",
                    )
                    blocked += 1
                    continue
                outcome = self._repository.mark_outbox_failed_or_dead_letter(
                    outbox_id=item.id,
                    worker_id=self._worker_id,
                    error_code="CLEARANCE_PROVIDER_UNCONFIGURED",
                    error_detail=f"Classificação rank={item_rank} excede o tecto permitido ({max_rank}).",
                    base_backoff_seconds=self._base_backoff_seconds,
                    max_backoff_seconds=self._max_backoff_seconds,
                )
                if outcome == "DEAD_LETTER":
                    dead_lettered += 1
                elif outcome == "RETRIED":
                    retried += 1
                continue

            try:
                self._sink.deliver(item)
            except Exception as exc:  # noqa: BLE001 — isolate poison-pill delivery errors per item
                outcome = self._repository.mark_outbox_failed_or_dead_letter(
                    outbox_id=item.id,
                    worker_id=self._worker_id,
                    error_code=type(exc).__name__,
                    error_detail=str(exc) or "Falha no destino de entrega.",
                    base_backoff_seconds=self._base_backoff_seconds,
                    max_backoff_seconds=self._max_backoff_seconds,
                )
                if outcome == "RETRIED":
                    retried += 1
                elif outcome == "DEAD_LETTER":
                    dead_lettered += 1
                continue

            updated_alert = self._repository.mark_outbox_delivered(
                outbox_id=item.id,
                worker_id=self._worker_id,
            )
            if updated_alert is not None:
                delivered += 1

        return WorkerCycleResult(
            worker_id=self._worker_id,
            claimed=len(claimed_items),
            delivered=delivered,
            retried=retried,
            dead_lettered=dead_lettered,
            blocked=blocked,
        )


def _is_missing_watchlist_schema_error(exc: BaseException) -> bool:
    """Detect PostgreSQL UndefinedTable errors for Watchlist 0009 tables without importing DB drivers."""
    orig = getattr(exc, "orig", None)
    exc_names = {type(exc).__name__.lower()}
    if orig is not None:
        exc_names.add(type(orig).__name__.lower())
    msg = str(exc).lower()
    if orig is not None:
        msg = f"{msg} {str(orig).lower()}"
    if "undefinedtable" in exc_names or "undefinedtable" in msg:
        return "watchlist" in msg
    return "does not exist" in msg and (
        "watchlist_outbox" in msg
        or "watchlist_alerts" in msg
        or "watchlist_dead_letters" in msg
        or 'relation "watchlists"' in msg
    )


class WatchlistWorkerRunner:
    """Managed background loop started/stopped automatically inside FastAPI lifespan."""

    def __init__(
        self,
        worker: WatchlistOutboxWorker,
        *,
        poll_interval_seconds: float = 5.0,
        schema_missing_backoff_seconds: float = 60.0,
    ) -> None:
        self._worker = worker
        self._poll_interval = max(1.0, min(60.0, float(poll_interval_seconds)))
        self._schema_missing_backoff = max(
            self._poll_interval,
            min(300.0, float(schema_missing_backoff_seconds)),
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.startup_recovery_completed = False
        self.schema_ready = False
        self.schema_missing = False
        self._schema_missing_logged = False
        self.last_error: str | None = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._loop,
            name=f"watchlist-outbox-{self._worker.worker_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout_seconds: float = 5.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout_seconds)
            self._thread = None

    def _run_cycle_once(self) -> float:
        try:
            self._worker.run_once()
            self.startup_recovery_completed = True
            self.schema_ready = True
            self.schema_missing = False
            self._schema_missing_logged = False
            self.last_error = None
            return self._poll_interval
        except Exception as exc:  # noqa: BLE001 — keep background runner alive and surface error
            self.last_error = f"{type(exc).__name__}: {exc}"
            if _is_missing_watchlist_schema_error(exc):
                self.schema_ready = False
                self.schema_missing = True
                if not self._schema_missing_logged:
                    logger.warning(
                        "Watchlist schema missing (expected migration 0009_watchlists_outbox_persistence); "
                        "backing off polling to %.0fs until schema is applied.",
                        self._schema_missing_backoff,
                    )
                    self._schema_missing_logged = True
                return self._schema_missing_backoff
            logger.warning("Watchlist worker cycle failed: %s", self.last_error)
            return self._poll_interval

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            wait_seconds = self._run_cycle_once()
            self._stop_event.wait(wait_seconds)
