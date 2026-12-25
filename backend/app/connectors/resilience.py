from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable
from typing import Any, Final

from .types import (
    CONNECTOR_CONTRACT_VERSION,
    ConnectorEnvelope,
    ConnectorStatus,
    normalize_correlation_id,
    utc_now_iso,
)

RETRYABLE_HTTP_STATUSES: Final[frozenset[int]] = frozenset({429, 502, 503, 504})


class ConnectorError(Exception):
    """Base error raised inside an adapter before bulkhead containment."""

    def __init__(self, error_code: str, message: str = "") -> None:
        super().__init__(message or error_code)
        self.error_code = error_code


class ConnectorTimeoutError(ConnectorError):
    """Raised when an adapter call exceeds its configured timeout budget."""

    def __init__(self, error_code: str = "TIMEOUT", message: str = "Tempo limite excedido.") -> None:
        super().__init__(error_code=error_code, message=message)


class ConnectorHttpError(ConnectorError):
    """Raised when an upstream transport returns a non-success HTTP status."""

    def __init__(self, status_code: int, message: str = "") -> None:
        self.status_code = int(status_code)
        super().__init__(
            error_code=f"HTTP_{self.status_code}",
            message=message or f"Erro HTTP {self.status_code}",
        )


class NonIdempotentRetryError(ConnectorError):
    """Raised when blind retry is explicitly requested for a non-idempotent mutation."""

    def __init__(self) -> None:
        super().__init__(
            error_code="RETRY_BLOCKED_NON_IDEMPOTENT",
            message="Retry cego bloqueado em operação não idempotente (mutação).",
        )


class BulkheadGuard:
    """Bounded concurrency guard isolating connector saturation from the core."""

    def __init__(self, max_concurrency: int = 4) -> None:
        if max_concurrency < 1:
            raise ValueError("max_concurrency deve ser >= 1.")
        self._semaphore = threading.BoundedSemaphore(value=max_concurrency)

    def try_acquire(self) -> bool:
        return self._semaphore.acquire(blocking=False)

    def release(self) -> None:
        self._semaphore.release()


def compute_backoff_seconds(
    attempt: int,
    *,
    base_delay_seconds: float = 0.05,
    max_delay_seconds: float = 2.0,
    rng: random.Random | None = None,
) -> float:
    """Exponential backoff with jitter for retryable idempotent reads."""
    if attempt < 0:
        raise ValueError("attempt deve ser >= 0.")
    raw = min(max_delay_seconds, base_delay_seconds * (2**attempt))
    generator = rng if rng is not None else random.Random()
    jitter = generator.uniform(0.0, raw * 0.25)
    return raw + jitter


def is_retryable_exception(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, ConnectorTimeoutError)):
        return True
    if isinstance(exc, ConnectorHttpError):
        return exc.status_code in RETRYABLE_HTTP_STATUSES
    return False


def _classify_failure(exc: BaseException) -> tuple[ConnectorStatus, str]:
    if isinstance(exc, NonIdempotentRetryError):
        return ConnectorStatus.ERRO, exc.error_code
    if isinstance(exc, (TimeoutError, ConnectorTimeoutError)):
        return ConnectorStatus.INDISPONIVEL, "TIMEOUT"
    if isinstance(exc, ConnectorHttpError):
        if exc.status_code in RETRYABLE_HTTP_STATUSES:
            return ConnectorStatus.INDISPONIVEL, f"HTTP_{exc.status_code}"
        return ConnectorStatus.ERRO, f"HTTP_{exc.status_code}"
    if isinstance(exc, ConnectionError):
        return ConnectorStatus.INDISPONIVEL, "CONNECTION_ERROR"
    if isinstance(exc, ConnectorError):
        return ConnectorStatus.ERRO, exc.error_code
    return ConnectorStatus.ERRO, "CONNECTOR_EXCEPTION"


def _error_envelope(
    *,
    status: ConnectorStatus,
    source_id: str,
    contract_version: str,
    correlation_id: str,
    error_code: str,
    latency_ms: float,
    is_synthetic: bool = False,
    clock: Callable[[], str] = utc_now_iso,
) -> ConnectorEnvelope:
    return ConnectorEnvelope(
        status=status,
        source_id=source_id,
        contract_version=contract_version,
        fetched_at_utc=clock(),
        correlation_id=correlation_id,
        is_synthetic=is_synthetic,
        payload=None,
        error_code=error_code,
        latency_ms=latency_ms,
    )


def execute_with_resilience(
    operation: Callable[[], dict[str, Any] | list[dict[str, Any]] | None],
    *,
    source_id: str,
    idempotent: bool,
    max_retries: int = 2,
    correlation_id: str | None = None,
    contract_version: str = CONNECTOR_CONTRACT_VERSION,
    success_status: ConnectorStatus = ConnectorStatus.LIGADO,
    is_synthetic: bool = False,
    bulkhead: BulkheadGuard | None = None,
    base_delay_seconds: float = 0.05,
    max_delay_seconds: float = 2.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    rng: random.Random | None = None,
    clock: Callable[[], str] = utc_now_iso,
    perf_clock: Callable[[], float] = time.perf_counter,
) -> ConnectorEnvelope:
    """Execute a connector operation under retry (idempotent reads only) and bulkhead isolation.

    Guarantees:
      - Never propagates connector exceptions to the caller/core.
      - Retries with exponential backoff + jitter strictly when idempotent=True
        and the failure is 429/502/503/504 or timeout.
      - Explicitly blocks blind retry attempts on mutations (idempotent=False).
    """
    corr_id = normalize_correlation_id(correlation_id)
    started = perf_clock()

    if not idempotent and max_retries > 0:
        return _error_envelope(
            status=ConnectorStatus.ERRO,
            source_id=source_id,
            contract_version=contract_version,
            correlation_id=corr_id,
            error_code="RETRY_BLOCKED_NON_IDEMPOTENT",
            latency_ms=(perf_clock() - started) * 1000.0,
            is_synthetic=is_synthetic,
            clock=clock,
        )

    acquired = True
    if bulkhead is not None:
        acquired = bulkhead.try_acquire()
        if not acquired:
            return _error_envelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=source_id,
                contract_version=contract_version,
                correlation_id=corr_id,
                error_code="BULKHEAD_SATURATED",
                latency_ms=(perf_clock() - started) * 1000.0,
                is_synthetic=is_synthetic,
                clock=clock,
            )

    allowed_retries = max_retries if idempotent else 0
    attempt = 0

    try:
        while True:
            try:
                payload = operation()
                return ConnectorEnvelope(
                    status=success_status,
                    source_id=source_id,
                    contract_version=contract_version,
                    fetched_at_utc=clock(),
                    correlation_id=corr_id,
                    is_synthetic=is_synthetic,
                    payload=payload,
                    error_code=None,
                    latency_ms=(perf_clock() - started) * 1000.0,
                )
            except BaseException as exc:
                if idempotent and attempt < allowed_retries and is_retryable_exception(exc):
                    delay = compute_backoff_seconds(
                        attempt,
                        base_delay_seconds=base_delay_seconds,
                        max_delay_seconds=max_delay_seconds,
                        rng=rng,
                    )
                    sleep_fn(delay)
                    attempt += 1
                    continue
                status, error_code = _classify_failure(exc)
                return _error_envelope(
                    status=status,
                    source_id=source_id,
                    contract_version=contract_version,
                    correlation_id=corr_id,
                    error_code=error_code,
                    latency_ms=(perf_clock() - started) * 1000.0,
                    is_synthetic=is_synthetic,
                    clock=clock,
                )
    finally:
        if bulkhead is not None and acquired:
            bulkhead.release()
