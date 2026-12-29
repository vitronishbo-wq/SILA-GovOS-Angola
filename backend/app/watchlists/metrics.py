"""Pure, deterministic queue metrics calculation for watchlist transactional outbox.

Strictly zero infrastructure imports (no SQLAlchemy, no psycopg, no FastAPI, no Prometheus, no I/O).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Mapping, Any

from .domain import OUTBOX_STATUSES, WatchlistDomainError, WorkerCycleResult

_ORDERED_OUTBOX_STATUSES: tuple[str, ...] = ("PENDING", "PROCESSING", "DELIVERED", "DEAD_LETTER")
_SEVERITY_ORDER: dict[str, int] = {"CRITICAL": 0, "WARNING": 1}


@dataclass(frozen=True)
class OutboxMetricRecord:
    """Minimal immutable view of an outbox row required for pure metrics calculation."""

    id: str
    status: str
    created_at_iso: str
    attempt_count: int = 1
    locked_by: str | None = None
    lease_expires_at_iso: str | None = None
    delivered_at_iso: str | None = None
    dead_lettered_at_iso: str | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "OutboxMetricRecord":
        if not isinstance(raw, Mapping):
            raise WatchlistDomainError("Registo de outbox inválido: esperado mapeamento.")
        rec_id = str(raw.get("id") or "").strip()
        if not rec_id:
            raise WatchlistDomainError("Registo de outbox sem identificador 'id'.")
        raw_attempt = raw.get("attempt_count", raw.get("attemptCount", 1))
        if isinstance(raw_attempt, bool) or not isinstance(raw_attempt, int):
            raise WatchlistDomainError(f"attempt_count inválido para '{rec_id}'.")
        if raw_attempt < 0:
            raise WatchlistDomainError(f"attempt_count não pode ser negativo para '{rec_id}'.")
        return cls(
            id=rec_id,
            status=str(raw.get("status") if raw.get("status") is not None else ""),
            created_at_iso=str(raw.get("created_at_iso") or raw.get("createdAt") or ""),
            attempt_count=raw_attempt,
            locked_by=(
                str(raw.get("locked_by") or raw.get("lockedBy")).strip() or None
                if (raw.get("locked_by") or raw.get("lockedBy")) is not None
                else None
            ),
            lease_expires_at_iso=(
                str(raw.get("lease_expires_at_iso") or raw.get("leaseExpiresAt")).strip() or None
                if (raw.get("lease_expires_at_iso") or raw.get("leaseExpiresAt")) is not None
                else None
            ),
            delivered_at_iso=(
                str(raw.get("delivered_at_iso") or raw.get("deliveredAt")).strip() or None
                if (raw.get("delivered_at_iso") or raw.get("deliveredAt")) is not None
                else None
            ),
            dead_lettered_at_iso=(
                str(raw.get("dead_lettered_at_iso") or raw.get("deadLetteredAt")).strip() or None
                if (raw.get("dead_lettered_at_iso") or raw.get("deadLetteredAt")) is not None
                else None
            ),
        )


@dataclass(frozen=True)
class QueueAlertThresholds:
    """Validated thresholds used to emit deterministic saturation and integrity alerts."""

    max_oldest_pending_age_seconds: float = 300.0
    max_dead_letter_rate: float = 0.05
    max_expired_lease_count: int = 0
    max_recovery_seconds_p95: float = 120.0
    max_unknown_status_count: int = 0

    def __post_init__(self) -> None:
        if self.max_oldest_pending_age_seconds < 0:
            raise WatchlistDomainError("max_oldest_pending_age_seconds deve ser >= 0.")
        if not (0.0 <= self.max_dead_letter_rate <= 1.0):
            raise WatchlistDomainError("max_dead_letter_rate deve estar entre 0.0 e 1.0.")
        if self.max_expired_lease_count < 0:
            raise WatchlistDomainError("max_expired_lease_count deve ser >= 0.")
        if self.max_recovery_seconds_p95 < 0:
            raise WatchlistDomainError("max_recovery_seconds_p95 deve ser >= 0.")
        if self.max_unknown_status_count < 0:
            raise WatchlistDomainError("max_unknown_status_count deve ser >= 0.")


@dataclass(frozen=True)
class QueueMetricAlert:
    """Single deterministic saturation or integrity alert derived from a metrics snapshot."""

    code: str
    severity: str
    value: float | int
    threshold: float | int
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "value": self.value,
            "threshold": self.threshold,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class OutboxMetricsSnapshot:
    """Deterministic snapshot of outbox queue health without external metrics backend."""

    observed_at_iso: str
    total_count: int
    terminal_count: int
    counts_by_status: dict[str, int]
    unknown_status_count: int
    unknown_status_counts: dict[str, int]
    oldest_pending_age_seconds: float | None
    oldest_processing_age_seconds: float | None
    expired_lease_count: int
    dead_letter_rate: float
    recovered_count: int
    recovery_time_seconds_avg: float | None
    recovery_time_seconds_p95: float | None
    delivery_latency_seconds_p95: float | None
    invalid_timestamp_count: int
    future_timestamp_count: int
    saturation_status: str
    alerts: tuple[QueueMetricAlert, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "observedAt": self.observed_at_iso,
            "totalCount": self.total_count,
            "terminalCount": self.terminal_count,
            "countsByStatus": {k: self.counts_by_status[k] for k in _ORDERED_OUTBOX_STATUSES},
            "unknownStatusCount": self.unknown_status_count,
            "unknownStatusCounts": {k: self.unknown_status_counts[k] for k in sorted(self.unknown_status_counts)},
            "oldestPendingAgeSeconds": self.oldest_pending_age_seconds,
            "oldestProcessingAgeSeconds": self.oldest_processing_age_seconds,
            "expiredLeaseCount": self.expired_lease_count,
            "deadLetterRate": self.dead_letter_rate,
            "recoveredCount": self.recovered_count,
            "recoveryTimeSecondsAvg": self.recovery_time_seconds_avg,
            "recoveryTimeSecondsP95": self.recovery_time_seconds_p95,
            "deliveryLatencySecondsP95": self.delivery_latency_seconds_p95,
            "invalidTimestampCount": self.invalid_timestamp_count,
            "futureTimestampCount": self.future_timestamp_count,
            "saturationStatus": self.saturation_status,
            "alerts": [alert.to_dict() for alert in self.alerts],
        }


def _parse_utc_iso(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _nearest_rank_p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(0.95 * len(ordered)) - 1)
    return round(ordered[index], 3)


def compute_outbox_metrics(
    records: Iterable[OutboxMetricRecord | Mapping[str, Any]],
    *,
    observed_at_iso: str,
    thresholds: QueueAlertThresholds | None = None,
) -> OutboxMetricsSnapshot:
    """Compute a deterministic queue health snapshot over outbox records.

    Invariants preserved:
    - sum(counts_by_status.values()) + unknown_status_count == total_count
    - counts_by_status always contains every status in OUTBOX_STATUSES
    - unknown statuses are never silently dropped or mapped to a known status
    - dead_letter_rate = DEAD_LETTER / (DELIVERED + DEAD_LETTER) when terminal_count > 0 else 0.0
    - output is independent of input record ordering
    """
    observed_dt = _parse_utc_iso(observed_at_iso)
    if observed_dt is None:
        raise WatchlistDomainError("observed_at_iso inválido ou vazio.")
    cfg = thresholds if thresholds is not None else QueueAlertThresholds()

    counts: dict[str, int] = {status: 0 for status in _ORDERED_OUTBOX_STATUSES}
    unknown_counts: dict[str, int] = {}
    pending_ages: list[float] = []
    processing_ages: list[float] = []
    recovery_durations: list[float] = []
    delivery_latencies: list[float] = []
    expired_lease_count = 0
    recovered_count = 0
    invalid_timestamp_count = 0
    future_timestamp_count = 0
    total_count = 0

    for item in records:
        rec = item if isinstance(item, OutboxMetricRecord) else OutboxMetricRecord.from_mapping(item)
        if isinstance(rec.attempt_count, bool) or not isinstance(rec.attempt_count, int) or rec.attempt_count < 0:
            raise WatchlistDomainError(f"attempt_count inválido para '{rec.id}'.")

        total_count += 1
        norm_status = rec.status.strip().upper() if isinstance(rec.status, str) else ""
        created_dt = _parse_utc_iso(rec.created_at_iso)
        if created_dt is None:
            invalid_timestamp_count += 1
            age_seconds: float | None = None
        else:
            raw_age = (observed_dt - created_dt).total_seconds()
            if raw_age < 0:
                future_timestamp_count += 1
                age_seconds = 0.0
            else:
                age_seconds = round(raw_age, 3)

        if norm_status not in OUTBOX_STATUSES:
            label = norm_status if norm_status else "<EMPTY>"
            unknown_counts[label] = unknown_counts.get(label, 0) + 1
            continue

        counts[norm_status] += 1

        if norm_status == "PENDING" and age_seconds is not None:
            pending_ages.append(age_seconds)
        elif norm_status == "PROCESSING":
            if age_seconds is not None:
                processing_ages.append(age_seconds)
            if rec.lease_expires_at_iso:
                lease_dt = _parse_utc_iso(rec.lease_expires_at_iso)
                if lease_dt is None:
                    invalid_timestamp_count += 1
                elif lease_dt <= observed_dt:
                    expired_lease_count += 1
        elif norm_status == "DELIVERED":
            is_recovered = rec.attempt_count >= 2
            if is_recovered:
                recovered_count += 1
            if rec.delivered_at_iso:
                delivered_dt = _parse_utc_iso(rec.delivered_at_iso)
                if delivered_dt is None:
                    invalid_timestamp_count += 1
                elif created_dt is not None:
                    raw_latency = (delivered_dt - created_dt).total_seconds()
                    if raw_latency < 0:
                        future_timestamp_count += 1
                    else:
                        latency = round(raw_latency, 3)
                        delivery_latencies.append(latency)
                        if is_recovered:
                            recovery_durations.append(latency)

    unknown_total = sum(unknown_counts.values())
    terminal_count = counts["DELIVERED"] + counts["DEAD_LETTER"]
    dead_letter_rate = round(counts["DEAD_LETTER"] / terminal_count, 6) if terminal_count > 0 else 0.0
    oldest_pending = round(max(pending_ages), 3) if pending_ages else None
    oldest_processing = round(max(processing_ages), 3) if processing_ages else None
    recovery_avg = (
        round(sum(recovery_durations) / len(recovery_durations), 3)
        if recovery_durations
        else None
    )
    recovery_p95 = _nearest_rank_p95(recovery_durations)
    delivery_p95 = _nearest_rank_p95(delivery_latencies)

    alerts: list[QueueMetricAlert] = []
    if unknown_total > cfg.max_unknown_status_count:
        alerts.append(
            QueueMetricAlert(
                code="UNKNOWN_OUTBOX_STATUS",
                severity="CRITICAL",
                value=unknown_total,
                threshold=cfg.max_unknown_status_count,
                detail=f"Estados desconhecidos detectados na outbox: {sorted(unknown_counts.keys())}.",
            )
        )
    if dead_letter_rate > cfg.max_dead_letter_rate:
        alerts.append(
            QueueMetricAlert(
                code="DEAD_LETTER_RATE_EXCEEDED",
                severity="CRITICAL",
                value=dead_letter_rate,
                threshold=cfg.max_dead_letter_rate,
                detail=f"Taxa de dead-letter ({dead_letter_rate:.4f}) acima do limite ({cfg.max_dead_letter_rate:.4f}).",
            )
        )
    if expired_lease_count > cfg.max_expired_lease_count:
        alerts.append(
            QueueMetricAlert(
                code="EXPIRED_LEASE_DETECTED",
                severity="CRITICAL",
                value=expired_lease_count,
                threshold=cfg.max_expired_lease_count,
                detail=f"{expired_lease_count} lease(s) expirado(s) em PROCESSING aguardando recuperação.",
            )
        )
    if oldest_pending is not None and oldest_pending > cfg.max_oldest_pending_age_seconds:
        alerts.append(
            QueueMetricAlert(
                code="PENDING_AGE_EXCEEDED",
                severity="WARNING",
                value=oldest_pending,
                threshold=cfg.max_oldest_pending_age_seconds,
                detail=f"Item PENDING mais antigo com {oldest_pending:.1f}s (limite {cfg.max_oldest_pending_age_seconds:.1f}s).",
            )
        )
    if recovery_p95 is not None and recovery_p95 > cfg.max_recovery_seconds_p95:
        alerts.append(
            QueueMetricAlert(
                code="RECOVERY_P95_EXCEEDED",
                severity="WARNING",
                value=recovery_p95,
                threshold=cfg.max_recovery_seconds_p95,
                detail=f"Tempo de recuperação p95 ({recovery_p95:.1f}s) acima do limite ({cfg.max_recovery_seconds_p95:.1f}s).",
            )
        )

    alerts.sort(key=lambda a: (_SEVERITY_ORDER.get(a.severity, 99), a.code))
    if any(a.severity == "CRITICAL" for a in alerts):
        saturation = "CRITICAL"
    elif any(a.severity == "WARNING" for a in alerts):
        saturation = "WARNING"
    else:
        saturation = "OK"

    return OutboxMetricsSnapshot(
        observed_at_iso=_format_utc_iso(observed_dt),
        total_count=total_count,
        terminal_count=terminal_count,
        counts_by_status={k: counts[k] for k in _ORDERED_OUTBOX_STATUSES},
        unknown_status_count=unknown_total,
        unknown_status_counts={k: unknown_counts[k] for k in sorted(unknown_counts)},
        oldest_pending_age_seconds=oldest_pending,
        oldest_processing_age_seconds=oldest_processing,
        expired_lease_count=expired_lease_count,
        dead_letter_rate=dead_letter_rate,
        recovered_count=recovered_count,
        recovery_time_seconds_avg=recovery_avg,
        recovery_time_seconds_p95=recovery_p95,
        delivery_latency_seconds_p95=delivery_p95,
        invalid_timestamp_count=invalid_timestamp_count,
        future_timestamp_count=future_timestamp_count,
        saturation_status=saturation,
        alerts=tuple(alerts),
    )


def merge_worker_cycle_results(results: Iterable[WorkerCycleResult]) -> dict[str, int]:
    """Deterministically aggregate counters across worker polling cycles."""
    cycles = 0
    claimed = 0
    delivered = 0
    retried = 0
    dead_lettered = 0
    blocked = 0
    for res in results:
        cycles += 1
        claimed += int(res.claimed)
        delivered += int(res.delivered)
        retried += int(res.retried)
        dead_lettered += int(res.dead_lettered)
        blocked += int(res.blocked)
    return {
        "cycles": cycles,
        "claimed": claimed,
        "delivered": delivered,
        "retried": retried,
        "deadLettered": dead_lettered,
        "blocked": blocked,
    }
