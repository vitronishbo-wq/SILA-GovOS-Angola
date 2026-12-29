"""Pure domain rules and invariants for watchlists, alerts, outbox, and dead-letter.

Strictly zero infrastructure imports (no SQLAlchemy, no psycopg, no FastAPI, no I/O).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any

WATCHLIST_SCOPES = frozenset({"all", "metadata", "documents", "events"})
WATCHLIST_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
WATCHLIST_STATUSES = frozenset({"ACTIVO", "PAUSADO", "BLOQUEADO", "ERRO"})
ALERT_STATUSES = frozenset({"PROCESSAMENTO", "ENTREGUE", "BLOQUEADO", "ERRO"})
OUTBOX_STATUSES = frozenset({"PENDING", "PROCESSING", "DELIVERED", "DEAD_LETTER"})
CHANGE_TYPES = frozenset({"created", "updated", "toggled", "blocked", "recovered"})

CLEARANCE_PROVIDER_UNCONFIGURED = "CLEARANCE_PROVIDER_UNCONFIGURED"
WATCHLIST_CLEARANCE_CEILING_RANK = 1
WATCHLIST_CLEARANCE_CEILING_LEVEL = "PUBLICO"

CLASSIFICATION_BY_RANK: dict[int, str] = {
    1: "PUBLICO",
    2: "RESERVADO",
    3: "SECRETO",
    4: "ULTRASSECRETO",
}
RANK_BY_CLASSIFICATION: dict[str, int] = {v: k for k, v in CLASSIFICATION_BY_RANK.items()}

DENIED_PII_KEYS = frozenset(
    {
        "bi",
        "bilhete_identidade",
        "nif",
        "passaporte",
        "passport",
        "cpf",
        "ssn",
        "telefone",
        "phone",
        "email",
        "morada",
        "address",
        "iban",
        "conta_bancaria",
        "data_nascimento",
        "dob",
    }
)

ALLOWED_ALERT_TRANSITIONS: dict[str, frozenset[str]] = {
    "PROCESSAMENTO": frozenset({"ENTREGUE", "BLOQUEADO", "ERRO"}),
    "ENTREGUE": frozenset(),
    "BLOQUEADO": frozenset({"PROCESSAMENTO"}),
    "ERRO": frozenset({"PROCESSAMENTO"}),
}

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{3,80}$")


class WatchlistDomainError(ValueError):
    """Domain validation error."""

    def __init__(self, message: str, *, code: str = "WATCHLIST_VALIDATION_ERROR") -> None:
        super().__init__(message)
        self.code = code


class WatchlistClearanceError(WatchlistDomainError):
    """Fail-closed clearance ceiling violation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code=CLEARANCE_PROVIDER_UNCONFIGURED)


def assert_public_clearance_ceiling(
    *,
    classification_rank: int | None = None,
    classification_level: str | None = None,
) -> tuple[int, str]:
    """Enforce PUBLICO ceiling while clearance provider is unconfigured (fail-closed)."""
    if classification_rank is not None:
        if not isinstance(classification_rank, int) or isinstance(classification_rank, bool):
            raise WatchlistDomainError("classification_rank inválido.")
        if classification_rank > WATCHLIST_CLEARANCE_CEILING_RANK:
            raise WatchlistClearanceError(
                "Provedor de clearance não homologado: apenas classificação PUBLICO (rank 1) é permitida."
            )
        if classification_rank != WATCHLIST_CLEARANCE_CEILING_RANK:
            raise WatchlistDomainError("classification_rank deve estar entre 1 e 4.")

    if classification_level is not None:
        norm = str(classification_level).strip().upper()
        if norm != WATCHLIST_CLEARANCE_CEILING_LEVEL:
            if norm in RANK_BY_CLASSIFICATION:
                raise WatchlistClearanceError(
                    "Provedor de clearance não homologado: apenas classificação PUBLICO é permitida."
                )
            raise WatchlistDomainError("classification_level inválido.")

    return WATCHLIST_CLEARANCE_CEILING_RANK, WATCHLIST_CLEARANCE_CEILING_LEVEL


def reject_pii_keys(payload: dict[str, Any]) -> None:
    """Reject prohibited PII keys recursively in request payloads."""
    stack: list[Any] = [payload]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, value in current.items():
                norm_key = str(key).strip().lower()
                if norm_key in DENIED_PII_KEYS:
                    raise WatchlistDomainError(
                        f"Campo pessoal proibido ('{norm_key}') rejeitado por minimização.",
                        code="WATCHLIST_PII_REJECTED",
                    )
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append(item)


def validate_identifier(value: str, *, field_name: str = "id") -> str:
    cleaned = value.strip()
    if not _SAFE_ID_RE.match(cleaned):
        raise WatchlistDomainError(f"{field_name} inválido.")
    return cleaned


def validate_keywords(raw_keywords: Any) -> list[str]:
    if not isinstance(raw_keywords, list):
        raise WatchlistDomainError("keywords deve ser uma lista de termos.")
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in raw_keywords:
        if not isinstance(item, str):
            raise WatchlistDomainError("Cada palavra-chave deve ser texto.")
        norm = " ".join(item.strip().lower().split())
        if len(norm) < 2 or len(norm) > 80:
            raise WatchlistDomainError("Cada palavra-chave deve ter entre 2 e 80 caracteres.")
        if norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    if not cleaned or len(cleaned) > 32:
        raise WatchlistDomainError("Informe entre 1 e 32 palavras-chave únicas.")
    return cleaned


def validate_alert_transition(
    from_status: str | None,
    to_status: str,
    *,
    audit_event_id: str | None,
) -> None:
    """Enforce allowed lifecycle transitions and mandatory audit linkage for ENTREGUE."""
    if to_status not in ALERT_STATUSES:
        raise WatchlistDomainError(f"Estado de alerta inválido: {to_status}.")
    if from_status is None:
        if to_status != "PROCESSAMENTO":
            raise WatchlistDomainError("Alertas novos devem iniciar em PROCESSAMENTO.")
    else:
        if from_status not in ALERT_STATUSES:
            raise WatchlistDomainError(f"Estado de origem inválido: {from_status}.")
        allowed = ALLOWED_ALERT_TRANSITIONS.get(from_status, frozenset())
        if to_status not in allowed:
            raise WatchlistDomainError(
                f"Transição de alerta proibida: {from_status} -> {to_status}.",
                code="INVALID_ALERT_TRANSITION",
            )
    if to_status == "ENTREGUE" and not (audit_event_id and str(audit_event_id).strip()):
        raise WatchlistDomainError(
            "Transição PROCESSAMENTO -> ENTREGUE exige audit_event_id persistido.",
            code="AUDIT_REQUIRED_FOR_DELIVERY",
        )


def compute_alert_dedupe_key(
    *,
    watchlist_id: str,
    watchlist_version: int,
    source_record_id: str,
    source_record_version: int,
) -> str:
    """Deterministic SHA-256 deduplication key preventing duplicate alert/outbox emission."""
    canonical = json.dumps(
        {
            "watchlist_id": watchlist_id.strip(),
            "watchlist_version": int(watchlist_version),
            "source_record_id": source_record_id.strip(),
            "source_record_version": int(source_record_version),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_retry_backoff_seconds(
    attempt_count: int,
    *,
    base_seconds: int = 5,
    max_seconds: int = 300,
) -> int:
    """Bounded exponential backoff for outbox retries."""
    safe_attempt = max(1, int(attempt_count))
    delay = int(base_seconds) * (2 ** min(safe_attempt - 1, 10))
    return min(int(max_seconds), max(1, delay))


@dataclass(frozen=True)
class ClaimedOutboxItem:
    """Claimed transactional outbox row leased exclusively to a worker."""

    id: str
    alert_id: str
    watchlist_id: str
    event_type: str
    idempotency_key: str
    payload: dict[str, Any]
    attempt_count: int
    max_attempts: int
    locked_by: str
    lease_expires_at_iso: str


@dataclass(frozen=True)
class WorkerCycleResult:
    """Summary of one outbox worker polling cycle."""

    worker_id: str
    claimed: int
    delivered: int
    retried: int
    dead_lettered: int
    blocked: int = 0


class WatchlistAuditError(RuntimeError):
    """Raised when mandatory append-only audit persistence fails (503 AUDIT_LOG_FAILED)."""


_SYNTHETIC_PROVENANCE_TOKENS = ("sintetic", "sintétic", "synthetic", "demo", "mock", "fictici", "fictíci")


def is_record_eligible_for_operational_alert(record: dict[str, Any]) -> bool:
    """Reject synthetic, archived/discarded, or unprovenanced records from operational alerts."""
    if bool(record.get("is_synthetic")) or bool(record.get("isSynthetic")):
        return False
    if bool(record.get("archived")):
        return False
    triage_status = str(record.get("triage_status") or record.get("triageStatus") or "").strip().upper()
    if triage_status in {"DISCARDED", "QUARANTINED"}:
        return False
    provenance = str(record.get("provenance") or "").strip()
    source_ref = str(record.get("source_ref") or record.get("sourceRef") or "").strip()
    if not provenance or not source_ref:
        return False
    prov_lower = provenance.lower()
    if any(tok in prov_lower for tok in _SYNTHETIC_PROVENANCE_TOKENS):
        return False
    return True


def record_matches_watchlist(
    *,
    scope: str,
    entity_type_filter: str | None,
    keywords: list[str],
    record: dict[str, Any],
) -> list[str]:
    """Return matched keywords if record satisfies watchlist scope, entity type, and keyword match."""
    rec_entity = str(record.get("entity_type") or record.get("entityType") or "").strip().lower()
    norm_scope = scope.strip().lower()
    if norm_scope == "documents" and rec_entity != "documento":
        return []
    if norm_scope == "events" and rec_entity != "evento":
        return []
    if entity_type_filter and rec_entity != entity_type_filter.strip().lower():
        return []

    haystack_parts = [
        str(record.get("record_key") or record.get("recordKey") or ""),
        rec_entity,
        str(record.get("entity_ref") or record.get("entityRef") or ""),
        str(record.get("provenance") or ""),
        str(record.get("source_ref") or record.get("sourceRef") or ""),
        " ".join(str(t) for t in (record.get("tags") or [])),
        json.dumps(record.get("attributes") or {}, ensure_ascii=False),
    ]
    haystack = " ".join(haystack_parts).lower()
    return [kw for kw in keywords if kw.strip().lower() in haystack]

