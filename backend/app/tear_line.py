"""Read-only tear-line projection for controlled downgrading of classified records.

Stdlib only. Never mutates source records and never marks real data as synthetic.
"""
from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.authz_abac import clearance_label, parse_clearance_rank, parse_utc_datetime
from app.connectors.types import normalize_correlation_id


@dataclass(frozen=True, slots=True)
class TearLineProjection:
    """Immutable read-only downgraded view with provenance and redaction trail."""

    correlation_id: str
    parent_correlation_id: str | None
    origin_classification: str
    origin_clearance_rank: int
    target_classification: str
    target_clearance_rank: int
    redacted_fields: tuple[str, ...]
    release_authority: str
    is_synthetic: bool
    projected_at_utc: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "correlation_id": self.correlation_id,
            "parent_correlation_id": self.parent_correlation_id,
            "origin_classification": self.origin_classification,
            "origin_clearance_rank": self.origin_clearance_rank,
            "target_classification": self.target_classification,
            "target_clearance_rank": self.target_clearance_rank,
            "redacted_fields": list(self.redacted_fields),
            "release_authority": self.release_authority,
            "is_synthetic": self.is_synthetic,
            "projected_at_utc": self.projected_at_utc,
            "payload": copy.deepcopy(self.payload),
        }


def _strip_dotted_path(target: dict[str, Any], path: str) -> bool:
    """Remove a top-level or dotted field path from a copied dict. Returns True if removed."""
    parts = [segment.strip() for segment in path.split(".") if segment.strip()]
    if not parts:
        return False
    cursor: Any = target
    for segment in parts[:-1]:
        if not isinstance(cursor, dict) or segment not in cursor:
            return False
        cursor = cursor[segment]
    leaf = parts[-1]
    if isinstance(cursor, dict) and leaf in cursor:
        del cursor[leaf]
        return True
    return False


def project_tear_line(
    record: Mapping[str, Any],
    *,
    origin_classification: int | str,
    target_classification: int | str,
    release_authority: str,
    redact_fields: Iterable[str] = (),
    field_classifications: Mapping[str, int | str] | None = None,
    correlation_id: str | None = None,
    parent_correlation_id: str | None = None,
    is_synthetic: bool = False,
    projected_at_utc: datetime | str | None = None,
) -> TearLineProjection:
    """Create a read-only downgraded projection without mutating ``record``.

    Raises ``ValueError`` (fail-closed) if classifications are invalid, if the
    requested target classification exceeds origin classification, if
    ``release_authority`` is blank, or if ``is_synthetic`` is not a strict bool.
    """
    if not isinstance(record, Mapping):
        raise ValueError("record deve ser um mapeamento.")
    if not isinstance(is_synthetic, bool):
        raise ValueError("is_synthetic deve ser booleano explícito.")
    if not isinstance(release_authority, str) or not release_authority.strip():
        raise ValueError("release_authority é obrigatória para projeção tear-line.")

    origin_rank = parse_clearance_rank(origin_classification)
    if origin_rank is None:
        raise ValueError("origin_classification inválida.")

    target_rank = parse_clearance_rank(target_classification)
    if target_rank is None:
        raise ValueError("target_classification inválida.")

    if target_rank > origin_rank:
        raise ValueError(
            "Projeção tear-line não permite elevar classificação acima da origem."
        )

    projected_dt = (
        datetime.now(timezone.utc)
        if projected_at_utc is None
        else parse_utc_datetime(projected_at_utc)
    )
    if projected_dt is None:
        raise ValueError("projected_at_utc inválido (exigido UTC ISO-8601).")

    # Chain correlation_id strictly without overwriting parent provenance.
    norm_parent: str | None = None
    if parent_correlation_id is not None:
        cleaned_parent = str(parent_correlation_id).strip()
        if cleaned_parent:
            norm_parent = cleaned_parent
    norm_corr = normalize_correlation_id(correlation_id)

    # Deep copy guarantees zero mutation of the original record or nested containers.
    projected: dict[str, Any] = copy.deepcopy(dict(record))

    candidates: set[str] = set()
    for field in redact_fields:
        if isinstance(field, str) and field.strip():
            candidates.add(field.strip())

    if field_classifications is not None:
        if not isinstance(field_classifications, Mapping):
            raise ValueError("field_classifications deve ser um mapeamento.")
        for field_path, field_class in field_classifications.items():
            if not isinstance(field_path, str) or not field_path.strip():
                raise ValueError("Chave inválida em field_classifications.")
            field_rank = parse_clearance_rank(field_class)
            if field_rank is None:
                raise ValueError(
                    f"Classificação inválida para campo '{field_path}'."
                )
            if field_rank > target_rank:
                candidates.add(field_path.strip())

    redacted: list[str] = []
    for field_path in sorted(candidates):
        if _strip_dotted_path(projected, field_path):
            redacted.append(field_path)

    return TearLineProjection(
        correlation_id=norm_corr,
        parent_correlation_id=norm_parent,
        origin_classification=clearance_label(origin_rank),
        origin_clearance_rank=origin_rank,
        target_classification=clearance_label(target_rank),
        target_clearance_rank=target_rank,
        redacted_fields=tuple(redacted),
        release_authority=release_authority.strip(),
        is_synthetic=is_synthetic,
        projected_at_utc=projected_dt.isoformat(),
        payload=projected,
    )
