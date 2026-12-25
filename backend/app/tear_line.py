"""Read-only tear-line projection for controlled downgrading of classified records.

Stdlib only. Default-deny: requires an explicit release policy and verified
release authority. Never mutates source records and never marks real data as
synthetic.
"""
from __future__ import annotations

import copy
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Final

from .authz_abac import clearance_label, parse_clearance_rank, parse_utc_datetime

MIN_RELEASE_AUTHORITY_LEN: Final[int] = 4


def _freeze_value(value: Any) -> Any:
    """Recursively convert dicts/lists into immutable MappingProxyType/tuples."""
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_value(item) for item in value)
    return copy.deepcopy(value)


def _thaw_value(value: Any) -> Any:
    """Recursively convert frozen structures back into plain JSON-serializable copies."""
    if isinstance(value, Mapping):
        return {k: _thaw_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_thaw_value(item) for item in value]
    if isinstance(value, frozenset):
        return [_thaw_value(item) for item in value]
    return copy.deepcopy(value)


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
    payload: Mapping[str, Any]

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
            "payload": _thaw_value(self.payload),
        }


def _normalize_field_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str):
        raise ValueError("Caminho de campo inválido (esperado string).")
    cleaned = raw_path.strip()
    if not cleaned:
        raise ValueError("Caminho de campo vazio.")
    segments = cleaned.split(".")
    normalized: list[str] = []
    for segment in segments:
        seg = segment.strip()
        if seg.endswith("[]"):
            seg = seg[:-2].strip()
        if not seg:
            raise ValueError(f"Caminho de campo malformado: '{raw_path}'.")
        normalized.append(seg)
    return ".".join(normalized)


def _normalize_path_set(values: Iterable[str] | None, *, label: str) -> frozenset[str] | None:
    if values is None:
        return None
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValueError(f"{label} deve ser uma coleção de nomes de campos.")
    normalized: set[str] = set()
    for item in values:
        normalized.add(_normalize_field_path(item))
    return frozenset(normalized)


def _normalize_authority_set(values: Iterable[str] | None) -> frozenset[str]:
    if values is None or isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValueError(
            "authorized_authorities é obrigatória para validar release_authority."
        )
    normalized: set[str] = set()
    for item in values:
        if not isinstance(item, str) or len(item.strip()) < MIN_RELEASE_AUTHORITY_LEN:
            raise ValueError("Autoridade inválida em authorized_authorities.")
        normalized.add(item.strip())
    if not normalized:
        raise ValueError("authorized_authorities não pode estar vazia.")
    return frozenset(normalized)


def _matches_path_or_ancestor(path: str, path_set: frozenset[str]) -> bool:
    if path in path_set:
        return True
    parts = path.split(".")
    for idx in range(1, len(parts)):
        if ".".join(parts[:idx]) in path_set:
            return True
    return False


def _lookup_field_classification(
    path: str,
    classifications: Mapping[str, int] | None,
) -> int | None:
    if not classifications:
        return None
    if path in classifications:
        return classifications[path]
    parts = path.split(".")
    for idx in range(len(parts) - 1, 0, -1):
        ancestor = ".".join(parts[:idx])
        if ancestor in classifications:
            return classifications[ancestor]
    return None


def _contains_mapping(value: Any) -> bool:
    if isinstance(value, Mapping):
        return True
    if isinstance(value, (list, tuple)):
        return any(_contains_mapping(item) for item in value)
    return False


def _project_sequence(
    seq: list[Any] | tuple[Any, ...],
    *,
    path: str,
    target_rank: int,
    allowed_fields: frozenset[str] | None,
    redact_fields: frozenset[str],
    field_classifications: Mapping[str, int] | None,
    redacted_out: set[str],
) -> list[Any]:
    projected_items: list[Any] = []
    for elem in seq:
        if isinstance(elem, Mapping):
            has_kept, nested_elem = _project_mapping(
                elem,
                prefix=path,
                target_rank=target_rank,
                allowed_fields=allowed_fields,
                redact_fields=redact_fields,
                field_classifications=field_classifications,
                redacted_out=redacted_out,
            )
            if has_kept:
                projected_items.append(nested_elem)
        elif isinstance(elem, (list, tuple)) and _contains_mapping(elem):
            nested_seq = _project_sequence(
                elem,
                path=path,
                target_rank=target_rank,
                allowed_fields=allowed_fields,
                redact_fields=redact_fields,
                field_classifications=field_classifications,
                redacted_out=redacted_out,
            )
            if nested_seq:
                projected_items.append(nested_seq)
        else:
            if _is_leaf_authorized(
                path,
                target_rank=target_rank,
                allowed_fields=allowed_fields,
                field_classifications=field_classifications,
            ):
                projected_items.append(copy.deepcopy(elem))
            else:
                redacted_out.add(path)
    return projected_items


def _project_mapping(
    source: Mapping[Any, Any],
    *,
    prefix: str,
    target_rank: int,
    allowed_fields: frozenset[str] | None,
    redact_fields: frozenset[str],
    field_classifications: Mapping[str, int] | None,
    redacted_out: set[str],
) -> tuple[bool, dict[str, Any]]:
    result: dict[str, Any] = {}
    for raw_key, value in source.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError("Chave de registo inválida para projeção tear-line.")
        path = f"{prefix}.{raw_key}" if prefix else raw_key

        if _matches_path_or_ancestor(path, redact_fields):
            redacted_out.add(path)
            continue

        explicit_rank = _lookup_field_classification(path, field_classifications)
        if explicit_rank is not None and explicit_rank > target_rank:
            redacted_out.add(path)
            continue

        if isinstance(value, Mapping):
            if not value:
                keep_empty = _is_leaf_authorized(
                    path,
                    target_rank=target_rank,
                    allowed_fields=allowed_fields,
                    field_classifications=field_classifications,
                )
                if keep_empty:
                    result[raw_key] = {}
                else:
                    redacted_out.add(path)
                continue
            has_kept, nested = _project_mapping(
                value,
                prefix=path,
                target_rank=target_rank,
                allowed_fields=allowed_fields,
                redact_fields=redact_fields,
                field_classifications=field_classifications,
                redacted_out=redacted_out,
            )
            if has_kept:
                result[raw_key] = nested
            else:
                redacted_out.add(path)
            continue

        if isinstance(value, (list, tuple)) and _contains_mapping(value):
            projected_items = _project_sequence(
                value,
                path=path,
                target_rank=target_rank,
                allowed_fields=allowed_fields,
                redact_fields=redact_fields,
                field_classifications=field_classifications,
                redacted_out=redacted_out,
            )
            if projected_items:
                result[raw_key] = projected_items
            else:
                redacted_out.add(path)
            continue

        if _is_leaf_authorized(
            path,
            target_rank=target_rank,
            allowed_fields=allowed_fields,
            field_classifications=field_classifications,
        ):
            result[raw_key] = copy.deepcopy(value)
        else:
            redacted_out.add(path)

    return bool(result), result


def _is_leaf_authorized(
    path: str,
    *,
    target_rank: int,
    allowed_fields: frozenset[str] | None,
    field_classifications: Mapping[str, int] | None,
) -> bool:
    cls_rank = _lookup_field_classification(path, field_classifications)
    if cls_rank is not None and cls_rank > target_rank:
        return False
    if allowed_fields is not None:
        return _matches_path_or_ancestor(path, allowed_fields)
    if cls_rank is None:
        raise ValueError(
            f"Regra de divulgação ausente para campo '{path}' (fail-closed)."
        )
    return cls_rank <= target_rank


def project_tear_line(
    record: Mapping[str, Any],
    *,
    origin_classification: int | str,
    target_classification: int | str,
    release_authority: str,
    authorized_authorities: Iterable[str],
    allowed_fields: Iterable[str] | None = None,
    redact_fields: Iterable[str] = (),
    field_classifications: Mapping[str, int | str] | None = None,
    correlation_id: str | None = None,
    parent_correlation_id: str | None = None,
    is_synthetic: bool = False,
    projected_at_utc: datetime | str | None = None,
) -> TearLineProjection:
    """Create a read-only downgraded projection without mutating ``record``.

    Enforces default-deny: requires a verified ``release_authority`` inside
    ``authorized_authorities`` and an unambiguous release rule via
    ``allowed_fields`` and/or complete ``field_classifications``.
    """
    if not isinstance(record, Mapping):
        raise ValueError("record deve ser um mapeamento.")
    if not isinstance(is_synthetic, bool):
        raise ValueError("is_synthetic deve ser booleano explícito.")
    if "is_synthetic" in record:
        rec_synth = record["is_synthetic"]
        if not isinstance(rec_synth, bool) or rec_synth is not is_synthetic:
            raise ValueError(
                "Estado is_synthetic da projeção diverge da proveniência do registo."
            )

    if (
        not isinstance(release_authority, str)
        or len(release_authority.strip()) < MIN_RELEASE_AUTHORITY_LEN
    ):
        raise ValueError("release_authority é obrigatória para projeção tear-line.")
    clean_authority = release_authority.strip()
    allowed_authorities = _normalize_authority_set(authorized_authorities)
    if clean_authority not in allowed_authorities:
        raise ValueError("release_authority não consta em authorized_authorities.")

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

    norm_parent: str | None = None
    if parent_correlation_id is not None:
        if not isinstance(parent_correlation_id, str) or not parent_correlation_id.strip():
            raise ValueError("parent_correlation_id inválido.")
        norm_parent = parent_correlation_id.strip()

    if correlation_id is not None:
        if not isinstance(correlation_id, str) or not correlation_id.strip():
            raise ValueError("correlation_id inválido.")
        norm_corr = correlation_id.strip()
    else:
        norm_corr = str(uuid.uuid4())

    norm_allowed = _normalize_path_set(allowed_fields, label="allowed_fields")
    norm_redact = _normalize_path_set(redact_fields, label="redact_fields") or frozenset()

    norm_classifications: dict[str, int] | None = None
    if field_classifications is not None:
        if not isinstance(field_classifications, Mapping):
            raise ValueError("field_classifications deve ser um mapeamento.")
        norm_classifications = {}
        for raw_field_path, field_class in field_classifications.items():
            norm_path = _normalize_field_path(raw_field_path)
            field_rank = parse_clearance_rank(field_class)
            if field_rank is None:
                raise ValueError(
                    f"Classificação inválida para campo '{raw_field_path}'."
                )
            norm_classifications[norm_path] = field_rank

    if norm_allowed is None and norm_classifications is None:
        raise ValueError(
            "Regra de divulgação ausente: informe allowed_fields ou field_classifications."
        )

    # Reject contradictory/ambiguous release rules fail-closed.
    if norm_allowed is not None:
        for allowed_path in norm_allowed:
            if _matches_path_or_ancestor(allowed_path, norm_redact):
                raise ValueError(
                    f"Regra contraditória: campo '{allowed_path}' está simultaneamente permitido e redigido."
                )
            cls_rank = _lookup_field_classification(allowed_path, norm_classifications)
            if cls_rank is not None and cls_rank > target_rank:
                raise ValueError(
                    f"Regra contraditória: campo '{allowed_path}' excede target_classification."
                )

    redacted_set: set[str] = set()
    _, projected = _project_mapping(
        record,
        prefix="",
        target_rank=target_rank,
        allowed_fields=norm_allowed,
        redact_fields=norm_redact,
        field_classifications=norm_classifications,
        redacted_out=redacted_set,
    )

    return TearLineProjection(
        correlation_id=norm_corr,
        parent_correlation_id=norm_parent,
        origin_classification=clearance_label(origin_rank),
        origin_clearance_rank=origin_rank,
        target_classification=clearance_label(target_rank),
        target_clearance_rank=target_rank,
        redacted_fields=tuple(sorted(redacted_set)),
        release_authority=clean_authority,
        is_synthetic=is_synthetic,
        projected_at_utc=projected_dt.isoformat(),
        payload=_freeze_value(projected),
    )
