from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONTRACT_PATH = Path(__file__).resolve().parents[2] / "schemas" / "contracts" / "core.v1.json"


def load_core_contract() -> dict[str, Any]:
    with CONTRACT_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


CONTRACT = load_core_contract()
CONTRACT_META = CONTRACT["x-sinse-meta"]
CONTRACT_VERSION: str = CONTRACT_META["contractVersion"]
DEFAULT_RULE_VERSION: str = CONTRACT_META["defaultRuleVersion"]
PII_DENIED_KEYS: frozenset[str] = frozenset(k.lower() for k in CONTRACT_META["piiDeniedKeys"])
JOB_STATUSES: tuple[str, ...] = tuple(CONTRACT_META["jobStatuses"])
JOB_TERMINAL_STATUSES: frozenset[str] = frozenset(CONTRACT_META["jobTerminalStatuses"])
PAGINATION_DEFAULT_LIMIT: int = int(CONTRACT_META.get("pagination", {}).get("defaultLimit", 25))
PAGINATION_MAX_LIMIT: int = int(CONTRACT_META.get("pagination", {}).get("maxLimit", 100))
ENTITY_ATTRIBUTE_SCHEMAS: dict[str, dict[str, Any]] = dict(CONTRACT_META.get("entityAttributeSchemas", {}))
ALLOWED_ENTITY_TYPES: frozenset[str] = frozenset(ENTITY_ATTRIBUTE_SCHEMAS.keys())
_ENVELOPE_ALLOWED_KEYS: frozenset[str] = frozenset(CONTRACT["$defs"]["Envelope"]["properties"].keys())
_ENVELOPE_REQUIRED_KEYS: frozenset[str] = frozenset(CONTRACT["$defs"]["Envelope"]["required"])
_CORRELATION_META: dict[str, Any] = dict(CONTRACT_META.get("correlation", {}))
CORRELATION_RULE_VERSION: str = str(_CORRELATION_META.get("ruleVersion", "correlate.v1"))
CORRELATION_DEFAULT_MAX_RESULTS: int = int(_CORRELATION_META.get("defaultMaxResults", 25))
CORRELATION_MAX_RESULTS: int = int(_CORRELATION_META.get("maxResults", 100))
CORRELATION_MAX_SOURCE_RECORDS: int = int(_CORRELATION_META.get("maxSourceRecords", 500))
CORRELATION_RULE_IDS: frozenset[str] = frozenset(_CORRELATION_META.get("ruleIds", []))
_CORRELATION_ALLOWED_CRITERIA: frozenset[str] = frozenset(
    CONTRACT["$defs"]["CorrelationRequest"]["properties"].keys()
)


def assert_no_pii_attributes(attributes: dict[str, Any]) -> None:
    for raw_key in attributes.keys():
        norm = raw_key.strip().lower()
        if norm in PII_DENIED_KEYS:
            raise ValueError(f"Campo não permitido por política anti-PII/tracking: {raw_key}")


def validate_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate response envelope against $defs.Envelope in schemas/contracts/core.v1.json."""
    if not isinstance(payload, dict):
        raise ValueError("Envelope inválido: esperado objecto JSON.")
    missing = _ENVELOPE_REQUIRED_KEYS - payload.keys()
    if missing:
        raise ValueError(f"Envelope inválido: campos em falta {sorted(missing)}.")
    extra = set(payload.keys()) - _ENVELOPE_ALLOWED_KEYS
    if extra:
        raise ValueError(f"Envelope inválido: campos não permitidos {sorted(extra)}.")
    if payload["contractVersion"] != CONTRACT_VERSION:
        raise ValueError(
            f"Envelope inválido: contractVersion '{payload['contractVersion']}' != '{CONTRACT_VERSION}'."
        )
    req_id = payload["requestId"]
    if not isinstance(req_id, str) or not req_id.strip():
        raise ValueError("Envelope inválido: requestId deve ser string não vazia.")
    if "meta" in payload and not isinstance(payload["meta"], dict):
        raise ValueError("Envelope inválido: meta deve ser objecto JSON.")
    return payload


def _validate_attribute_value(key: str, value: Any, rule: dict[str, Any]) -> Any:
    expected = rule.get("type")
    if expected == "string":
        if not isinstance(value, str):
            raise ValueError(f"Atributo '{key}' deve ser string.")
        max_len = rule.get("maxLength")
        if isinstance(max_len, int) and len(value) > max_len:
            raise ValueError(f"Atributo '{key}' excede maxLength ({max_len}).")
        return value.strip()
    if expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"Atributo '{key}' deve ser integer.")
        minimum = rule.get("minimum")
        maximum = rule.get("maximum")
        if isinstance(minimum, (int, float)) and value < minimum:
            raise ValueError(f"Atributo '{key}' abaixo do mínimo ({minimum}).")
        if isinstance(maximum, (int, float)) and value > maximum:
            raise ValueError(f"Atributo '{key}' acima do máximo ({maximum}).")
        return value
    if expected == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Atributo '{key}' deve ser number.")
        return value
    if expected == "boolean":
        if not isinstance(value, bool):
            raise ValueError(f"Atributo '{key}' deve ser boolean.")
        return value
    raise ValueError(f"Tipo de atributo não suportado no contrato para '{key}': {expected}.")


def validate_metadata_payload(entity_type: str, attributes: Any) -> tuple[str, dict[str, Any]]:
    """Enforce explicit entityType enum and strict per-type attribute schema from core.v1.json."""
    if not isinstance(entity_type, str) or not entity_type.strip():
        raise ValueError("entityType obrigatório.")
    norm_type = entity_type.strip().lower()
    schema = ENTITY_ATTRIBUTE_SCHEMAS.get(norm_type)
    if schema is None:
        allowed = ", ".join(sorted(ALLOWED_ENTITY_TYPES))
        raise ValueError(f"entityType inválido: '{entity_type}'. Permitidos: {allowed}.")
    if attributes is None:
        return norm_type, {}
    if not isinstance(attributes, dict):
        raise ValueError("attributes deve ser um objecto JSON.")
    assert_no_pii_attributes(attributes)
    allowed_props: dict[str, dict[str, Any]] = schema.get("properties", {})
    additional_allowed = bool(schema.get("additionalProperties", False))
    sanitized: dict[str, Any] = {}
    for raw_key, raw_value in attributes.items():
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise ValueError("Chave de atributo inválida.")
        key = raw_key.strip()
        if key not in allowed_props:
            if not additional_allowed:
                raise ValueError(
                    f"Atributo '{key}' não permitido para entityType '{norm_type}'."
                )
            sanitized[key] = raw_value
            continue
        sanitized[key] = _validate_attribute_value(key, raw_value, allowed_props[key])
    return norm_type, sanitized


def _normalize_token(value: Any) -> str:
    """Canonical ASCII-folded, whitespace-collapsed lowercase token for deterministic matching."""
    if not isinstance(value, str):
        return ""
    collapsed = " ".join(value.strip().split())
    if not collapsed:
        return ""
    lowered = collapsed.lower()
    if lowered.isascii():
        return lowered
    decomposed = unicodedata.normalize("NFD", lowered)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def _parse_iso(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _safe_parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return _parse_iso(value)
    except ValueError:
        return None


def _valid_window_bounds(
    start_dt: datetime | None,
    end_dt: datetime | None,
) -> tuple[datetime, datetime] | None:
    if start_dt is None and end_dt is None:
        return None
    lo = start_dt if start_dt is not None else end_dt
    hi = end_dt if end_dt is not None else start_dt
    if lo is None or hi is None:
        return None
    # Reject inverted windows fail-closed instead of producing false overlaps.
    if lo > hi:
        return None
    return (lo, hi)


def windows_overlap(
    start_a: str | None,
    end_a: str | None,
    start_b: str | None,
    end_b: str | None,
) -> bool:
    bounds_a = _valid_window_bounds(_safe_parse_iso(start_a), _safe_parse_iso(end_a))
    bounds_b = _valid_window_bounds(_safe_parse_iso(start_b), _safe_parse_iso(end_b))
    if bounds_a is None or bounds_b is None:
        return False
    return bounds_a[0] <= bounds_b[1] and bounds_b[0] <= bounds_a[1]


def _bounds_overlap(
    bounds_a: tuple[datetime, datetime] | None,
    bounds_b: tuple[datetime, datetime] | None,
) -> bool:
    if bounds_a is None or bounds_b is None:
        return False
    return bounds_a[0] <= bounds_b[1] and bounds_b[0] <= bounds_a[1]


def _synthetic_pair_compatible(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """Strictly prevent mixing synthetic/demo records with operational records."""
    return bool(a.get("is_synthetic", False)) == bool(b.get("is_synthetic", False))


def _normalize_attr_value(value: Any) -> Any:
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, (int, float)):
        return ("num", value)
    if isinstance(value, str):
        return ("str", _normalize_token(value))
    return ("raw", str(value))


def detect_attribute_contradictions(a: dict[str, Any], b: dict[str, Any]) -> list[str]:
    """Return sorted attribute keys where two records report conflicting non-empty values."""
    attrs_a = a.get("attributes")
    attrs_b = b.get("attributes")
    if not isinstance(attrs_a, dict) or not isinstance(attrs_b, dict):
        return []
    contradictions: list[str] = []
    for key in sorted(set(attrs_a.keys()) & set(attrs_b.keys())):
        val_a = attrs_a[key]
        val_b = attrs_b[key]
        if val_a is None or val_b is None:
            continue
        if isinstance(val_a, str) and not val_a.strip():
            continue
        if isinstance(val_b, str) and not val_b.strip():
            continue
        if _normalize_attr_value(val_a) != _normalize_attr_value(val_b):
            contradictions.append(str(key))
    return contradictions


def _is_same_source_duplicate(a: dict[str, Any], b: dict[str, Any]) -> bool:
    src_a = _normalize_token(a.get("sourceRef"))
    src_b = _normalize_token(b.get("sourceRef"))
    if not src_a or src_a != src_b:
        return False
    return (
        _normalize_token(a.get("recordKey")) == _normalize_token(b.get("recordKey"))
        and _normalize_token(a.get("entityType")) == _normalize_token(b.get("entityType"))
        and _normalize_token(a.get("entityRef")) == _normalize_token(b.get("entityRef"))
    )


def _classify_resolution_state(
    *,
    is_duplicate: bool,
    is_ambiguous: bool,
    contradictions: list[str],
) -> str:
    if contradictions:
        return "CONTESTED"
    if is_ambiguous:
        return "AMBIGUOUS"
    if is_duplicate:
        return "DUPLICATE_SOURCE"
    return "EXACT_CORROBORATED"


@dataclass(frozen=True)
class CorrelationMatch:
    sourceId: str
    targetId: str
    sourceKey: str
    targetKey: str
    score: float
    ruleVersion: str
    reasons: list[str]
    provenance: list[str] | None = None
    sourceRefs: list[str] | None = None
    resolutionState: str = "EXACT_CORROBORATED"
    contradictions: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceId": self.sourceId,
            "targetId": self.targetId,
            "sourceKey": self.sourceKey,
            "targetKey": self.targetKey,
            "score": self.score,
            "ruleVersion": self.ruleVersion,
            "reasons": self.reasons,
            "provenance": list(self.provenance or []),
            "sourceRefs": list(self.sourceRefs or []),
            "resolutionState": self.resolutionState,
            "contradictions": list(self.contradictions or []),
        }


def _prepare_attrs_norm(record: dict[str, Any]) -> dict[str, Any]:
    attrs = record.get("attributes")
    if not isinstance(attrs, dict) or not attrs:
        return {}
    out: dict[str, Any] = {}
    for key, val in attrs.items():
        if val is None:
            continue
        if isinstance(val, str) and not val.strip():
            continue
        out[str(key)] = _normalize_attr_value(val)
    return out


def _detect_contradictions_prepared(attrs_a: dict[str, Any], attrs_b: dict[str, Any]) -> list[str]:
    if not attrs_a or not attrs_b:
        return []
    if len(attrs_a) > len(attrs_b):
        attrs_a, attrs_b = attrs_b, attrs_a
    found = [key for key, val_a in attrs_a.items() if key in attrs_b and attrs_b[key] != val_a]
    if len(found) > 1:
        found.sort()
    return found


def _prepare_record(record: dict[str, Any]) -> dict[str, Any]:
    tags_raw = record.get("tags") or []
    tags_norm = frozenset(t_norm for t in tags_raw if (t_norm := _normalize_token(t)))
    source_ref = str(record.get("sourceRef", "")).strip()
    return {
        "raw": record,
        "id": str(record.get("id", "")),
        "recordKey": str(record.get("recordKey", "")),
        "recordKeyNorm": _normalize_token(record.get("recordKey")),
        "entityTypeNorm": _normalize_token(record.get("entityType")),
        "entityRef": str(record.get("entityRef", "")),
        "entityRefNorm": _normalize_token(record.get("entityRef")),
        "provenance": str(record.get("provenance", "")).strip(),
        "sourceRef": source_ref,
        "sourceRefNorm": _normalize_token(source_ref),
        "tagsNorm": tags_norm,
        "attrsNorm": _prepare_attrs_norm(record),
        "windowBounds": _valid_window_bounds(
            _safe_parse_iso(record.get("windowStart")),
            _safe_parse_iso(record.get("windowEnd")),
        ),
        "isSynthetic": bool(record.get("is_synthetic", False)),
    }


def compute_cross_links(records: list[dict[str, Any]], query: dict[str, Any]) -> dict[str, Any]:
    """Deterministic, explainable cross-link correlation (rule crosslink.v1).

    Enforces PII filtering, synthetic/operational isolation, canonical normalization,
    safe temporal bounds, duplicate-source damping, ambiguity separation, and explicit
    contradiction flagging with traceable provenance.
    """
    rule_version = query.get("ruleVersion") or DEFAULT_RULE_VERSION
    if rule_version != DEFAULT_RULE_VERSION:
        raise ValueError(f"Versão de regra não suportada: {rule_version}")

    keys = {_normalize_token(k) for k in (query.get("keys") or []) if _normalize_token(k)}
    entity_type = _normalize_token(query.get("entityType")) or None
    entity_ref = _normalize_token(query.get("entityRef")) or None
    win_start_raw = query.get("windowStart")
    win_end_raw = query.get("windowEnd")
    query_bounds = _valid_window_bounds(
        _safe_parse_iso(win_start_raw),
        _safe_parse_iso(win_end_raw),
    )
    has_query_window = bool(
        (isinstance(win_start_raw, str) and win_start_raw.strip())
        or (isinstance(win_end_raw, str) and win_end_raw.strip())
    )
    min_score = float(query.get("minScore") if query.get("minScore") is not None else 0.35)

    prepared = [_prepare_record(r) for r in records if _record_is_correlatable(r)]
    if entity_type:
        prepared = [p for p in prepared if p["entityTypeNorm"] == entity_type]
    prepared.sort(key=lambda p: p["id"])

    matches: list[CorrelationMatch] = []
    for i in range(len(prepared)):
        pa = prepared[i]
        a = pa["raw"]
        for j in range(i + 1, len(prepared)):
            pb = prepared[j]
            b = pb["raw"]
            if pa["isSynthetic"] != pb["isSynthetic"]:
                continue

            score = 0.0
            reasons: list[str] = []

            same_key = bool(pa["recordKeyNorm"]) and pa["recordKeyNorm"] == pb["recordKeyNorm"]
            same_entity = (
                bool(pa["entityRefNorm"])
                and pa["entityTypeNorm"] == pb["entityTypeNorm"]
                and pa["entityRefNorm"] == pb["entityRefNorm"]
            )

            if keys and (pa["recordKeyNorm"] in keys or pb["recordKeyNorm"] in keys):
                score += 0.25
                reasons.append("key_match_query")
            if same_key:
                score += 0.40
                reasons.append("shared_record_key")
            if same_entity:
                score += 0.45
                reasons.append("shared_entity_ref")
                if entity_ref and pa["entityRefNorm"] == entity_ref:
                    score += 0.10
                    reasons.append("entity_ref_match_query")

            shared_tags = sorted(pa["tagsNorm"] & pb["tagsNorm"])
            if shared_tags:
                tag_bonus = min(0.25, 0.10 * len(shared_tags))
                score += tag_bonus
                reasons.append(f"shared_tags:{','.join(shared_tags)}")

            if _bounds_overlap(pa["windowBounds"], pb["windowBounds"]):
                if has_query_window:
                    if (
                        query_bounds is not None
                        and _bounds_overlap(pa["windowBounds"], query_bounds)
                        and _bounds_overlap(pb["windowBounds"], query_bounds)
                    ):
                        score += 0.20
                        reasons.append("temporal_window_overlap_query")
                else:
                    score += 0.15
                    reasons.append("temporal_window_overlap")

            if not reasons:
                continue

            is_duplicate = (
                bool(pa["sourceRefNorm"])
                and pa["sourceRefNorm"] == pb["sourceRefNorm"]
                and same_key
                and same_entity
            )
            is_ambiguous = same_key and not same_entity
            contradictions = (
                _detect_contradictions_prepared(pa["attrsNorm"], pb["attrsNorm"])
                if (same_key or same_entity)
                else []
            )

            if is_duplicate:
                score -= 0.25
                reasons.append(f"duplicate_source:{pa['sourceRef']}")
            if is_ambiguous:
                score -= 0.15
                reasons.append("entity_ambiguity:divergent_entity_ref")
            if contradictions:
                score -= 0.30
                reasons.append(f"contradiction:{','.join(contradictions)}")

            resolution_state = _classify_resolution_state(
                is_duplicate=is_duplicate,
                is_ambiguous=is_ambiguous,
                contradictions=contradictions,
            )
            final_score = round(max(0.0, min(1.0, score)), 4)
            if final_score >= min_score:
                provenances = sorted({pa["provenance"], pb["provenance"]} - {""})
                source_refs = sorted({pa["sourceRef"], pb["sourceRef"]} - {""})
                matches.append(
                    CorrelationMatch(
                        sourceId=pa["id"],
                        targetId=pb["id"],
                        sourceKey=pa["recordKey"],
                        targetKey=pb["recordKey"],
                        score=final_score,
                        ruleVersion=rule_version,
                        reasons=reasons,
                        provenance=provenances,
                        sourceRefs=source_refs,
                        resolutionState=resolution_state,
                        contradictions=contradictions,
                    )
                )

    matches.sort(key=lambda m: (-m.score, m.sourceKey, m.targetKey, m.sourceId, m.targetId))
    return {
        "ruleVersion": rule_version,
        "evaluatedRecords": len(prepared),
        "matchCount": len(matches),
        "matches": [m.to_dict() for m in matches],
    }


def _record_is_correlatable(record: dict[str, Any]) -> bool:
    """Exclude archived records, disallowed entityTypes, and any record containing PII attributes."""
    if record.get("archived"):
        return False
    etype = _normalize_token(record.get("entityType"))
    if etype not in ALLOWED_ENTITY_TYPES:
        return False
    attrs = record.get("attributes")
    if attrs is not None:
        if not isinstance(attrs, dict):
            return False
        for raw_key in attrs.keys():
            if not isinstance(raw_key, str) or raw_key.strip().lower() in PII_DENIED_KEYS:
                return False
    return True


def correlate_metadata(records: list[dict[str, Any]], criteria: dict[str, Any]) -> dict[str, Any]:
    """Synchronous, deterministic, traceable metadata correlation (correlate.v1). No TaskJob, zero PII.

    Preserves exact core.v1.json CorrelationResponse/CorrelationMatch schema while adding
    canonical normalization, synthetic/operational isolation, inverted-window rejection,
    duplicate-source damping, ambiguity flagging, and explicit attribute contradiction warnings.
    """
    if not isinstance(criteria, dict):
        raise ValueError("Critérios de correlação inválidos.")
    extra_keys = set(criteria.keys()) - _CORRELATION_ALLOWED_CRITERIA
    if extra_keys:
        raise ValueError(f"Critérios não permitidos: {sorted(extra_keys)}.")

    rule_version = criteria.get("ruleVersion", CORRELATION_RULE_VERSION)
    if rule_version != CORRELATION_RULE_VERSION:
        raise ValueError(f"Versão de regra não suportada: '{rule_version}' (esperado '{CORRELATION_RULE_VERSION}').")

    max_results_raw = criteria.get("maxResults", CORRELATION_DEFAULT_MAX_RESULTS)
    if isinstance(max_results_raw, bool) or not isinstance(max_results_raw, int):
        raise ValueError("maxResults deve ser um inteiro.")
    if max_results_raw < 1 or max_results_raw > CORRELATION_MAX_RESULTS:
        raise ValueError(f"maxResults deve estar entre 1 e {CORRELATION_MAX_RESULTS}.")

    raw_keys = criteria.get("keys") or []
    if not isinstance(raw_keys, list) or len(raw_keys) > 32:
        raise ValueError("keys deve ser uma lista com no máximo 32 entradas.")
    keys: frozenset[str] = frozenset(
        _normalize_token(k) for k in raw_keys if _normalize_token(k)
    )

    entity_type_raw = criteria.get("entityType")
    entity_type: str | None = None
    if entity_type_raw is not None and str(entity_type_raw).strip():
        entity_type = _normalize_token(str(entity_type_raw))
        if entity_type not in ALLOWED_ENTITY_TYPES:
            allowed = ", ".join(sorted(ALLOWED_ENTITY_TYPES))
            raise ValueError(f"entityType inválido: '{entity_type_raw}'. Permitidos: {allowed}.")

    entity_ref_raw = criteria.get("entityRef")
    entity_ref: str | None = (
        _normalize_token(entity_ref_raw)
        if isinstance(entity_ref_raw, str) and _normalize_token(entity_ref_raw)
        else None
    )

    win_start_raw = criteria.get("windowStart")
    win_end_raw = criteria.get("windowEnd")
    win_start = str(win_start_raw).strip() if isinstance(win_start_raw, str) and win_start_raw.strip() else None
    win_end = str(win_end_raw).strip() if isinstance(win_end_raw, str) and win_end_raw.strip() else None
    parsed_start = _parse_iso(win_start)
    parsed_end = _parse_iso(win_end)
    if parsed_start and parsed_end and parsed_start > parsed_end:
        raise ValueError("Janela temporal inválida: windowStart posterior a windowEnd.")
    query_bounds = _valid_window_bounds(parsed_start, parsed_end)

    if not keys and not entity_type and not entity_ref and not win_start and not win_end:
        raise ValueError("Informe pelo menos um critério explícito (keys, entityType, entityRef ou janela temporal).")

    # Filter and pre-parse eligible records once (O(n) instead of redundant O(n^2) parsing).
    prepared = [_prepare_record(r) for r in records if _record_is_correlatable(r)]
    if entity_type:
        prepared = [p for p in prepared if p["entityTypeNorm"] == entity_type]
    if query_bounds is not None:
        prepared = [p for p in prepared if _bounds_overlap(p["windowBounds"], query_bounds)]

    prepared.sort(key=lambda p: p["id"])
    candidates = prepared[:CORRELATION_MAX_SOURCE_RECORDS]

    matches: list[dict[str, Any]] = []
    for i in range(len(candidates)):
        pa = candidates[i]
        for j in range(i + 1, len(candidates)):
            pb = candidates[j]
            if pa["isSynthetic"] != pb["isSynthetic"]:
                continue

            key_a = pa["recordKeyNorm"]
            key_b = pb["recordKeyNorm"]
            type_a = pa["entityTypeNorm"]
            type_b = pb["entityTypeNorm"]
            ref_a = pa["entityRefNorm"]
            ref_b = pb["entityRefNorm"]

            if keys and key_a not in keys and key_b not in keys:
                continue
            if entity_ref and (ref_a != entity_ref or ref_b != entity_ref):
                continue

            prov_a = pa["provenance"]
            prov_b = pb["provenance"]
            if prov_a and prov_b:
                provenances = [prov_a] if prov_a == prov_b else ([prov_a, prov_b] if prov_a < prov_b else [prov_b, prov_a])
            elif prov_a:
                provenances = [prov_a]
            elif prov_b:
                provenances = [prov_b]
            else:
                provenances = []
            same_key = bool(key_a) and key_a == key_b
            same_entity = bool(ref_a) and type_a == type_b and ref_a == ref_b
            src_ref_a = pa["sourceRefNorm"]
            is_duplicate = bool(src_ref_a) and src_ref_a == pb["sourceRefNorm"] and same_key and same_entity
            is_ambiguous = same_key and not same_entity
            contradictions = (
                _detect_contradictions_prepared(pa["attrsNorm"], pb["attrsNorm"])
                if (same_key or same_entity)
                else []
            )
            overlap = _bounds_overlap(pa["windowBounds"], pb["windowBounds"])
            if not same_key and not same_entity and not overlap:
                continue

            src_ids = [pa["id"], pb["id"]]
            suffix = ""
            penalty = 0.0
            if is_duplicate or is_ambiguous or contradictions:
                suffix_parts: list[str] = []
                if is_duplicate:
                    suffix_parts.append(f"[duplicado_mesma_fonte: {pa['sourceRef']}]")
                    penalty += 0.25
                if is_ambiguous:
                    suffix_parts.append(f"[ambiguidade: entidades divergentes {pa['entityRef']} vs {pb['entityRef']}]")
                    penalty += 0.15
                if contradictions:
                    suffix_parts.append(f"[CONTRADIÇÃO: {','.join(contradictions)}]")
                    penalty += 0.30
                suffix = f" {' '.join(suffix_parts)}"

            if same_key:
                matches.append(
                    {
                        "rule_id": "CORR-KEY-01",
                        "rule_version": rule_version,
                        "source_ids": src_ids,
                        "provenance": provenances,
                        "reason": f"Chave partilhada exata: {pa['recordKey']}.{suffix}",
                        "score": round(max(0.05, 0.9 - penalty), 4),
                    }
                )

            if same_entity:
                matches.append(
                    {
                        "rule_id": "CORR-ENTITY-01",
                        "rule_version": rule_version,
                        "source_ids": src_ids,
                        "provenance": provenances,
                        "reason": f"Mesmo entityType ({type_a}) e entityRef ({pa['entityRef']}).{suffix}",
                        "score": round(max(0.05, 0.85 - penalty), 4),
                    }
                )

            if overlap:
                if win_start or win_end:
                    reason = f"Sobreposição temporal dentro da janela solicitada ({win_start or '*'}..{win_end or '*'})."
                else:
                    reason = f"Sobreposição temporal entre registos filtrados ({type_a})."
                matches.append(
                    {
                        "rule_id": "CORR-WINDOW-01",
                        "rule_version": rule_version,
                        "source_ids": src_ids,
                        "provenance": provenances,
                        "reason": reason,
                        "score": round(max(0.05, 0.6 - (0.20 if is_duplicate else 0.0)), 4),
                    }
                )

    matches.sort(key=lambda m: (-m["score"], m["rule_id"], m["source_ids"][0], m["source_ids"][1]))
    total_matches = len(matches)
    return {
        "rule_version": rule_version,
        "evaluated_records": len(candidates),
        "total_matches": total_matches,
        "truncated": total_matches > max_results_raw,
        "matches": matches[:max_results_raw],
    }
