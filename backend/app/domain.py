from __future__ import annotations

import json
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


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def windows_overlap(
    start_a: str | None,
    end_a: str | None,
    start_b: str | None,
    end_b: str | None,
) -> bool:
    sa, ea, sb, eb = _parse_iso(start_a), _parse_iso(end_a), _parse_iso(start_b), _parse_iso(end_b)
    if sa is None and ea is None:
        return False
    if sb is None and eb is None:
        return False
    lo_a = sa or ea
    hi_a = ea or sa
    lo_b = sb or eb
    hi_b = eb or sb
    assert lo_a and hi_a and lo_b and hi_b
    return lo_a <= hi_b and lo_b <= hi_a


@dataclass(frozen=True)
class CorrelationMatch:
    sourceId: str
    targetId: str
    sourceKey: str
    targetKey: str
    score: float
    ruleVersion: str
    reasons: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "sourceId": self.sourceId,
            "targetId": self.targetId,
            "sourceKey": self.sourceKey,
            "targetKey": self.targetKey,
            "score": self.score,
            "ruleVersion": self.ruleVersion,
            "reasons": self.reasons,
        }


def compute_cross_links(records: list[dict[str, Any]], query: dict[str, Any]) -> dict[str, Any]:
    """Deterministic, explainable cross-link correlation (rule crosslink.v1). No PII/tracking."""
    rule_version = query.get("ruleVersion") or DEFAULT_RULE_VERSION
    if rule_version != DEFAULT_RULE_VERSION:
        raise ValueError(f"Versão de regra não suportada: {rule_version}")

    keys = {k.strip().lower() for k in (query.get("keys") or []) if isinstance(k, str) and k.strip()}
    entity_type = (query.get("entityType") or "").strip().lower() or None
    entity_ref = (query.get("entityRef") or "").strip().lower() or None
    win_start = query.get("windowStart")
    win_end = query.get("windowEnd")
    min_score = float(query.get("minScore") if query.get("minScore") is not None else 0.35)

    active = [r for r in records if not r.get("archived")]
    if entity_type:
        active = [r for r in active if r["entityType"].lower() == entity_type]

    matches: list[CorrelationMatch] = []
    for i in range(len(active)):
        for j in range(i + 1, len(active)):
            a, b = active[i], active[j]
            score = 0.0
            reasons: list[str] = []

            if keys and (a["recordKey"].lower() in keys or b["recordKey"].lower() in keys):
                score += 0.25
                reasons.append("key_match_query")
            if a["recordKey"].lower() == b["recordKey"].lower():
                score += 0.40
                reasons.append("shared_record_key")
            if a["entityType"].lower() == b["entityType"].lower() and a["entityRef"].lower() == b["entityRef"].lower():
                score += 0.45
                reasons.append("shared_entity_ref")
                if entity_ref and a["entityRef"].lower() == entity_ref:
                    score += 0.10
                    reasons.append("entity_ref_match_query")

            shared_tags = sorted(set(t.lower() for t in a.get("tags", [])) & set(t.lower() for t in b.get("tags", [])))
            if shared_tags:
                tag_bonus = min(0.25, 0.10 * len(shared_tags))
                score += tag_bonus
                reasons.append(f"shared_tags:{','.join(shared_tags)}")

            if windows_overlap(a.get("windowStart"), a.get("windowEnd"), b.get("windowStart"), b.get("windowEnd")):
                if win_start or win_end:
                    if windows_overlap(a.get("windowStart"), a.get("windowEnd"), win_start, win_end) and windows_overlap(
                        b.get("windowStart"), b.get("windowEnd"), win_start, win_end
                    ):
                        score += 0.20
                        reasons.append("temporal_window_overlap_query")
                else:
                    score += 0.15
                    reasons.append("temporal_window_overlap")

            final_score = round(min(1.0, score), 4)
            if final_score >= min_score and reasons:
                matches.append(
                    CorrelationMatch(
                        sourceId=a["id"],
                        targetId=b["id"],
                        sourceKey=a["recordKey"],
                        targetKey=b["recordKey"],
                        score=final_score,
                        ruleVersion=rule_version,
                        reasons=reasons,
                    )
                )

    matches.sort(key=lambda m: (-m.score, m.sourceKey, m.targetKey))
    return {
        "ruleVersion": rule_version,
        "evaluatedRecords": len(active),
        "matchCount": len(matches),
        "matches": [m.to_dict() for m in matches],
    }


def _record_is_correlatable(record: dict[str, Any]) -> bool:
    """Exclude archived records, disallowed entityTypes, and any record containing PII attributes."""
    if record.get("archived"):
        return False
    etype = record.get("entityType")
    if not isinstance(etype, str) or etype.strip().lower() not in ALLOWED_ENTITY_TYPES:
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
    """Synchronous, deterministic, traceable metadata correlation (correlate.v1). No TaskJob, zero PII."""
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
        k.strip().lower() for k in raw_keys if isinstance(k, str) and k.strip()
    )

    entity_type_raw = criteria.get("entityType")
    entity_type: str | None = None
    if entity_type_raw is not None and str(entity_type_raw).strip():
        entity_type = str(entity_type_raw).strip().lower()
        if entity_type not in ALLOWED_ENTITY_TYPES:
            allowed = ", ".join(sorted(ALLOWED_ENTITY_TYPES))
            raise ValueError(f"entityType inválido: '{entity_type_raw}'. Permitidos: {allowed}.")

    entity_ref_raw = criteria.get("entityRef")
    entity_ref: str | None = (
        str(entity_ref_raw).strip().lower() if isinstance(entity_ref_raw, str) and entity_ref_raw.strip() else None
    )

    win_start_raw = criteria.get("windowStart")
    win_end_raw = criteria.get("windowEnd")
    win_start = str(win_start_raw).strip() if isinstance(win_start_raw, str) and win_start_raw.strip() else None
    win_end = str(win_end_raw).strip() if isinstance(win_end_raw, str) and win_end_raw.strip() else None
    parsed_start = _parse_iso(win_start)
    parsed_end = _parse_iso(win_end)
    if parsed_start and parsed_end and parsed_start > parsed_end:
        raise ValueError("Janela temporal inválida: windowStart posterior a windowEnd.")

    if not keys and not entity_type and not entity_ref and not win_start and not win_end:
        raise ValueError("Informe pelo menos um critério explícito (keys, entityType, entityRef ou janela temporal).")

    # Filter eligible records deterministically (exclude archived, unknown types, and PII)
    eligible = [r for r in records if _record_is_correlatable(r)]
    if entity_type:
        eligible = [r for r in eligible if r["entityType"].strip().lower() == entity_type]
    if win_start or win_end:
        eligible = [
            r for r in eligible if windows_overlap(r.get("windowStart"), r.get("windowEnd"), win_start, win_end)
        ]

    # Stable deterministic ordering and explicit source cap
    eligible.sort(key=lambda r: str(r.get("id", "")))
    candidates = eligible[:CORRELATION_MAX_SOURCE_RECORDS]

    matches: list[dict[str, Any]] = []
    for i in range(len(candidates)):
        for j in range(i + 1, len(candidates)):
            a, b = candidates[i], candidates[j]
            key_a = str(a["recordKey"]).strip().lower()
            key_b = str(b["recordKey"]).strip().lower()
            type_a = str(a["entityType"]).strip().lower()
            type_b = str(b["entityType"]).strip().lower()
            ref_a = str(a["entityRef"]).strip().lower()
            ref_b = str(b["entityRef"]).strip().lower()

            if keys and key_a not in keys and key_b not in keys:
                continue
            if entity_ref and (ref_a != entity_ref or ref_b != entity_ref):
                continue

            src_ids = sorted([str(a["id"]), str(b["id"])])
            provenances = sorted({str(a.get("provenance", "")).strip(), str(b.get("provenance", "")).strip()} - {""})

            if key_a == key_b:
                matches.append(
                    {
                        "rule_id": "CORR-KEY-01",
                        "rule_version": rule_version,
                        "source_ids": src_ids,
                        "provenance": provenances,
                        "reason": f"Chave partilhada exata: {a['recordKey']}.",
                        "score": 0.9,
                    }
                )

            if type_a == type_b and ref_a == ref_b:
                matches.append(
                    {
                        "rule_id": "CORR-ENTITY-01",
                        "rule_version": rule_version,
                        "source_ids": src_ids,
                        "provenance": provenances,
                        "reason": f"Mesmo entityType ({type_a}) e entityRef ({a['entityRef']}).",
                        "score": 0.85,
                    }
                )

            if windows_overlap(a.get("windowStart"), a.get("windowEnd"), b.get("windowStart"), b.get("windowEnd")):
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
                        "score": 0.6,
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
