"""Pure domain validators and cross-module projection for Ontology Layer v1 (TD-13).

Architecture rules:
- Zero database, SQLAlchemy, FastAPI, HSM, or network imports.
- Reuses schemas/contracts/core.v1.json as single base authority for entityType and piiDeniedKeys.
- Preserves provenance, origin mode (ORIGINAL/SYNTHETIC/SIMULATED), and classification across modules.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[3]
CORE_CONTRACT_PATH = ROOT / "schemas" / "contracts" / "core.v1.json"
ONTOLOGY_CONTRACT_PATH = ROOT / "schemas" / "contracts" / "ontology.v1.json"

CLASSIFICATION_RANK: dict[str, int] = {
    "PUBLICO": 1,
    "RESERVADO": 2,
    "SECRETO": 3,
    "MUITO_SECRETO": 4,
}
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class OntologyValidationError(ValueError):
    """Raised when an ontology contract, entity, or relation violates semantic invariants."""


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_ontology_contract() -> dict[str, Any]:
    core = _load_json(CORE_CONTRACT_PATH)
    ontology = _load_json(ONTOLOGY_CONTRACT_PATH)
    verify_core_contract_parity(core, ontology)
    return ontology


def verify_core_contract_parity(
    core_contract: Mapping[str, Any],
    ontology_contract: Mapping[str, Any],
) -> None:
    """Assert exact alignment between ontology.v1.json and core.v1.json (no silent drift)."""
    core_meta = core_contract.get("x-sinse-meta")
    ont_meta = ontology_contract.get("x-sinse-ontology-meta")
    if not isinstance(core_meta, dict) or not isinstance(ont_meta, dict):
        raise OntologyValidationError("Metadados de contrato core/ontology em falta.")

    if ont_meta.get("coreContractVersion") != core_meta.get("contractVersion"):
        raise OntologyValidationError(
            "ontology.v1.json diverge da contractVersion de core.v1.json."
        )

    core_types = list(
        core_contract.get("$defs", {})
        .get("MetadataRecord", {})
        .get("properties", {})
        .get("entityType", {})
        .get("enum", [])
    )
    ont_types = list(ont_meta.get("entityTypes", []))
    if not core_types or core_types != ont_types:
        raise OntologyValidationError(
            f"ontology.v1.json diverge do enum entityType de core.v1.json: {ont_types} != {core_types}."
        )

    denied_keys = {str(k).lower() for k in core_meta.get("piiDeniedKeys", [])}
    for def_name in ("OntologyEntity", "OntologyRelation", "OntologyProvenance"):
        props = ontology_contract.get("$defs", {}).get(def_name, {}).get("properties", {})
        leaked = denied_keys & {str(k).lower() for k in props.keys()}
        if leaked:
            raise OntologyValidationError(
                f"{def_name} declara chaves PII proibidas por core.v1.json: {sorted(leaked)}."
            )


def _parse_iso_utc(raw: Any, field: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise OntologyValidationError(f"Campo temporal obrigatório inválido: '{field}'.")
    candidate = raw.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise OntologyValidationError(f"Timestamp ISO-8601 inválido em '{field}': '{raw}'.") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_provenance(prov: Any, origin_modes: set[str]) -> None:
    if not isinstance(prov, Mapping):
        raise OntologyValidationError("'provenance' deve ser um objecto.")
    allowed_keys = {"sourceSystem", "sourceRef", "origin", "recordedAt", "checksumSha256"}
    extra = set(prov.keys()) - allowed_keys
    if extra:
        raise OntologyValidationError(f"Campos desconhecidos em 'provenance': {sorted(extra)}.")
    for req in ("sourceSystem", "sourceRef", "origin", "recordedAt"):
        val = prov.get(req)
        if not isinstance(val, str) or len(val.strip()) < 2:
            raise OntologyValidationError(f"Campo obrigatório 'provenance.{req}' inválido.")
    if prov["origin"] not in origin_modes:
        raise OntologyValidationError(f"Modo de origem inválido: '{prov['origin']}'.")
    _parse_iso_utc(prov["recordedAt"], "provenance.recordedAt")
    checksum = prov.get("checksumSha256")
    if checksum is not None and (not isinstance(checksum, str) or not _SHA256_RE.fullmatch(checksum)):
        raise OntologyValidationError("'provenance.checksumSha256' deve ser SHA-256 hex (64 caracteres).")


def _validate_validity_window(valid_from: Any, valid_to: Any) -> None:
    dt_from = _parse_iso_utc(valid_from, "validFrom")
    if valid_to is not None:
        dt_to = _parse_iso_utc(valid_to, "validTo")
        if dt_to < dt_from:
            raise OntologyValidationError("'validTo' não pode ser anterior a 'validFrom'.")


def validate_ontology_entity(
    entity: Mapping[str, Any],
    *,
    ontology_contract: Mapping[str, Any] | None = None,
    core_contract: Mapping[str, Any] | None = None,
) -> None:
    """Validate an OntologyEntity strictly against ontology.v1.json and core.v1.json rules."""
    core = core_contract if core_contract is not None else _load_json(CORE_CONTRACT_PATH)
    ont = ontology_contract if ontology_contract is not None else _load_json(ONTOLOGY_CONTRACT_PATH)
    verify_core_contract_parity(core, ont)
    meta = ont["x-sinse-ontology-meta"]
    denied_keys = {str(k).lower() for k in core["x-sinse-meta"]["piiDeniedKeys"]}

    allowed_keys = {
        "ontologyId",
        "entityType",
        "entityRef",
        "label",
        "classification",
        "validityState",
        "validFrom",
        "validTo",
        "provenance",
        "modules",
        "tags",
        "attributes",
    }
    required_keys = allowed_keys - {"validTo", "tags"}
    missing = sorted(required_keys - set(entity.keys()))
    if missing:
        raise OntologyValidationError(f"Campos obrigatórios em falta na entidade: {missing}.")
    extra = sorted(set(entity.keys()) - allowed_keys)
    if extra:
        raise OntologyValidationError(f"Campos não permitidos na entidade: {extra}.")

    if entity["entityType"] not in meta["entityTypes"]:
        raise OntologyValidationError(f"entityType inválido: '{entity['entityType']}'.")
    if entity["classification"] not in CLASSIFICATION_RANK:
        raise OntologyValidationError(f"Classificação inválida: '{entity['classification']}'.")
    if entity["validityState"] not in meta["validityStates"]:
        raise OntologyValidationError(f"validityState inválido: '{entity['validityState']}'.")
    _validate_validity_window(entity["validFrom"], entity.get("validTo"))
    _validate_provenance(entity["provenance"], set(meta["originModes"]))

    modules = entity["modules"]
    if not isinstance(modules, list) or not modules:
        raise OntologyValidationError("'modules' deve ser lista não vazia.")
    allowed_modules = set(meta["allowedModules"])
    if any(m not in allowed_modules for m in modules):
        raise OntologyValidationError(f"Módulos inválidos em 'modules': {modules}.")
    if len(set(modules)) != len(modules):
        raise OntologyValidationError("'modules' contém entradas duplicadas.")

    attrs = entity["attributes"]
    if not isinstance(attrs, Mapping):
        raise OntologyValidationError("'attributes' deve ser objecto.")
    attr_schema = core["x-sinse-meta"]["entityAttributeSchemas"][entity["entityType"]]
    allowed_attr_keys = set(attr_schema["properties"].keys())
    for key, val in attrs.items():
        if str(key).lower() in denied_keys:
            raise OntologyValidationError(f"Chave PII proibida nos atributos: '{key}'.")
        if key not in allowed_attr_keys:
            raise OntologyValidationError(
                f"Atributo '{key}' não permitido para entityType '{entity['entityType']}'."
            )
        if not (val is None or isinstance(val, (str, int, float, bool))):
            raise OntologyValidationError(f"Atributo '{key}' tem tipo não primitivo.")


def validate_ontology_relation(
    relation: Mapping[str, Any],
    *,
    entities_by_id: Mapping[str, Mapping[str, Any]] | None = None,
    ontology_contract: Mapping[str, Any] | None = None,
    core_contract: Mapping[str, Any] | None = None,
) -> None:
    """Validate an OntologyRelation including high-water-mark classification protection."""
    core = core_contract if core_contract is not None else _load_json(CORE_CONTRACT_PATH)
    ont = ontology_contract if ontology_contract is not None else _load_json(ONTOLOGY_CONTRACT_PATH)
    verify_core_contract_parity(core, ont)
    meta = ont["x-sinse-ontology-meta"]

    allowed_keys = {
        "relationId",
        "relationType",
        "sourceEntityId",
        "targetEntityId",
        "classification",
        "validityState",
        "validFrom",
        "validTo",
        "confidence",
        "provenance",
        "reason",
    }
    required_keys = {
        "relationId",
        "relationType",
        "sourceEntityId",
        "targetEntityId",
        "classification",
        "validityState",
        "validFrom",
        "provenance",
    }
    missing = sorted(required_keys - set(relation.keys()))
    if missing:
        raise OntologyValidationError(f"Campos obrigatórios em falta na relação: {missing}.")
    extra = sorted(set(relation.keys()) - allowed_keys)
    if extra:
        raise OntologyValidationError(f"Campos não permitidos na relação: {extra}.")

    if relation["relationType"] not in meta["relationTypes"]:
        raise OntologyValidationError(f"relationType inválido: '{relation['relationType']}'.")
    if relation["classification"] not in CLASSIFICATION_RANK:
        raise OntologyValidationError(f"Classificação inválida: '{relation['classification']}'.")
    if relation["validityState"] not in meta["validityStates"]:
        raise OntologyValidationError(f"validityState inválido: '{relation['validityState']}'.")
    if relation["sourceEntityId"] == relation["targetEntityId"]:
        raise OntologyValidationError("Auto-relação semântica não permitida (sourceEntityId == targetEntityId).")
    confidence = relation.get("confidence")
    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            raise OntologyValidationError("'confidence' deve ser numérico.")
        if confidence != confidence or not (0.0 <= float(confidence) <= 1.0):
            raise OntologyValidationError("'confidence' deve estar entre 0 e 1.")

    _validate_validity_window(relation["validFrom"], relation.get("validTo"))
    _validate_provenance(relation["provenance"], set(meta["originModes"]))

    # High-water-mark rule: relation cannot have lower classification than either endpoint
    if entities_by_id is not None:
        rel_rank = CLASSIFICATION_RANK[relation["classification"]]
        for endpoint_field in ("sourceEntityId", "targetEntityId"):
            eid = relation[endpoint_field]
            endpoint = entities_by_id.get(eid)
            if endpoint is None:
                raise OntologyValidationError(f"Endpoint inexistente na relação: '{eid}'.")
            ep_rank = CLASSIFICATION_RANK[endpoint["classification"]]
            if rel_rank < ep_rank:
                raise OntologyValidationError(
                    f"Rebaixamento de classificação proibido na relação '{relation['relationId']}': "
                    f"{relation['classification']} < {endpoint['classification']} ({eid})."
                )


def can_disclose_ontology_object(
    obj: Mapping[str, Any],
    *,
    actor_clearance: str,
    allow_synthetic: bool = False,
) -> bool:
    """Fail-closed disclosure check preserving classification rank and synthetic separation."""
    actor_rank = CLASSIFICATION_RANK.get(actor_clearance)
    obj_rank = CLASSIFICATION_RANK.get(str(obj.get("classification") or ""))
    if actor_rank is None or obj_rank is None:
        return False
    if actor_rank < obj_rank:
        return False
    if obj.get("validityState") == "REVOKED":
        return False
    prov = obj.get("provenance")
    if not isinstance(prov, Mapping):
        return False
    if not allow_synthetic and prov.get("origin") in {"SYNTHETIC", "SIMULATED"}:
        return False
    return True


def project_metadata_record_to_ontology(
    record: Mapping[str, Any],
    *,
    classification: str = "PUBLICO",
    origin: str = "ORIGINAL",
    modules: Sequence[str] = ("search", "dossiers", "graph"),
    validity_state: str = "CURRENT",
    checksum_sha256: str | None = None,
) -> dict[str, Any]:
    """Project a core.v1.json MetadataRecord into a validated OntologyEntity without losing provenance."""
    entity_type = str(record.get("entityType") or "")
    entity_ref = str(record.get("entityRef") or "")
    record_key = str(record.get("recordKey") or "")
    projected: dict[str, Any] = {
        "ontologyId": f"ont:{entity_type}:{entity_ref}",
        "entityType": entity_type,
        "entityRef": entity_ref,
        "label": record_key or entity_ref,
        "classification": classification,
        "validityState": validity_state,
        "validFrom": str(record.get("windowStart") or record.get("createdAt") or ""),
        "validTo": record.get("windowEnd"),
        "provenance": {
            "sourceSystem": str(record.get("provenance") or ""),
            "sourceRef": str(record.get("sourceRef") or ""),
            "origin": origin,
            "recordedAt": str(record.get("updatedAt") or record.get("createdAt") or ""),
            "checksumSha256": checksum_sha256,
        },
        "modules": list(modules),
        "tags": list(record.get("tags") or []),
        "attributes": dict(record.get("attributes") or {}),
    }
    validate_ontology_entity(projected)
    return projected
