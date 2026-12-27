"""Deterministic Angola synthetic documents adapter (stdlib-only).

Reuses fixtures/seed_angola_demo.json without importing domain.py or any DB/HTTP SDK.
Used exclusively when metadata_records is empty or unavailable so /api/search and
/api/documents always return auditable, explicitly tagged DADOS FICTÍCIOS results.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Final, Mapping

SYNTHETIC_DATA_BADGE: Final[str] = "DADOS FICTÍCIOS"
DOCUMENT_ORIGIN_PERSISTED: Final[str] = "metadata-persisted"
DOCUMENT_ORIGIN_DEMO: Final[str] = "demo-synthetic"
DOCUMENT_ORIGIN_UNAVAILABLE: Final[str] = "unavailable"
OBJECT_STORAGE_STATUS: Final[str] = "S3/MinIO pendente / indisponível (sem ligação verificada)"
STORAGE_UNAVAILABLE_CODE: Final[str] = "STORAGE_UNAVAILABLE"
STORAGE_UNAVAILABLE_MESSAGE: Final[str] = "Fonte documental indisponível neste ambiente."


def is_synthetic_demo_documents_enabled(
    app_env: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Explicit opt-in only, and ALWAYS disabled in production."""
    source_env = os.environ if env is None else env
    resolved_env = (app_env if app_env is not None else source_env.get("APP_ENV", "")).strip().lower()
    node_env = source_env.get("NODE_ENV", "").strip().lower()
    if resolved_env == "production" or node_env == "production":
        return False
    raw_flag = source_env.get("SINSE_DEMO_DOCUMENTS", "").strip().lower()
    return raw_flag in {"true", "1"}


def build_storage_unavailable_payload(message: str | None = None) -> dict[str, Any]:
    return {
        "error": message or STORAGE_UNAVAILABLE_MESSAGE,
        "code": STORAGE_UNAVAILABLE_CODE,
        "sourceConnected": False,
        "isSynthetic": False,
        "origin": DOCUMENT_ORIGIN_UNAVAILABLE,
        "objectStorageStatus": OBJECT_STORAGE_STATUS,
    }

_FALLBACK_SEED_RECORDS: Final[tuple[dict[str, Any], ...]] = (
    {
        "recordKey": "DEMO-DOC-UNICO-01",
        "entityType": "documento",
        "entityRef": "REF-LEGAL-DEMO-01",
        "provenance": "FONTE-DEMO-ARQUIVO",
        "sourceRef": "DEMO-DOC-2026-001",
        "windowStart": None,
        "windowEnd": None,
        "tags": ["demo", "sintetico", "normativo"],
        "attributes": {"tipoDocumental": "despacho_tecnico", "referenciaLegal": "DP-114-19-DEMO-01"},
    },
    {
        "recordKey": "DEMO-KEY-CORR-01",
        "entityType": "processo",
        "entityRef": "ENT-MIN-DEMO-01",
        "provenance": "FONTE-DEMO-RT",
        "sourceRef": "DEMO-RT-2026-001",
        "windowStart": "2026-12-28T08:00:00Z",
        "windowEnd": "2026-12-28T12:00:00Z",
        "tags": ["demo", "sintetico", "coordenacao"],
        "attributes": {"canal": "interno", "prioridade": 3, "estado": "em_analise"},
    },
    {
        "recordKey": "DEMO-INFRA-K01",
        "entityType": "infraestrutura",
        "entityRef": "NO-DEMO-REDE-01",
        "provenance": "FONTE-DEMO-TECNICA",
        "sourceRef": "DEMO-INF-2026-001",
        "windowStart": "2026-12-28T09:00:00Z",
        "windowEnd": "2026-12-28T13:00:00Z",
        "tags": ["demo", "sintetico", "energia"],
        "attributes": {"setor": "energia", "criticidade": 4, "estado": "operacional"},
    },
    {
        "recordKey": "DEMO-EVT-ISO-01",
        "entityType": "evento",
        "entityRef": "EVT-DEMO-NORTE-01",
        "provenance": "FONTE-DEMO-REGISTO",
        "sourceRef": "DEMO-EVT-2026-001",
        "windowStart": "2026-12-20T07:00:00Z",
        "windowEnd": "2026-12-20T08:00:00Z",
        "tags": ["demo", "sintetico", "isolado"],
        "attributes": {"categoria": "verificacao_rotina", "severidade": 1, "estado": "encerrado"},
    },
)


def _seed_path() -> Path:
    return Path(__file__).resolve().parents[2] / "fixtures" / "seed_angola_demo.json"


def _synthetic_title(rec: dict[str, Any]) -> str:
    entity_type = str(rec.get("entityType") or "")
    if entity_type == "documento":
        label = "Documento Técnico"
    elif entity_type == "processo":
        label = "Processo Institucional"
    elif entity_type == "infraestrutura":
        label = "Nota de Infraestrutura"
    else:
        label = "Registo de Evento"
    return f"{label} — {rec.get('sourceRef', rec.get('recordKey', 'DEMO'))}"


def _synthetic_content(rec: dict[str, Any]) -> str:
    attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}
    attr_lines = "\n".join(f"- {k}: {v if v is not None else '—'}" for k, v in attrs.items()) or "- (sem atributos adicionais)"
    w_start = rec.get("windowStart")
    w_end = rec.get("windowEnd")
    window_line = f"{w_start or '—'} até {w_end or '—'}" if (w_start or w_end) else "Sem janela temporal definida"
    tags = rec.get("tags") if isinstance(rec.get("tags"), list) else []
    return "\n".join(
        [
            f"[{SYNTHETIC_DATA_BADGE} — REGISTO SINTÉTICO NÃO SENSÍVEL]",
            "Referência Legal: Decreto Presidencial n.º 114/19 (Ambiente de Demonstração Angola)",
            "",
            f"Chave de Registo: {rec.get('recordKey', '')}",
            f"Referência de Origem: {rec.get('sourceRef', '')}",
            f"Tipo de Entidade: {rec.get('entityType', '')}",
            f"Referência de Entidade: {rec.get('entityRef', '')}",
            f"Proveniência: {rec.get('provenance', '')}",
            f"Janela Temporal: {window_line}",
            f"Etiquetas: {', '.join(str(t) for t in tags) or 'nenhuma'}",
            "",
            "Atributos Estruturados:",
            attr_lines,
            "",
            "Nota de Auditoria:",
            "Este documento provém do conjunto determinístico fixtures/seed_angola_demo.json e destina-se exclusivamente a validação funcional sem dados pessoais (PII) nem informação classificada.",
        ]
    )


def load_synthetic_demo_documents() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = [dict(r) for r in _FALLBACK_SEED_RECORDS]
    path = _seed_path()
    try:
        if path.exists():
            payload = json.loads(path.read_text(encoding="utf-8"))
            raw_records = payload.get("records") if isinstance(payload, dict) else None
            if isinstance(raw_records, list) and raw_records:
                records = [r for r in raw_records if isinstance(r, dict)]
    except Exception:
        pass

    docs: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        entity_type = str(rec.get("entityType") or "documento")
        scope = "events" if entity_type == "evento" else "documents"
        source_ref = str(rec.get("sourceRef") or rec.get("recordKey") or f"DEMO-{idx + 1}")
        slug = re.sub(r"[^a-z0-9-]+", "-", source_ref.lower()).strip("-")
        tags = [str(t) for t in rec.get("tags", [])] if isinstance(rec.get("tags"), list) else []
        updated_at = str(rec.get("windowEnd") or rec.get("windowStart") or "2026-12-28T08:00:00Z")
        docs.append(
            {
                "id": f"demo-doc-{slug}-{idx + 1}",
                "title": _synthetic_title(rec),
                "scope": scope,
                "entityType": entity_type,
                "entityRef": str(rec.get("entityRef") or ""),
                "provenance": str(rec.get("provenance") or ""),
                "sourceRef": source_ref,
                "updatedAt": updated_at,
                "tags": tags,
                "excerpt": f"{rec.get('provenance', '')} · {rec.get('entityRef', '')} ({entity_type}) · [{', '.join(tags) or 'demo'}]",
                "content": _synthetic_content(rec),
                "isSynthetic": True,
                "sourceBadge": SYNTHETIC_DATA_BADGE,
                "classification": "PUBLICO",
            }
        )
    return docs


def map_metadata_to_document(rec: dict[str, Any]) -> dict[str, Any]:
    entity_type = str(rec.get("entityType") or "documento")
    scope = "events" if entity_type == "evento" else "documents"
    attrs = rec.get("attributes") if isinstance(rec.get("attributes"), dict) else {}
    attr_lines = "\n".join(f"- {k}: {v if v is not None else '—'}" for k, v in attrs.items()) or "- (sem atributos)"
    tags = [str(t) for t in rec.get("tags", [])] if isinstance(rec.get("tags"), list) else []
    version = rec.get("version", 1)
    updated_at = str(rec.get("updatedAt") or rec.get("createdAt") or "")
    return {
        "id": str(rec.get("id") or ""),
        "title": f"{rec.get('recordKey', '')} — {rec.get('sourceRef', '')}",
        "scope": scope,
        "entityType": entity_type,
        "entityRef": str(rec.get("entityRef") or ""),
        "provenance": str(rec.get("provenance") or ""),
        "sourceRef": str(rec.get("sourceRef") or ""),
        "updatedAt": updated_at,
        "tags": tags,
        "excerpt": f"{rec.get('provenance', '')} · {rec.get('entityRef', '')} ({entity_type}) · v{version}",
        "content": "\n".join(
            [
                f"Chave de Registo: {rec.get('recordKey', '')} (v{version})",
                f"Referência de Origem: {rec.get('sourceRef', '')}",
                f"Tipo de Entidade: {entity_type}",
                f"Referência de Entidade: {rec.get('entityRef', '')}",
                f"Proveniência: {rec.get('provenance', '')}",
                f"Actualizado em: {updated_at}",
                f"Etiquetas: {', '.join(tags) or 'nenhuma'}",
                "",
                "Atributos:",
                attr_lines,
            ]
        ),
        "isSynthetic": False,
        "sourceBadge": None,
        "classification": "PUBLICO",
    }


def matches_document_query(doc: dict[str, Any], query: str, scope: str) -> bool:
    if scope == "documents" and doc.get("scope") != "documents":
        return False
    if scope == "events" and doc.get("scope") != "events":
        return False
    term = query.strip().lower()
    if not term:
        return True
    haystack = " ".join(
        [
            str(doc.get("title") or ""),
            str(doc.get("entityType") or ""),
            str(doc.get("entityRef") or ""),
            str(doc.get("provenance") or ""),
            str(doc.get("sourceRef") or ""),
            str(doc.get("excerpt") or ""),
            " ".join(str(t) for t in doc.get("tags", [])),
        ]
    ).lower()
    return term in haystack


def is_eligible_for_operational_search(
    doc: dict[str, Any],
    *,
    allow_synthetic_source: bool = False,
) -> bool:
    """Backend guard keeping SYNTHETIC, FAILED, and DEMO records out of operational search."""
    if not allow_synthetic_source:
        origin = str(doc.get("assetOrigin") or doc.get("asset_origin") or "").strip().upper()
        if origin == "SYNTHETIC" or doc.get("isSynthetic") is True:
            return False
    storage_status = str(doc.get("storageStatus") or doc.get("storage_status") or "").strip().upper()
    if storage_status == "FAILED":
        return False
    extractor_mode = str(doc.get("extractorMode") or doc.get("extractor_mode") or "").strip().upper()
    if extractor_mode == "DEMO":
        return False
    if doc.get("eligibleForOperationalSearch") is False:
        return False
    return True


def resolve_documents_source(
    metadata_records: list[dict[str, Any]] | None,
    *,
    allow_synthetic_fallback: bool = False,
) -> dict[str, Any]:
    if metadata_records is not None:
        docs = [
            mapped
            for r in metadata_records
            for mapped in (map_metadata_to_document(r),)
            if is_eligible_for_operational_search(r, allow_synthetic_source=False)
            and is_eligible_for_operational_search(mapped, allow_synthetic_source=False)
        ]
        return {
            "available": True,
            "docs": docs,
            "isSynthetic": False,
            "sourceConnected": True,
            "sourceBadge": None,
            "origin": DOCUMENT_ORIGIN_PERSISTED,
            "objectStorageStatus": OBJECT_STORAGE_STATUS,
        }
    if allow_synthetic_fallback:
        return {
            "available": True,
            "docs": load_synthetic_demo_documents(),
            "isSynthetic": True,
            "sourceConnected": False,
            "sourceBadge": SYNTHETIC_DATA_BADGE,
            "origin": DOCUMENT_ORIGIN_DEMO,
            "objectStorageStatus": OBJECT_STORAGE_STATUS,
        }
    return {
        "available": False,
        "docs": [],
        "isSynthetic": False,
        "sourceConnected": False,
        "sourceBadge": None,
        "origin": DOCUMENT_ORIGIN_UNAVAILABLE,
        "objectStorageStatus": OBJECT_STORAGE_STATUS,
        "errorCode": STORAGE_UNAVAILABLE_CODE,
        "error": STORAGE_UNAVAILABLE_MESSAGE,
    }
