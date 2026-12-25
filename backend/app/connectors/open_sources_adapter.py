from __future__ import annotations

import hashlib
from typing import Any

from .http_adapter import HttpConnectorAdapterBase
from .types import (
    CONNECTOR_CONTRACT_VERSION,
    ConnectorEnvelope,
    ConnectorStatus,
    is_valid_utc_iso,
    normalize_correlation_id,
)

MAX_SUMMARY_LEN = 280
MAX_ID_LEN = 120
MAX_CATEGORY_LEN = 64


def _normalize_open_source_item(raw_item: Any) -> dict[str, Any]:
    """Map an upstream open-source record into the minimal canonical v1 item schema."""
    if not isinstance(raw_item, dict):
        raise ValueError("Item upstream inválido (esperado objecto JSON).")

    raw_id = raw_item.get("item_id") or raw_item.get("id")
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise ValueError("Item upstream sem identificador válido.")
    item_id = raw_id.strip()[:MAX_ID_LEN]

    raw_summary = raw_item.get("resumo") or raw_item.get("summary") or raw_item.get("title")
    if not isinstance(raw_summary, str) or not raw_summary.strip():
        raise ValueError("Item upstream sem resumo/título válido.")
    summary = " ".join(raw_summary.split())[:MAX_SUMMARY_LEN]

    raw_category = raw_item.get("categoria") or raw_item.get("category") or "REGISTO_PUBLICO"
    if not isinstance(raw_category, str) or not raw_category.strip():
        raise ValueError("Item upstream com categoria inválida.")
    category = raw_category.strip().upper()[:MAX_CATEGORY_LEN]

    normalized: dict[str, Any] = {
        "item_id": item_id,
        "categoria": category,
        "resumo": summary,
    }

    raw_score = raw_item.get("relevancia") if "relevancia" in raw_item else raw_item.get("score")
    if raw_score is not None:
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            raise ValueError("Relevância upstream inválida.")
        score = float(raw_score)
        if not (0.0 <= score <= 1.0):
            raise ValueError("Relevância upstream fora do intervalo 0..1.")
        normalized["relevancia"] = round(score, 3)

    raw_published = raw_item.get("publicado_em") or raw_item.get("published_at")
    if raw_published is not None:
        if not is_valid_utc_iso(raw_published):
            raise ValueError("Data de publicação upstream fora do formato UTC ISO-8601.")
        normalized["publicado_em"] = str(raw_published).strip()

    return normalized


def map_open_sources_payload(
    body: dict[str, Any] | list[dict[str, Any]] | None,
    *,
    termo: str,
    limite: int,
) -> dict[str, Any]:
    """Normalize upstream JSON into the canonical fontes_abertas payload without echoing raw query."""
    if body is None:
        raise ValueError("Resposta upstream vazia.")

    raw_items: Any
    if isinstance(body, list):
        raw_items = body
    elif isinstance(body, dict):
        if "itens" in body:
            raw_items = body["itens"]
        elif "items" in body:
            raw_items = body["items"]
        elif "results" in body:
            raw_items = body["results"]
        else:
            raise ValueError("Envelope upstream sem lista 'itens'/'items'/'results'.")
    else:
        raise ValueError("Payload upstream fora do formato esperado.")

    if not isinstance(raw_items, list):
        raise ValueError("Lista de resultados upstream inválida.")

    bounded_limit = max(1, min(20, int(limite)))
    itens = [_normalize_open_source_item(item) for item in raw_items[:bounded_limit]]
    termo_hash = hashlib.sha256(f"fontes_abertas:{termo.strip().upper()}".encode("utf-8")).hexdigest()[:16]

    return {
        "termo_hash": termo_hash,
        "total": len(itens),
        "itens": itens,
    }


class OpenSourcesHttpAdapter(HttpConnectorAdapterBase):
    """Concrete isolated HTTP adapter for `fontes_abertas` (not auto-enabled by default).

    Fulfils FontesAbertasPort (v1) on top of HttpConnectorAdapterBase:
      - Enforces HTTPS, secret resolution, probe TTL freshness, bulkhead, and idempotent retries.
      - Maps valid upstream responses to the canonical normalized payload without echoing raw query.
      - Returns ERRO (INVALID_UPSTREAM_PAYLOAD) on malformed/missing upstream fields with payload=None.
    """

    contract_version = CONNECTOR_CONTRACT_VERSION

    def pesquisar_fontes_abertas(
        self,
        termo: str,
        *,
        limite: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        cleaned = termo.strip() if isinstance(termo, str) else ""
        if not cleaned:
            return ConnectorEnvelope(
                status=ConnectorStatus.ERRO,
                source_id=self.source_id,
                contract_version=self.contract_version,
                fetched_at_utc=self._clock(),
                correlation_id=normalize_correlation_id(correlation_id),
                is_synthetic=False,
                payload=None,
                error_code="INVALID_QUERY",
                latency_ms=0.0,
            )

        bounded = max(1, min(20, int(limite)))
        raw_env = self._execute_get(
            "/v1/fontes-abertas",
            {"q": cleaned, "limit": bounded},
            correlation_id=correlation_id,
        )
        if raw_env.status != ConnectorStatus.LIGADO:
            return raw_env

        try:
            mapped = map_open_sources_payload(raw_env.payload, termo=cleaned, limite=bounded)
        except ValueError:
            return ConnectorEnvelope(
                status=ConnectorStatus.ERRO,
                source_id=self.source_id,
                contract_version=self.contract_version,
                fetched_at_utc=raw_env.fetched_at_utc,
                correlation_id=raw_env.correlation_id,
                is_synthetic=False,
                payload=None,
                error_code="INVALID_UPSTREAM_PAYLOAD",
                latency_ms=raw_env.latency_ms,
            )

        return ConnectorEnvelope(
            status=ConnectorStatus.LIGADO,
            source_id=self.source_id,
            contract_version=self.contract_version,
            fetched_at_utc=raw_env.fetched_at_utc,
            correlation_id=raw_env.correlation_id,
            is_synthetic=False,
            payload=mapped,
            error_code=None,
            latency_ms=raw_env.latency_ms,
        )
