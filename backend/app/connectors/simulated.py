from __future__ import annotations

import hashlib
from collections.abc import Callable
from typing import Any

from .types import (
    CONNECTOR_CONTRACT_VERSION,
    ConnectorEnvelope,
    ConnectorStatus,
    normalize_correlation_id,
    utc_now_iso,
)


def _stable_digest(namespace: str, value: str) -> str:
    normalized = f"{namespace}:{value.strip().upper()}".encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


def _stable_int(digest: str, start: int, modulo: int, offset: int = 0) -> int:
    return (int(digest[start : start + 8], 16) % modulo) + offset


def _build_simulated_envelope(
    *,
    source_id: str,
    payload: dict[str, Any] | list[dict[str, Any]],
    correlation_id: str | None,
    clock: Callable[[], str],
) -> ConnectorEnvelope:
    return ConnectorEnvelope(
        status=ConnectorStatus.SIMULADO,
        source_id=source_id,
        contract_version=CONNECTOR_CONTRACT_VERSION,
        fetched_at_utc=clock(),
        correlation_id=normalize_correlation_id(correlation_id),
        is_synthetic=True,
        payload=payload,
        error_code=None,
        latency_ms=0.0,
    )


class SimulatedConsultaEntidadeAdapter:
    """Adaptador determinístico e sem rede para consulta_entidade (dados sintéticos)."""

    source_id = "sim:consulta_entidade:v1"
    contract_version = CONNECTOR_CONTRACT_VERSION

    def __init__(self, *, clock: Callable[[], str] = utc_now_iso) -> None:
        self._clock = clock

    def consultar_entidade(
        self,
        identificador: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        cleaned = identificador.strip()
        digest = _stable_digest("consulta_entidade", cleaned)
        estados = ("ATIVO", "SUSPENSO", "EM_VERIFICACAO")
        categorias = ("PESSOA_SINGULAR", "PESSOA_COLETIVA", "ORGANISMO_PUBLICO")
        payload = {
            "referencia_interna": f"ENT-{digest[:10].upper()}",
            "identificador_hash": digest[:16],
            "categoria": categorias[_stable_int(digest, 0, len(categorias))],
            "estado_registo": estados[_stable_int(digest, 8, len(estados))],
            "nivel_confianca": round(0.6 + (_stable_int(digest, 16, 40) / 100.0), 2),
        }
        return _build_simulated_envelope(
            source_id=self.source_id,
            payload=payload,
            correlation_id=correlation_id,
            clock=self._clock,
        )


class SimulatedRegistoFiscalAdapter:
    """Adaptador determinístico e sem rede para registo_fiscal (dados sintéticos)."""

    source_id = "sim:registo_fiscal:v1"
    contract_version = CONNECTOR_CONTRACT_VERSION

    def __init__(self, *, clock: Callable[[], str] = utc_now_iso) -> None:
        self._clock = clock

    def consultar_registo_fiscal(
        self,
        referencia_fiscal: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        cleaned = referencia_fiscal.strip()
        digest = _stable_digest("registo_fiscal", cleaned)
        situacoes = ("REGULARIZADO", "EM_ANALISE", "PENDENTE_DECLARACAO")
        regimes = ("SIMPLIFICADO", "GERAL", "ISENTO")
        payload = {
            "referencia_interna": f"FISC-{digest[:10].upper()}",
            "referencia_hash": digest[:16],
            "situacao_tributaria": situacoes[_stable_int(digest, 0, len(situacoes))],
            "regime": regimes[_stable_int(digest, 8, len(regimes))],
            "ano_exercicio": 2020 + _stable_int(digest, 16, 7),
        }
        return _build_simulated_envelope(
            source_id=self.source_id,
            payload=payload,
            correlation_id=correlation_id,
            clock=self._clock,
        )


class SimulatedRegistoAutomovelAdapter:
    """Adaptador determinístico e sem rede para registo_automovel (dados sintéticos)."""

    source_id = "sim:registo_automovel:v1"
    contract_version = CONNECTOR_CONTRACT_VERSION

    def __init__(self, *, clock: Callable[[], str] = utc_now_iso) -> None:
        self._clock = clock

    def consultar_registo_automovel(
        self,
        referencia_veiculo: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        cleaned = referencia_veiculo.strip()
        digest = _stable_digest("registo_automovel", cleaned)
        classes = ("LIGEIRO", "PESADO", "MOTOCICLO", "UTILITARIO")
        estados = ("REGULAR", "RESTRICAO_ADMINISTRATIVA", "ABATIDO")
        payload = {
            "referencia_interna": f"AUTO-{digest[:10].upper()}",
            "referencia_hash": digest[:16],
            "classe_veiculo": classes[_stable_int(digest, 0, len(classes))],
            "estado_circulacao": estados[_stable_int(digest, 8, len(estados))],
            "ano_registo": 2015 + _stable_int(digest, 16, 12),
        }
        return _build_simulated_envelope(
            source_id=self.source_id,
            payload=payload,
            correlation_id=correlation_id,
            clock=self._clock,
        )


class SimulatedFontesAbertasAdapter:
    """Adaptador determinístico e sem rede para fontes_abertas (dados sintéticos)."""

    source_id = "sim:fontes_abertas:v1"
    contract_version = CONNECTOR_CONTRACT_VERSION

    def __init__(self, *, clock: Callable[[], str] = utc_now_iso) -> None:
        self._clock = clock

    def pesquisar_fontes_abertas(
        self,
        termo: str,
        *,
        limite: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        cleaned = termo.strip()
        bounded = max(1, min(20, int(limite)))
        base_digest = _stable_digest("fontes_abertas", cleaned)
        categorias = ("PUBLICACAO_OFICIAL", "REGISTO_PUBLICO", "COMUNICADO", "INDICE_ABERTO")
        count = _stable_int(base_digest, 0, min(3, bounded), offset=1)
        items: list[dict[str, Any]] = []
        for idx in range(count):
            item_digest = _stable_digest("fontes_abertas_item", f"{cleaned}:{idx}")
            items.append(
                {
                    "item_id": f"OSINT-{item_digest[:10].upper()}",
                    "categoria": categorias[_stable_int(item_digest, 0, len(categorias))],
                    "resumo_sintetico": f"Registo sintético {idx + 1} associado ao termo indexado.",
                    "relevancia": round(0.5 + (_stable_int(item_digest, 8, 50) / 100.0), 2),
                }
            )
        payload = {
            "termo_hash": base_digest[:16],
            "total": len(items),
            "itens": items,
        }
        return _build_simulated_envelope(
            source_id=self.source_id,
            payload=payload,
            correlation_id=correlation_id,
            clock=self._clock,
        )
