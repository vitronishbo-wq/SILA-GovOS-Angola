from __future__ import annotations

from typing import Protocol, runtime_checkable

from .types import ConnectorEnvelope


@runtime_checkable
class ConsultaEntidadePort(Protocol):
    """Port v1 para consulta agnóstica de entidades registadas."""

    source_id: str
    contract_version: str

    def consultar_entidade(
        self,
        identificador: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope: ...


@runtime_checkable
class RegistoFiscalPort(Protocol):
    """Port v1 para consulta agnóstica de situação de registo fiscal."""

    source_id: str
    contract_version: str

    def consultar_registo_fiscal(
        self,
        referencia_fiscal: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope: ...


@runtime_checkable
class RegistoAutomovelPort(Protocol):
    """Port v1 para consulta agnóstica de registo de veículos."""

    source_id: str
    contract_version: str

    def consultar_registo_automovel(
        self,
        referencia_veiculo: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope: ...


@runtime_checkable
class FontesAbertasPort(Protocol):
    """Port v1 para pesquisa agnóstica em fontes abertas públicas."""

    source_id: str
    contract_version: str

    def pesquisar_fontes_abertas(
        self,
        termo: str,
        *,
        limite: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope: ...
