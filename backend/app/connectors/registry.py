from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from .config import load_all_connector_configs
from .ports import (
    ConsultaEntidadePort,
    FontesAbertasPort,
    RegistoAutomovelPort,
    RegistoFiscalPort,
)
from .simulated import (
    SimulatedConsultaEntidadeAdapter,
    SimulatedFontesAbertasAdapter,
    SimulatedRegistoAutomovelAdapter,
    SimulatedRegistoFiscalAdapter,
)
from .types import (
    CONNECTOR_CONTRACT_VERSION,
    CONNECTOR_DOMAINS,
    ConnectorConfig,
    ConnectorEnvelope,
    ConnectorMode,
    ConnectorStatus,
    normalize_correlation_id,
    utc_now_iso,
)


def _unavailable_envelope(
    *,
    source_id: str,
    error_code: str,
    correlation_id: str | None,
    clock: Callable[[], str],
) -> ConnectorEnvelope:
    return ConnectorEnvelope(
        status=ConnectorStatus.INDISPONIVEL,
        source_id=source_id,
        contract_version=CONNECTOR_CONTRACT_VERSION,
        fetched_at_utc=clock(),
        correlation_id=normalize_correlation_id(correlation_id),
        is_synthetic=False,
        payload=None,
        error_code=error_code,
        latency_ms=0.0,
    )


class _UnavailableAdapter:
    """Explicit INDISPONIVEL adapter used for disabled or unconfigured live modes."""

    contract_version = CONNECTOR_CONTRACT_VERSION

    def __init__(
        self,
        *,
        domain: str,
        reason: str,
        error_code: str,
        clock: Callable[[], str] = utc_now_iso,
    ) -> None:
        self.domain = domain
        self.source_id = f"{reason}:{domain}:v1"
        self._error_code = error_code
        self._clock = clock

    def _reply(self, correlation_id: str | None) -> ConnectorEnvelope:
        return _unavailable_envelope(
            source_id=self.source_id,
            error_code=self._error_code,
            correlation_id=correlation_id,
            clock=self._clock,
        )

    def consultar_entidade(
        self,
        identificador: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        _ = identificador
        return self._reply(correlation_id)

    def consultar_registo_fiscal(
        self,
        referencia_fiscal: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        _ = referencia_fiscal
        return self._reply(correlation_id)

    def consultar_registo_automovel(
        self,
        referencia_veiculo: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        _ = referencia_veiculo
        return self._reply(correlation_id)

    def pesquisar_fontes_abertas(
        self,
        termo: str,
        *,
        limite: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        _ = (termo, limite)
        return self._reply(correlation_id)


def _build_simulated_adapter(domain: str, clock: Callable[[], str]) -> Any:
    if domain == "consulta_entidade":
        return SimulatedConsultaEntidadeAdapter(clock=clock)
    if domain == "registo_fiscal":
        return SimulatedRegistoFiscalAdapter(clock=clock)
    if domain == "registo_automovel":
        return SimulatedRegistoAutomovelAdapter(clock=clock)
    if domain == "fontes_abertas":
        return SimulatedFontesAbertasAdapter(clock=clock)
    raise ValueError(f"Domínio de conector desconhecido: {domain}")


class ConnectorRegistry:
    """Resolves agnostic connector adapters strictly by domain and mode.

    - simulated: deterministic synthetic adapter (status=SIMULADO, is_synthetic=True).
    - disabled: explicit INDISPONIVEL adapter (error_code=CONNECTOR_DISABLED).
    - live: registered live adapter only; otherwise explicit INDISPONIVEL
      with error_code=ADAPTER_NOT_CONFIGURED (never masks mock as live data).
    """

    def __init__(
        self,
        configs: Mapping[str, ConnectorConfig] | None = None,
        *,
        live_adapters: Mapping[str, Any] | None = None,
        clock: Callable[[], str] = utc_now_iso,
    ) -> None:
        self._configs: dict[str, ConnectorConfig] = (
            dict(configs) if configs is not None else load_all_connector_configs()
        )
        self._live_adapters: dict[str, Any] = dict(live_adapters or {})
        self._clock = clock

    def get_config(self, domain: str) -> ConnectorConfig:
        if domain not in CONNECTOR_DOMAINS:
            raise ValueError(f"Domínio de conector desconhecido: {domain}")
        return self._configs[domain]

    def register_live_adapter(self, domain: str, adapter: Any) -> None:
        if domain not in CONNECTOR_DOMAINS:
            raise ValueError(f"Domínio de conector desconhecido: {domain}")
        self._live_adapters[domain] = adapter

    def resolve(self, domain: str) -> Any:
        config = self.get_config(domain)
        if config.mode == ConnectorMode.DISABLED:
            return _UnavailableAdapter(
                domain=domain,
                reason="disabled",
                error_code="CONNECTOR_DISABLED",
                clock=self._clock,
            )
        if config.mode == ConnectorMode.LIVE:
            live = self._live_adapters.get(domain)
            if live is not None:
                return live
            return _UnavailableAdapter(
                domain=domain,
                reason="live",
                error_code="ADAPTER_NOT_CONFIGURED",
                clock=self._clock,
            )
        return _build_simulated_adapter(domain, self._clock)

    def consulta_entidade(self) -> ConsultaEntidadePort:
        return self.resolve("consulta_entidade")

    def registo_fiscal(self) -> RegistoFiscalPort:
        return self.resolve("registo_fiscal")

    def registo_automovel(self) -> RegistoAutomovelPort:
        return self.resolve("registo_automovel")

    def fontes_abertas(self) -> FontesAbertasPort:
        return self.resolve("fontes_abertas")

    def status_summary(self) -> list[dict[str, Any]]:
        summary: list[dict[str, Any]] = []
        for domain in CONNECTOR_DOMAINS:
            cfg = self._configs[domain]
            live_registered = domain in self._live_adapters
            summary.append(
                {
                    **cfg.redacted_summary(),
                    "live_adapter_registered": live_registered,
                }
            )
        return summary


def build_default_registry(
    env: Mapping[str, str] | None = None,
    *,
    clock: Callable[[], str] = utc_now_iso,
) -> ConnectorRegistry:
    return ConnectorRegistry(load_all_connector_configs(env=env), clock=clock)
