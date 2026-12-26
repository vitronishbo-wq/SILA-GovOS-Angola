from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from .resilience import (
    BulkheadGuard,
    ConnectorError,
    ConnectorHttpError,
    ConnectorTimeoutError,
    execute_with_resilience,
)
from .secrets import SecretProvider, resolve_secret_ref
from .types import (
    CONNECTOR_CONTRACT_VERSION,
    ConnectorConfig,
    ConnectorEnvelope,
    ConnectorStatus,
    normalize_correlation_id,
    utc_now_iso,
)

# Transport callable returns (http_status_code, decoded_json_payload_or_none).
HttpTransport = Callable[[str, dict[str, str], float], tuple[int, dict[str, Any] | list[dict[str, Any]] | None]]


@dataclass(frozen=True, slots=True)
class EndpointValidationResult:
    valid: bool
    normalized_url: str | None = None
    error_code: str | None = None


DEFAULT_PROBE_TTL_SECONDS: Final[float] = 300.0
MIN_PROBE_TTL_SECONDS: Final[float] = 1.0
MAX_PROBE_TTL_SECONDS: Final[float] = 3600.0
MAX_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024
_CONNECTIVITY_INVALIDATING_ERRORS: Final[frozenset[str]] = frozenset(
    {"TIMEOUT", "CONNECTION_ERROR", "HTTP_502", "HTTP_503", "HTTP_504"}
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker to prevent SSRF via HTTP 3xx Location headers."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "Redireccionamento HTTP bloqueado por política de segurança.",
            headers,
            fp,
        )


def _is_blocked_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _validate_upstream_payload(body: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
    """Enforce the canonical upstream payload shape accepted by ConnectorEnvelope."""
    if body is None or isinstance(body, dict):
        return body
    if isinstance(body, list) and all(isinstance(item, dict) for item in body):
        return body
    raise ConnectorError("INVALID_UPSTREAM_PAYLOAD", "Payload upstream fora do formato JSON esperado.")


def validate_endpoint_url(base_url: str | None, *, require_https: bool = True) -> EndpointValidationResult:
    """Validate an upstream connector endpoint URL before making any outbound call."""
    if base_url is None or not base_url.strip():
        return EndpointValidationResult(valid=False, error_code="ENDPOINT_NOT_CONFIGURED")

    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    allowed_schemes = ("https",) if require_https else ("https", "http")
    if parsed.scheme not in allowed_schemes:
        return EndpointValidationResult(valid=False, error_code="INVALID_ENDPOINT_URL")
    if not parsed.hostname or parsed.username or parsed.password:
        return EndpointValidationResult(valid=False, error_code="INVALID_ENDPOINT_URL")
    if parsed.query or parsed.fragment:
        return EndpointValidationResult(valid=False, error_code="INVALID_ENDPOINT_URL")

    hostname = parsed.hostname.lower()
    if (
        hostname == "localhost"
        or hostname.endswith(".local")
        or hostname.endswith(".localdomain")
        or _is_blocked_ip(hostname)
    ):
        return EndpointValidationResult(valid=False, error_code="INVALID_ENDPOINT_URL")

    return EndpointValidationResult(valid=True, normalized_url=cleaned, error_code=None)


def _stdlib_get_transport(
    url: str,
    headers: dict[str, str],
    timeout_seconds: float,
) -> tuple[int, dict[str, Any] | list[dict[str, Any]] | None]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = int(resp.getcode())
            raw_bytes = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                raise ConnectorError("INVALID_UPSTREAM_PAYLOAD", "Resposta excede o limite de segurança.")
            raw_body = raw_bytes.decode("utf-8", errors="replace").strip()
            if not raw_body:
                return status, None
            parsed = json.loads(raw_body)
            return status, _validate_upstream_payload(parsed)
    except urllib.error.HTTPError as exc:
        raise ConnectorHttpError(int(exc.code), f"Upstream respondeu HTTP {exc.code}.") from exc
    except (TimeoutError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
            raise ConnectorTimeoutError() from exc
        raise ConnectionError("Falha de ligação ao endpoint externo.") from exc
    except json.JSONDecodeError as exc:
        raise ConnectorError("INVALID_UPSTREAM_PAYLOAD", "Resposta JSON inválida do fornecedor.") from exc


class HttpConnectorAdapterBase:
    """Reusable isolated HTTP adapter template enforcing endpoint, secret, and connectivity checks.

    Never falls back silently to simulated data. Returns INDISPONIVEL whenever
    the endpoint is missing/invalid, the secret reference cannot be resolved,
    or connectivity has not been explicitly verified.
    """

    contract_version = CONNECTOR_CONTRACT_VERSION
    requires_endpoint = True

    def __init__(
        self,
        config: ConnectorConfig,
        *,
        source_id: str | None = None,
        transport: HttpTransport | None = None,
        env: Mapping[str, str] | None = None,
        secret_provider: SecretProvider | None = None,
        require_https: bool = True,
        connectivity_probe_path: str = "/health",
        connectivity_verified: bool = False,
        probe_ttl_seconds: float = DEFAULT_PROBE_TTL_SECONDS,
        monotonic_clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], None] = time.sleep,
        bulkhead: BulkheadGuard | None = None,
        clock: Callable[[], str] = utc_now_iso,
    ) -> None:
        if isinstance(probe_ttl_seconds, bool) or not (
            MIN_PROBE_TTL_SECONDS <= float(probe_ttl_seconds) <= MAX_PROBE_TTL_SECONDS
        ):
            raise ValueError(
                f"probe_ttl_seconds deve estar entre {MIN_PROBE_TTL_SECONDS} e {MAX_PROBE_TTL_SECONDS}."
            )
        self._config = config
        self.domain = config.domain
        resolved_source_id = source_id.strip() if isinstance(source_id, str) and source_id.strip() else f"live:{config.domain}:v1"
        if resolved_source_id.startswith(("sim:", "disabled:")):
            raise ValueError("source_id de adaptador live não pode usar prefixo reservado ('sim:' ou 'disabled:').")
        self.source_id = resolved_source_id
        self._transport: HttpTransport = transport or _stdlib_get_transport
        self._env = env
        self._secret_provider = secret_provider
        self._require_https = require_https
        self._probe_path = connectivity_probe_path if connectivity_probe_path.startswith("/") else f"/{connectivity_probe_path}"
        self._probe_ttl_seconds = float(probe_ttl_seconds)
        self._monotonic_clock = monotonic_clock
        self._sleep_fn = sleep_fn
        self._connectivity_verified = bool(connectivity_verified)
        self._last_probe_monotonic: float | None = self._monotonic_clock() if connectivity_verified else None
        self._bulkhead = bulkhead or BulkheadGuard(max_concurrency=config.max_concurrency)
        self._clock = clock

    def _probe_error_code(self) -> str | None:
        if not self._connectivity_verified or self._last_probe_monotonic is None:
            return "CONNECTIVITY_NOT_VERIFIED"
        elapsed = self._monotonic_clock() - self._last_probe_monotonic
        if elapsed < 0 or elapsed > self._probe_ttl_seconds:
            return "CONNECTIVITY_PROBE_EXPIRED"
        return None

    def _invalidate_probe(self) -> None:
        self._connectivity_verified = False
        self._last_probe_monotonic = None

    def _preflight(self) -> tuple[bool, str | None, str | None, str | None]:
        """Validate endpoint, secret reference resolution, and connectivity readiness."""
        endpoint = validate_endpoint_url(self._config.base_url, require_https=self._require_https)
        if not endpoint.valid or not endpoint.normalized_url:
            return False, None, None, endpoint.error_code or "ENDPOINT_NOT_CONFIGURED"

        if not self._config.api_key_ref:
            return False, endpoint.normalized_url, None, "SECRET_NOT_CONFIGURED"

        secret = resolve_secret_ref(
            self._config.api_key_ref,
            env=self._env,
            secret_provider=self._secret_provider,
        )
        if not secret.resolved or not secret.value:
            return False, endpoint.normalized_url, None, "SECRET_NOT_RESOLVED"

        return True, endpoint.normalized_url, secret.value, None

    def readiness_check(self) -> tuple[bool, str | None]:
        """Return (is_ready_for_LIGADO, error_code) without exposing credentials."""
        ok, _url, _secret, error_code = self._preflight()
        if not ok:
            return False, error_code
        probe_error = self._probe_error_code()
        if probe_error is not None:
            return False, probe_error
        return True, None

    def probe_connectivity(self, *, correlation_id: str | None = None) -> ConnectorEnvelope:
        """Perform an explicit read-only connectivity check to unlock LIGADO state."""
        corr_id = normalize_correlation_id(correlation_id)
        ok, base_url, secret_value, error_code = self._preflight()
        if not ok or not base_url or not secret_value:
            self._invalidate_probe()
            return ConnectorEnvelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=self.source_id,
                contract_version=self.contract_version,
                fetched_at_utc=self._clock(),
                correlation_id=corr_id,
                is_synthetic=False,
                payload=None,
                error_code=error_code or "CONNECTIVITY_NOT_VERIFIED",
                latency_ms=0.0,
            )

        url = f"{base_url}{self._probe_path}"
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {secret_value}",
            "X-Correlation-ID": corr_id,
        }
        timeout_seconds = max(0.05, self._config.timeout_ms / 1000.0)

        def _op() -> dict[str, Any]:
            status_code, body = self._transport(url, headers, timeout_seconds)
            if status_code >= 400:
                raise ConnectorHttpError(status_code)
            validated = _validate_upstream_payload(body)
            return {
                "reachable": True,
                "http_status": status_code,
                "meta_keys": sorted(validated.keys()) if isinstance(validated, dict) else [],
            }

        env = execute_with_resilience(
            _op,
            source_id=self.source_id,
            idempotent=True,
            max_retries=0,
            correlation_id=corr_id,
            contract_version=self.contract_version,
            success_status=ConnectorStatus.LIGADO,
            is_synthetic=False,
            bulkhead=self._bulkhead,
            sleep_fn=self._sleep_fn,
            clock=self._clock,
        )
        if env.status == ConnectorStatus.LIGADO:
            self._connectivity_verified = True
            self._last_probe_monotonic = self._monotonic_clock()
        else:
            self._invalidate_probe()
        return env

    def _execute_get(
        self,
        path: str,
        params: Mapping[str, str | int],
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        corr_id = normalize_correlation_id(correlation_id)
        ok, base_url, secret_value, error_code = self._preflight()
        if not ok or not base_url or not secret_value:
            return ConnectorEnvelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=self.source_id,
                contract_version=self.contract_version,
                fetched_at_utc=self._clock(),
                correlation_id=corr_id,
                is_synthetic=False,
                payload=None,
                error_code=error_code or "ADAPTER_NOT_CONFIGURED",
                latency_ms=0.0,
            )

        probe_error = self._probe_error_code()
        if probe_error is not None:
            return ConnectorEnvelope(
                status=ConnectorStatus.INDISPONIVEL,
                source_id=self.source_id,
                contract_version=self.contract_version,
                fetched_at_utc=self._clock(),
                correlation_id=corr_id,
                is_synthetic=False,
                payload=None,
                error_code=probe_error,
                latency_ms=0.0,
            )

        clean_path = path if path.startswith("/") else f"/{path}"
        qs = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
        url = f"{base_url}{clean_path}" + (f"?{qs}" if qs else "")
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {secret_value}",
            "X-Correlation-ID": corr_id,
        }
        timeout_seconds = max(0.05, self._config.timeout_ms / 1000.0)

        def _op() -> dict[str, Any] | list[dict[str, Any]] | None:
            status_code, body = self._transport(url, headers, timeout_seconds)
            if status_code >= 400:
                raise ConnectorHttpError(status_code)
            return _validate_upstream_payload(body)

        env = execute_with_resilience(
            _op,
            source_id=self.source_id,
            idempotent=True,
            max_retries=self._config.max_retries,
            correlation_id=corr_id,
            contract_version=self.contract_version,
            success_status=ConnectorStatus.LIGADO,
            is_synthetic=False,
            bulkhead=self._bulkhead,
            sleep_fn=self._sleep_fn,
            clock=self._clock,
        )
        if env.status == ConnectorStatus.INDISPONIVEL and env.error_code in _CONNECTIVITY_INVALIDATING_ERRORS:
            self._invalidate_probe()
        return env


class HttpConsultaEntidadeAdapter(HttpConnectorAdapterBase):
    """Reusable HTTP adapter fulfilling ConsultaEntidadePort (v1)."""

    def consultar_entidade(
        self,
        identificador: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        return self._execute_get(
            "/v1/entidades",
            {"id": identificador.strip()},
            correlation_id=correlation_id,
        )


class HttpRegistoFiscalAdapter(HttpConnectorAdapterBase):
    """Reusable HTTP adapter fulfilling RegistoFiscalPort (v1)."""

    def consultar_registo_fiscal(
        self,
        referencia_fiscal: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        return self._execute_get(
            "/v1/registo-fiscal",
            {"ref": referencia_fiscal.strip()},
            correlation_id=correlation_id,
        )


class HttpRegistoAutomovelAdapter(HttpConnectorAdapterBase):
    """Reusable HTTP adapter fulfilling RegistoAutomovelPort (v1)."""

    def consultar_registo_automovel(
        self,
        referencia_veiculo: str,
        *,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        return self._execute_get(
            "/v1/registo-automovel",
            {"ref": referencia_veiculo.strip()},
            correlation_id=correlation_id,
        )


class HttpFontesAbertasAdapter(HttpConnectorAdapterBase):
    """Reusable HTTP adapter fulfilling FontesAbertasPort (v1)."""

    def pesquisar_fontes_abertas(
        self,
        termo: str,
        *,
        limite: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        bounded = max(1, min(20, int(limite)))
        return self._execute_get(
            "/v1/fontes-abertas",
            {"q": termo.strip(), "limit": bounded},
            correlation_id=correlation_id,
        )
