from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Final

from .http_adapter import _NoRedirectHandler, validate_endpoint_url
from .resilience import (
    RETRYABLE_HTTP_STATUSES,
    ConnectorError,
    ConnectorHttpError,
    ConnectorTimeoutError,
)
from .types import (
    CONNECTOR_CONTRACT_VERSION,
    ConnectorEnvelope,
    ConnectorStatus,
    is_valid_utc_iso,
    normalize_correlation_id,
    utc_now_iso,
)

OSINT_PROVIDERS: Final[tuple[str, ...]] = (
    "osm_nominatim",
    "rdap_network",
    "gdelt_events",
    "gleif_entities",
)

OSINT_DEFAULT_ENDPOINTS: Final[dict[str, str]] = {
    "osm_nominatim": "https://nominatim.openstreetmap.org",
    "rdap_network": "https://rdap.org",
    "gdelt_events": "https://api.gdeltproject.org",
    "gleif_entities": "https://api.gleif.org",
}

MAX_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024
MAX_QUERY_LEN: Final[int] = 120
MAX_TEXT_LEN: Final[int] = 280
MIN_NOMINATIM_INTERVAL_SECONDS: Final[float] = 1.0

# Transport callable returns (http_status_code, decoded_json_payload_or_none).
OsintTransport = Callable[[str, dict[str, str], float], tuple[int, Any]]

_BLOCKED_PII_KEYS: Final[frozenset[str]] = frozenset(
    {
        "email",
        "mail",
        "phone",
        "telefone",
        "telemovel",
        "mobile",
        "nif",
        "bi",
        "passaporte",
        "passport",
        "iban",
        "nib",
        "conta",
        "ssn",
        "cpf",
        "cnpj",
        "moradaresidencial",
        "homeaddress",
        "password",
        "senha",
        "token",
        "secret",
        "apikey",
        "authorization",
        "cookie",
        "userid",
        "username",
        "nomecompleto",
        "fullname",
        "birthdate",
        "datanascimento",
        "ippessoal",
        "vcard",
        "vcardarray",
        "vcards",
        "registrant",
        "abuse",
        "entities",
        "remarks",
        "author",
        "contact",
        "contacts",
    }
)

_EMAIL_RE: Final[re.Pattern[str]] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
_PHONE_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?!\d)"
)
_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}$"
)
_LEI_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Z0-9]{20}$")
_GDELT_SEENDATE_RE: Final[re.Pattern[str]] = re.compile(r"^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$")


def _normalize_key(key: str) -> str:
    return re.sub(r"[_\-\s]+", "", key.strip().lower())


def redact_pii_text(value: str, *, max_len: int = MAX_TEXT_LEN) -> str:
    """Collapse whitespace, cap length, and redact inline email/phone patterns."""
    cleaned = " ".join(value.split())
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    return cleaned[:max_len]


def strip_pii_fields(obj: Any) -> Any:
    """Recursively drop PII-bearing keys and redact inline personal contact patterns."""
    if isinstance(obj, dict):
        sanitized: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                continue
            if _normalize_key(k) in _BLOCKED_PII_KEYS:
                continue
            sanitized[k] = strip_pii_fields(v)
        return sanitized
    if isinstance(obj, list):
        return [strip_pii_fields(item) for item in obj]
    if isinstance(obj, str):
        return redact_pii_text(obj)
    return obj


def _parse_bool(raw: str | None, *, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_bounded_int(raw: str | None, *, default: int, min_val: int, max_val: int, name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} deve ser um número inteiro válido.") from exc
    if not (min_val <= parsed <= max_val):
        raise ValueError(f"{name} deve estar entre {min_val} e {max_val}.")
    return parsed


def _parse_bounded_float(raw: str | None, *, default: float, min_val: float, max_val: float, name: str) -> float:
    if raw is None or not raw.strip():
        return default
    try:
        parsed = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} deve ser um número válido.") from exc
    if not (min_val <= parsed <= max_val):
        raise ValueError(f"{name} deve estar entre {min_val} e {max_val}.")
    return parsed


@dataclass(frozen=True, slots=True)
class OsintSettings:
    """Fail-closed configuration for public OSINT providers (disabled by default)."""

    live_enabled: bool = False
    timeout_ms: int = 3000
    cache_ttl_seconds: float = 900.0
    cache_max_entries: int = 256
    user_agent: str = ""
    cb_failure_threshold: int = 3
    cb_recovery_seconds: float = 60.0
    nominatim_min_interval_seconds: float = MIN_NOMINATIM_INTERVAL_SECONDS


def load_osint_settings(env: Mapping[str, str] | None = None) -> OsintSettings:
    src = os.environ if env is None else env
    interval = _parse_bounded_float(
        src.get("OSINT_NOMINATIM_MIN_INTERVAL_SECONDS"),
        default=MIN_NOMINATIM_INTERVAL_SECONDS,
        min_val=MIN_NOMINATIM_INTERVAL_SECONDS,
        max_val=60.0,
        name="OSINT_NOMINATIM_MIN_INTERVAL_SECONDS",
    )
    return OsintSettings(
        live_enabled=_parse_bool(src.get("OSINT_LIVE_ENABLED"), default=False),
        timeout_ms=_parse_bounded_int(
            src.get("OSINT_TIMEOUT_MS"),
            default=3000,
            min_val=100,
            max_val=30_000,
            name="OSINT_TIMEOUT_MS",
        ),
        cache_ttl_seconds=_parse_bounded_float(
            src.get("OSINT_CACHE_TTL_SECONDS"),
            default=900.0,
            min_val=1.0,
            max_val=86_400.0,
            name="OSINT_CACHE_TTL_SECONDS",
        ),
        cache_max_entries=_parse_bounded_int(
            src.get("OSINT_CACHE_MAX_ENTRIES"),
            default=256,
            min_val=1,
            max_val=4096,
            name="OSINT_CACHE_MAX_ENTRIES",
        ),
        user_agent=(src.get("OSINT_USER_AGENT") or "").strip(),
        cb_failure_threshold=_parse_bounded_int(
            src.get("OSINT_CB_FAILURE_THRESHOLD"),
            default=3,
            min_val=1,
            max_val=20,
            name="OSINT_CB_FAILURE_THRESHOLD",
        ),
        cb_recovery_seconds=_parse_bounded_float(
            src.get("OSINT_CB_RECOVERY_SECONDS"),
            default=60.0,
            min_val=1.0,
            max_val=3600.0,
            name="OSINT_CB_RECOVERY_SECONDS",
        ),
        nominatim_min_interval_seconds=interval,
    )


class GlobalRateLimiter:
    """Thread-safe service-wide rate limiter using monotonic timestamps."""

    def __init__(self, *, min_interval_seconds: float = MIN_NOMINATIM_INTERVAL_SECONDS) -> None:
        if (
            isinstance(min_interval_seconds, bool)
            or not math.isfinite(float(min_interval_seconds))
            or float(min_interval_seconds) < MIN_NOMINATIM_INTERVAL_SECONDS
        ):
            raise ValueError(f"min_interval_seconds deve ser >= {MIN_NOMINATIM_INTERVAL_SECONDS}.")
        self._min_interval = float(min_interval_seconds)
        self._lock = threading.Lock()
        self._last_allowed: float | None = None

    def try_acquire(self, *, now: float, min_interval_seconds: float | None = None) -> bool:
        interval = max(self._min_interval, float(min_interval_seconds or self._min_interval))
        with self._lock:
            if self._last_allowed is not None:
                elapsed = now - self._last_allowed
                if 0.0 <= elapsed < interval:
                    return False
                if elapsed < 0.0:
                    return False
            self._last_allowed = now
            return True

    def reset(self) -> None:
        """Reset limiter state (intended strictly for isolated unit tests)."""
        with self._lock:
            self._last_allowed = None


# Shared across ALL OsmNominatimProvider instances in the service process.
_NOMINATIM_GLOBAL_LIMITER: Final[GlobalRateLimiter] = GlobalRateLimiter(
    min_interval_seconds=MIN_NOMINATIM_INTERVAL_SECONDS
)


def reset_global_nominatim_limiter() -> None:
    _NOMINATIM_GLOBAL_LIMITER.reset()


class OsintLruCache:
    """Bounded in-memory LRU cache with monotonic TTL (copies payloads on get/set)."""

    def __init__(
        self,
        *,
        max_entries: int = 256,
        ttl_seconds: float = 900.0,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(max_entries, bool) or int(max_entries) < 1:
            raise ValueError("max_entries deve ser >= 1.")
        if (
            isinstance(ttl_seconds, bool)
            or not math.isfinite(float(ttl_seconds))
            or float(ttl_seconds) <= 0.0
        ):
            raise ValueError("ttl_seconds deve ser > 0.")
        self._max_entries = int(max_entries)
        self._ttl_seconds = float(ttl_seconds)
        self._monotonic_clock = monotonic_clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def get(self, key: str) -> dict[str, Any] | None:
        now = self._monotonic_clock()
        with self._lock:
            item = self._entries.get(key)
            if item is None:
                return None
            stored_at, payload = item
            elapsed = now - stored_at
            if elapsed < 0.0 or elapsed > self._ttl_seconds:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return copy.deepcopy(payload)

    def set(self, key: str, payload: dict[str, Any]) -> None:
        now = self._monotonic_clock()
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
            self._entries[key] = (now, copy.deepcopy(payload))
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class OsintCircuitBreaker:
    """Per-provider circuit breaker with CLOSED / OPEN / HALF_OPEN states."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_seconds: float = 60.0,
        monotonic_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold deve ser >= 1.")
        if (
            isinstance(recovery_seconds, bool)
            or not math.isfinite(float(recovery_seconds))
            or float(recovery_seconds) <= 0.0
        ):
            raise ValueError("recovery_seconds deve ser > 0.")
        self._failure_threshold = int(failure_threshold)
        self._recovery_seconds = float(recovery_seconds)
        self._monotonic_clock = monotonic_clock
        self._lock = threading.Lock()
        self._state = "CLOSED"
        self._failures = 0
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        with self._lock:
            self._refresh_state(self._monotonic_clock())
            return self._state

    def _refresh_state(self, now: float) -> None:
        if self._state == "OPEN" and self._opened_at is not None:
            elapsed = now - self._opened_at
            if elapsed >= self._recovery_seconds:
                self._state = "HALF_OPEN"

    def allow_request(self) -> bool:
        now = self._monotonic_clock()
        with self._lock:
            self._refresh_state(now)
            return self._state in ("CLOSED", "HALF_OPEN")

    def record_success(self) -> None:
        with self._lock:
            self._state = "CLOSED"
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        now = self._monotonic_clock()
        with self._lock:
            if self._state == "HALF_OPEN":
                self._state = "OPEN"
                self._opened_at = now
                self._failures = self._failure_threshold
                return
            self._failures += 1
            if self._failures >= self._failure_threshold:
                self._state = "OPEN"
                self._opened_at = now


def _stdlib_osint_get(url: str, headers: dict[str, str], timeout_seconds: float) -> tuple[int, Any]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = int(resp.getcode())
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ConnectorError("INVALID_UPSTREAM_PAYLOAD", "Resposta excede o limite de segurança.")
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                return status, None
            return status, json.loads(text)
    except urllib.error.HTTPError as exc:
        raise ConnectorHttpError(int(exc.code), f"Upstream respondeu HTTP {exc.code}.") from exc
    except (TimeoutError, urllib.error.URLError) as exc:
        reason = getattr(exc, "reason", None)
        if isinstance(exc, TimeoutError) or isinstance(reason, TimeoutError):
            raise ConnectorTimeoutError() from exc
        raise ConnectionError("Falha de ligação ao provedor OSINT.") from exc
    except json.JSONDecodeError as exc:
        raise ConnectorError("INVALID_UPSTREAM_PAYLOAD", "Resposta JSON inválida.") from exc


def _hash_query(provider: str, query: str) -> str:
    return hashlib.sha256(f"{provider}:{query.strip().upper()}".encode("utf-8")).hexdigest()[:16]


def _normalize_source_timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    gdelt_match = _GDELT_SEENDATE_RE.match(cleaned)
    if gdelt_match:
        y, mo, d, h, mi, s = (int(g) for g in gdelt_match.groups())
        return datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc).isoformat()
    if is_valid_utc_iso(cleaned):
        return cleaned
    return None


def _safe_public_url(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    cleaned = value.strip()
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.hostname or parsed.username or parsed.password:
        return None
    return cleaned[:500]


def _safe_utc_now(clock: Callable[[], str]) -> str:
    raw = clock()
    return raw if is_valid_utc_iso(raw) else utc_now_iso()


class BaseOsintProvider:
    """Isolated fail-closed base for public zero-cost OSINT providers.

    Never auto-registers in active mode and never falls back to synthetic/simulated data.
    """

    provider_name: str = ""
    contract_version: str = CONNECTOR_CONTRACT_VERSION

    def __init__(
        self,
        *,
        settings: OsintSettings | None = None,
        base_url: str | None = None,
        transport: OsintTransport | None = None,
        cache: OsintLruCache | None = None,
        circuit_breaker: OsintCircuitBreaker | None = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        clock: Callable[[], str] = utc_now_iso,
        perf_clock: Callable[[], float] = time.perf_counter,
    ) -> None:
        if self.provider_name not in OSINT_PROVIDERS:
            raise ValueError(f"Provedor OSINT inválido: '{self.provider_name}'.")
        self.settings = settings if settings is not None else load_osint_settings()
        self.source_id = f"osint:{self.provider_name}:v1"
        self.base_url = (base_url or OSINT_DEFAULT_ENDPOINTS[self.provider_name]).strip().rstrip("/")
        self._transport: OsintTransport = transport or _stdlib_osint_get
        self._monotonic_clock = monotonic_clock
        self._clock = clock
        self._perf_clock = perf_clock
        self.cache = cache or OsintLruCache(
            max_entries=self.settings.cache_max_entries,
            ttl_seconds=self.settings.cache_ttl_seconds,
            monotonic_clock=monotonic_clock,
        )
        self.circuit_breaker = circuit_breaker or OsintCircuitBreaker(
            failure_threshold=self.settings.cb_failure_threshold,
            recovery_seconds=self.settings.cb_recovery_seconds,
            monotonic_clock=monotonic_clock,
        )

    def _envelope(
        self,
        *,
        status: ConnectorStatus,
        correlation_id: str,
        payload: dict[str, Any] | None,
        error_code: str | None,
        started: float,
    ) -> ConnectorEnvelope:
        return ConnectorEnvelope(
            status=status,
            source_id=self.source_id,
            contract_version=self.contract_version,
            fetched_at_utc=_safe_utc_now(self._clock),
            correlation_id=correlation_id,
            is_synthetic=False,
            payload=payload,
            error_code=error_code,
            latency_ms=max(0.0, round((self._perf_clock() - started) * 1000.0, 3)),
        )

    def _build_request(self, query: str, limit: int) -> tuple[str, str]:
        raise NotImplementedError

    def _map_response(self, body: Any, *, query: str, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        raise NotImplementedError

    def _extra_preflight(self) -> str | None:
        return None

    def _acquire_rate_limit(self) -> bool:
        return True

    def query(
        self,
        query: str,
        *,
        limit: int = 5,
        correlation_id: str | None = None,
    ) -> ConnectorEnvelope:
        corr_id = normalize_correlation_id(correlation_id)
        started = self._perf_clock()

        if not self.settings.live_enabled:
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code="OSINT_LIVE_DISABLED",
                started=started,
            )

        endpoint_check = validate_endpoint_url(self.base_url, require_https=True)
        if not endpoint_check.valid or not endpoint_check.normalized_url:
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code=endpoint_check.error_code or "INVALID_ENDPOINT_URL",
                started=started,
            )

        preflight_error = self._extra_preflight()
        if preflight_error is not None:
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code=preflight_error,
                started=started,
            )

        cleaned_query = query.strip() if isinstance(query, str) else ""
        if not cleaned_query or len(cleaned_query) > MAX_QUERY_LEN:
            return self._envelope(
                status=ConnectorStatus.ERRO,
                correlation_id=corr_id,
                payload=None,
                error_code="INVALID_QUERY",
                started=started,
            )

        bounded_limit = max(1, min(20, int(limit)))
        try:
            source_url, request_url = self._build_request(cleaned_query, bounded_limit)
        except ValueError:
            return self._envelope(
                status=ConnectorStatus.ERRO,
                correlation_id=corr_id,
                payload=None,
                error_code="INVALID_QUERY",
                started=started,
            )

        query_hash = _hash_query(self.provider_name, cleaned_query)
        cache_key = f"{self.provider_name}:{query_hash}:{bounded_limit}"
        cached = self.cache.get(cache_key)
        if cached is not None:
            cached["cache_hit"] = True
            return self._envelope(
                status=ConnectorStatus.LIGADO,
                correlation_id=corr_id,
                payload=cached,
                error_code=None,
                started=started,
            )

        if not self.circuit_breaker.allow_request():
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code="CIRCUIT_OPEN",
                started=started,
            )

        if not self._acquire_rate_limit():
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code="RATE_LIMIT_EXCEEDED",
                started=started,
            )

        headers = {
            "Accept": "application/json",
            "X-Correlation-ID": corr_id,
        }
        if self.settings.user_agent:
            headers["User-Agent"] = self.settings.user_agent
        timeout_seconds = max(0.1, self.settings.timeout_ms / 1000.0)

        try:
            status_code, body = self._transport(request_url, headers, timeout_seconds)
            if status_code == 429:
                self.circuit_breaker.record_failure()
                return self._envelope(
                    status=ConnectorStatus.INDISPONIVEL,
                    correlation_id=corr_id,
                    payload=None,
                    error_code="HTTP_429",
                    started=started,
                )
            if status_code in RETRYABLE_HTTP_STATUSES:
                self.circuit_breaker.record_failure()
                return self._envelope(
                    status=ConnectorStatus.INDISPONIVEL,
                    correlation_id=corr_id,
                    payload=None,
                    error_code=f"HTTP_{status_code}",
                    started=started,
                )
            if status_code >= 400:
                return self._envelope(
                    status=ConnectorStatus.ERRO,
                    correlation_id=corr_id,
                    payload=None,
                    error_code=f"HTTP_{status_code}",
                    started=started,
                )

            items, fetched_at_source = self._map_response(body, query=cleaned_query, limit=bounded_limit)
            sanitized_items = strip_pii_fields(items)
            payload: dict[str, Any] = {
                "source_provider": self.provider_name,
                "source_url": source_url,
                "classification_level": "PUBLICO",
                "fetched_at_source": fetched_at_source,
                "cache_hit": False,
                "query_hash": query_hash,
                "total": len(sanitized_items),
                "items": sanitized_items,
            }
            self.circuit_breaker.record_success()
            self.cache.set(cache_key, payload)
            return self._envelope(
                status=ConnectorStatus.LIGADO,
                correlation_id=corr_id,
                payload=payload,
                error_code=None,
                started=started,
            )
        except (TimeoutError, ConnectorTimeoutError):
            self.circuit_breaker.record_failure()
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code="TIMEOUT",
                started=started,
            )
        except ConnectionError:
            self.circuit_breaker.record_failure()
            return self._envelope(
                status=ConnectorStatus.INDISPONIVEL,
                correlation_id=corr_id,
                payload=None,
                error_code="CONNECTION_ERROR",
                started=started,
            )
        except ConnectorHttpError as exc:
            if exc.status_code in RETRYABLE_HTTP_STATUSES:
                self.circuit_breaker.record_failure()
                return self._envelope(
                    status=ConnectorStatus.INDISPONIVEL,
                    correlation_id=corr_id,
                    payload=None,
                    error_code=f"HTTP_{exc.status_code}",
                    started=started,
                )
            return self._envelope(
                status=ConnectorStatus.ERRO,
                correlation_id=corr_id,
                payload=None,
                error_code=f"HTTP_{exc.status_code}",
                started=started,
            )
        except (ValueError, ConnectorError):
            return self._envelope(
                status=ConnectorStatus.ERRO,
                correlation_id=corr_id,
                payload=None,
                error_code="INVALID_UPSTREAM_PAYLOAD",
                started=started,
            )
        except Exception:
            self.circuit_breaker.record_failure()
            return self._envelope(
                status=ConnectorStatus.ERRO,
                correlation_id=corr_id,
                payload=None,
                error_code="CONNECTOR_EXCEPTION",
                started=started,
            )


class OsmNominatimProvider(BaseOsintProvider):
    """OpenStreetMap Nominatim geographic search with explicit User-Agent and global >=1 req/s limit."""

    provider_name = "osm_nominatim"

    def __init__(
        self,
        *,
        rate_limiter: GlobalRateLimiter | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        # Always defaults to process-wide shared limiter across all instances.
        self._rate_limiter = rate_limiter if rate_limiter is not None else _NOMINATIM_GLOBAL_LIMITER

    def _extra_preflight(self) -> str | None:
        ua = self.settings.user_agent.strip()
        if not ua or len(ua) < 8:
            return "USER_AGENT_NOT_CONFIGURED"
        return None

    def _acquire_rate_limit(self) -> bool:
        return self._rate_limiter.try_acquire(
            now=self._monotonic_clock(),
            min_interval_seconds=self.settings.nominatim_min_interval_seconds,
        )

    def _build_request(self, query: str, limit: int) -> tuple[str, str]:
        source_url = f"{self.base_url}/search"
        qs = urllib.parse.urlencode(
            {"q": query, "format": "jsonv2", "limit": str(limit), "addressdetails": "0"}
        )
        return source_url, f"{source_url}?{qs}"

    def _map_response(self, body: Any, *, query: str, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        _ = query
        if not isinstance(body, list):
            raise ValueError("Resposta Nominatim deve ser uma lista JSON.")
        items: list[dict[str, Any]] = []
        for entry in body[:limit]:
            if not isinstance(entry, dict):
                raise ValueError("Elemento Nominatim inválido.")
            display_name = entry.get("display_name")
            lat = entry.get("lat")
            lon = entry.get("lon")
            if not isinstance(display_name, str) or not display_name.strip() or lat is None or lon is None:
                raise ValueError("Campos geográficos obrigatórios em falta.")
            try:
                lat_f = float(lat)
                lon_f = float(lon)
            except (TypeError, ValueError) as exc:
                raise ValueError("Coordenadas inválidas.") from exc
            if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lon_f <= 180.0):
                raise ValueError("Coordenadas fora do intervalo válido.")
            items.append(
                {
                    "place_id": str(entry.get("place_id", ""))[:64],
                    "osm_type": str(entry.get("osm_type", ""))[:24],
                    "display_name": redact_pii_text(display_name),
                    "lat": round(lat_f, 6),
                    "lon": round(lon_f, 6),
                    "category": str(entry.get("category") or entry.get("class") or "place")[:64],
                    "type": str(entry.get("type") or "")[:64],
                }
            )
        return items, None


class RdapNetworkProvider(BaseOsintProvider):
    """RDAP technical registry lookup for public domains and public IP blocks (contacts/PII stripped)."""

    provider_name = "rdap_network"

    def _build_request(self, query: str, limit: int) -> tuple[str, str]:
        _ = limit
        target = query.strip().lower()
        try:
            ip_obj = ipaddress.ip_address(target)
        except ValueError:
            if not _DOMAIN_RE.match(target):
                raise ValueError("Consulta RDAP deve ser um domínio público ou IP público válido.")
            url = f"{self.base_url}/domain/{urllib.parse.quote(target, safe='')}"
            return url, url

        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError("Blocos IP privados/reservados não permitidos em consulta RDAP pública.")
        url = f"{self.base_url}/ip/{urllib.parse.quote(str(ip_obj), safe='')}"
        return url, url

    def _map_response(self, body: Any, *, query: str, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        _ = (query, limit)
        if not isinstance(body, dict):
            raise ValueError("Resposta RDAP deve ser um objecto JSON.")
        obj_class = body.get("objectClassName")
        if obj_class not in ("domain", "ip network"):
            raise ValueError("Classe RDAP não suportada.")

        source_ts: str | None = None
        events_out: dict[str, str] = {}
        raw_events = body.get("events")
        if isinstance(raw_events, list):
            for ev in raw_events:
                if not isinstance(ev, dict):
                    continue
                action = ev.get("eventAction")
                date_str = _normalize_source_timestamp(ev.get("eventDate"))
                if isinstance(action, str) and date_str and action in ("registration", "last changed", "expiration"):
                    events_out[action] = date_str
                    if action == "last changed":
                        source_ts = date_str
            if source_ts is None and "registration" in events_out:
                source_ts = events_out["registration"]

        record: dict[str, Any] = {
            "object_class": obj_class,
            "handle": redact_pii_text(str(body.get("handle") or ""), max_len=120),
            "name": redact_pii_text(str(body.get("ldhName") or body.get("name") or ""), max_len=253),
            "status": [str(s)[:40] for s in body.get("status", []) if isinstance(s, str)][:10],
            "events": events_out,
        }
        if obj_class == "ip network":
            for key in ("startAddress", "endAddress", "ipVersion", "country"):
                if isinstance(body.get(key), str):
                    record[key] = body[key].strip()[:64]
        return [record], source_ts


class GdeltEventsProvider(BaseOsintProvider):
    """GDELT DOC API lookup for published public news and events."""

    provider_name = "gdelt_events"

    def _build_request(self, query: str, limit: int) -> tuple[str, str]:
        source_url = f"{self.base_url}/api/v2/doc/doc"
        qs = urllib.parse.urlencode(
            {
                "query": query,
                "mode": "ArtList",
                "format": "json",
                "maxrecords": str(limit),
            }
        )
        return source_url, f"{source_url}?{qs}"

    def _map_response(self, body: Any, *, query: str, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        _ = query
        if not isinstance(body, dict) or not isinstance(body.get("articles"), list):
            raise ValueError("Resposta GDELT inválida (lista 'articles' obrigatória).")
        items: list[dict[str, Any]] = []
        newest_source_ts: str | None = None
        for entry in body["articles"][:limit]:
            if not isinstance(entry, dict):
                raise ValueError("Artigo GDELT inválido.")
            title = entry.get("title")
            url = _safe_public_url(entry.get("url"))
            if not isinstance(title, str) or not title.strip() or not url:
                raise ValueError("Artigo GDELT sem título ou URL pública válida.")
            seendate = _normalize_source_timestamp(entry.get("seendate"))
            if seendate and (newest_source_ts is None or seendate > newest_source_ts):
                newest_source_ts = seendate
            items.append(
                {
                    "title": redact_pii_text(title),
                    "url": url,
                    "domain": str(entry.get("domain") or "")[:120],
                    "language": str(entry.get("language") or "")[:40],
                    "source_country": str(entry.get("sourcecountry") or "")[:64],
                    "published_at": seendate,
                }
            )
        return items, newest_source_ts


class GleifEntitiesProvider(BaseOsintProvider):
    """GLEIF public API lookup for international legal entities (LEI)."""

    provider_name = "gleif_entities"

    def _build_request(self, query: str, limit: int) -> tuple[str, str]:
        cleaned = query.strip().upper()
        if _LEI_RE.match(cleaned):
            url = f"{self.base_url}/api/v1/lei-records/{urllib.parse.quote(cleaned, safe='')}"
            return url, url
        source_url = f"{self.base_url}/api/v1/lei-records"
        qs = urllib.parse.urlencode({"filter[fulltext]": query.strip(), "page[size]": str(limit)})
        return source_url, f"{source_url}?{qs}"

    def _map_response(self, body: Any, *, query: str, limit: int) -> tuple[list[dict[str, Any]], str | None]:
        _ = query
        if not isinstance(body, dict) or "data" not in body:
            raise ValueError("Resposta GLEIF inválida (campo 'data' obrigatório).")
        raw_data = body["data"]
        records = [raw_data] if isinstance(raw_data, dict) else raw_data
        if not isinstance(records, list):
            raise ValueError("Campo 'data' GLEIF inválido.")

        items: list[dict[str, Any]] = []
        newest_source_ts: str | None = None
        for rec in records[:limit]:
            if not isinstance(rec, dict):
                raise ValueError("Registo GLEIF inválido.")
            attrs = rec.get("attributes")
            if not isinstance(attrs, dict):
                raise ValueError("Atributos GLEIF ausentes.")
            entity = attrs.get("entity") if isinstance(attrs.get("entity"), dict) else {}
            legal_name_obj = entity.get("legalName") if isinstance(entity.get("legalName"), dict) else {}
            hq = entity.get("headquartersAddress") if isinstance(entity.get("headquartersAddress"), dict) else {}
            registration = attrs.get("registration") if isinstance(attrs.get("registration"), dict) else {}
            lei = str(attrs.get("lei") or rec.get("id") or "").strip().upper()
            legal_name = legal_name_obj.get("name")
            if not _LEI_RE.match(lei) or not isinstance(legal_name, str) or not legal_name.strip():
                raise ValueError("LEI ou denominação legal ausentes.")

            last_update = _normalize_source_timestamp(registration.get("lastUpdateDate"))
            if last_update and (newest_source_ts is None or last_update > newest_source_ts):
                newest_source_ts = last_update

            items.append(
                {
                    "lei": lei,
                    "legal_name": redact_pii_text(legal_name),
                    "jurisdiction": str(entity.get("jurisdiction") or "")[:32],
                    "entity_status": str(entity.get("status") or "")[:40],
                    "registration_status": str(registration.get("status") or "")[:40],
                    "country": str(hq.get("country") or "")[:16],
                    "city": redact_pii_text(str(hq.get("city") or ""), max_len=120),
                }
            )
        return items, newest_source_ts
