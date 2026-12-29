"""SINSE 2.0 — Geospatial capability contract loader and fail-closed evaluator (Phase G2).

Note: Runtime flag values live exclusively in `backend/app/config.py` (`Settings`).
`schemas/contracts/geo.v1.json` is strictly a declarative capability contract.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from .domain import (
    TERRITORIAL_DATASET_VERSION,
    TERRITORIAL_GEOMETRY_STATUS,
    TERRITORIAL_SRID,
    assert_no_coordinate_leak_in_audit,
)

GEO_CONTRACT_PATH = (
    Path(__file__).resolve().parents[3] / "schemas" / "contracts" / "geo.v1.json"
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ALLOWED_SOURCE_STATUSES: frozenset[str] = frozenset({"PROVISIONAL_DERIVED", "OFFICIAL_IGCA"})
_MAX_GPS_ACCURACY_LIMIT_METERS = 5000.0


def load_geo_capability_contract() -> dict[str, Any]:
    with GEO_CONTRACT_PATH.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    meta = data.get("x-sinse-geo-meta")
    if not isinstance(meta, dict):
        raise ValueError("Contrato geo.v1.json inválido: 'x-sinse-geo-meta' em falta.")
    seed_ref = meta.get("seedReference", {})
    if seed_ref.get("datasetVersion") != TERRITORIAL_DATASET_VERSION:
        raise ValueError(
            "Contrato geo.v1.json diverge do datasetVersion da sementeira G1."
        )
    if seed_ref.get("geometryStatus") != TERRITORIAL_GEOMETRY_STATUS:
        raise ValueError(
            "Contrato geo.v1.json diverge do geometryStatus da sementeira G1."
        )
    if seed_ref.get("srid") != TERRITORIAL_SRID:
        raise ValueError("Contrato geo.v1.json diverge do SRID da sementeira G1.")
    return data


GEO_CONTRACT: dict[str, Any] = load_geo_capability_contract()
GEO_CONTRACT_META: dict[str, Any] = GEO_CONTRACT["x-sinse-geo-meta"]
GEO_CONTRACT_VERSION: str = str(GEO_CONTRACT_META["contractVersion"])
GEO_CONTRACT_ID: str = str(GEO_CONTRACT_META["contractId"])
GEO_OFFICIAL_JURISDICTION_ORIGINS: frozenset[str] = frozenset(
    GEO_CONTRACT_META["provenance"]["officialJurisdictionOrigins"]
)
GEO_PROHIBITED_JURISDICTION_ORIGINS: frozenset[str] = frozenset(
    GEO_CONTRACT_META["provenance"]["prohibitedJurisdictionOrigins"]
)
GEO_PROVISIONAL_MARKERS: tuple[str, ...] = tuple(
    str(m).lower() for m in GEO_CONTRACT_META["provenance"]["provisionalDatasetMarkers"]
)
GEO_CAPABILITY_KEYS: tuple[str, ...] = tuple(GEO_CONTRACT_META["capabilities"].keys())


@dataclass(frozen=True)
class GeoConfigInput:
    """Explicit runtime flag snapshot supplied by `backend/app/config.py`."""

    geo_enabled: bool = False
    geo_catalog_enabled: bool = False
    geo_visual_projection_enabled: bool = False
    geo_jurisdiction_enabled: bool = False
    geo_external_tiles_enabled: bool = False
    geo_gps_capture_enabled: bool = False
    geo_source_status: str = "PROVISIONAL_DERIVED"
    geo_dataset_version: str = ""
    geo_dataset_checksum_sha256: str = ""
    geo_tiles_provider_id: str = ""
    geo_tiles_license_ref: str = ""
    geo_gps_max_accuracy_meters: float = 0.0


@dataclass(frozen=True)
class GeoRuntimeState:
    """Validated, fail-closed capability state with zero raw coordinates."""

    contract_version: str
    geo_enabled: bool
    source_status: str
    dataset_version: str | None
    capabilities: Mapping[str, bool]
    jurisdiction_available: bool
    authoritative_jurisdiction_allowed: bool
    validation_errors: tuple[str, ...]
    error_code: str | None

    def to_audit_summary(self) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "contract_version": self.contract_version,
            "geo_enabled": self.geo_enabled,
            "source_status": self.source_status,
            "dataset_version": self.dataset_version,
            "capabilities": dict(self.capabilities),
            "jurisdiction_available": self.jurisdiction_available,
            "authoritative_jurisdiction_allowed": self.authoritative_jurisdiction_allowed,
            "error_code": self.error_code,
        }
        assert_no_coordinate_leak_in_audit(summary)
        return summary


def is_origin_allowed_for_jurisdiction(origin: str) -> bool:
    """Strictly allows only OFFICIAL_IGCA; blocks PROVISIONAL_DERIVED and all non-official origins."""
    if not isinstance(origin, str):
        return False
    norm = origin.strip().upper()
    if norm in GEO_PROHIBITED_JURISDICTION_ORIGINS:
        return False
    return norm in GEO_OFFICIAL_JURISDICTION_ORIGINS


def assert_origin_allowed_for_jurisdiction(origin: str) -> None:
    if not is_origin_allowed_for_jurisdiction(origin):
        raise ValueError(
            f"Origem geoespacial proibida para jurisdição/autorização/decisão administrativa: {origin!r}."
        )


def _is_provisional_dataset_version(version: str) -> bool:
    norm = version.strip().lower()
    return any(marker in norm for marker in GEO_PROVISIONAL_MARKERS)


def validate_geo_config(cfg: GeoConfigInput) -> list[str]:
    """Validate flag types, dependencies, and contradictions atomically (no partial activation)."""
    errors: list[str] = []

    bool_fields = (
        ("GEO_ENABLED", cfg.geo_enabled),
        ("GEO_CATALOG_ENABLED", cfg.geo_catalog_enabled),
        ("GEO_VISUAL_PROJECTION_ENABLED", cfg.geo_visual_projection_enabled),
        ("GEO_JURISDICTION_ENABLED", cfg.geo_jurisdiction_enabled),
        ("GEO_EXTERNAL_TILES_ENABLED", cfg.geo_external_tiles_enabled),
        ("GEO_GPS_CAPTURE_ENABLED", cfg.geo_gps_capture_enabled),
    )
    for name, val in bool_fields:
        if not isinstance(val, bool):
            errors.append(f"{name} deve ser booleano.")

    if not isinstance(cfg.geo_source_status, str):
        errors.append("GEO_SOURCE_STATUS deve ser string.")
        return errors

    source_status = cfg.geo_source_status.strip().upper()
    if source_status not in _ALLOWED_SOURCE_STATUSES:
        errors.append(
            f"GEO_SOURCE_STATUS inválido: {cfg.geo_source_status!r}. Permitidos: PROVISIONAL_DERIVED, OFFICIAL_IGCA."
        )

    dataset_version = (cfg.geo_dataset_version or "").strip()
    checksum = (cfg.geo_dataset_checksum_sha256 or "").strip()
    provider_id = (cfg.geo_tiles_provider_id or "").strip()
    license_ref = (cfg.geo_tiles_license_ref or "").strip()

    if isinstance(cfg.geo_gps_max_accuracy_meters, bool) or not math.isfinite(
        cfg.geo_gps_max_accuracy_meters
    ):
        errors.append("GEO_GPS_MAX_ACCURACY_METERS deve ser numérico finito.")
    elif cfg.geo_gps_max_accuracy_meters < 0.0:
        errors.append("GEO_GPS_MAX_ACCURACY_METERS não pode ser negativo.")

    any_subflag = any(
        val
        for name, val in bool_fields
        if name != "GEO_ENABLED" and isinstance(val, bool)
    )
    if cfg.geo_enabled is False and any_subflag:
        errors.append(
            "Configuração contraditória: subflags GEO_* activas enquanto GEO_ENABLED=false."
        )

    if source_status == "OFFICIAL_IGCA":
        if not dataset_version:
            errors.append("GEO_DATASET_VERSION obrigatório quando GEO_SOURCE_STATUS=OFFICIAL_IGCA.")
        elif _is_provisional_dataset_version(dataset_version):
            errors.append(
                "Promoção implícita bloqueada: dataset provisório não pode ser marcado como OFFICIAL_IGCA."
            )
        if not checksum or not _SHA256_HEX_RE.match(checksum):
            errors.append(
                "GEO_DATASET_CHECKSUM_SHA256 inválido (exige 64 hexadecimais) para OFFICIAL_IGCA."
            )
    elif checksum and not _SHA256_HEX_RE.match(checksum):
        errors.append("GEO_DATASET_CHECKSUM_SHA256 inválido (exige 64 hexadecimais).")

    if cfg.geo_visual_projection_enabled and not cfg.geo_catalog_enabled:
        errors.append(
            "GEO_VISUAL_PROJECTION_ENABLED requer GEO_CATALOG_ENABLED=true."
        )

    if cfg.geo_jurisdiction_enabled:
        if not is_origin_allowed_for_jurisdiction(source_status):
            errors.append(
                "GEO_JURISDICTION_ENABLED bloqueado: PROVISIONAL_DERIVED nunca entra em jurisdição ou decisão administrativa."
            )
        if not dataset_version:
            errors.append("GEO_JURISDICTION_ENABLED requer GEO_DATASET_VERSION oficial.")
        elif _is_provisional_dataset_version(dataset_version):
            errors.append(
                "GEO_JURISDICTION_ENABLED bloqueado: dataset provisório rejeitado."
            )
        if not checksum or not _SHA256_HEX_RE.match(checksum):
            errors.append(
                "GEO_JURISDICTION_ENABLED requer GEO_DATASET_CHECKSUM_SHA256 válido (64 hex)."
            )

    if cfg.geo_external_tiles_enabled:
        if not provider_id:
            errors.append("GEO_EXTERNAL_TILES_ENABLED requer GEO_TILES_PROVIDER_ID.")
        if not license_ref:
            errors.append("GEO_EXTERNAL_TILES_ENABLED requer GEO_TILES_LICENSE_REF.")

    if cfg.geo_gps_capture_enabled:
        if (
            isinstance(cfg.geo_gps_max_accuracy_meters, bool)
            or not math.isfinite(cfg.geo_gps_max_accuracy_meters)
            or cfg.geo_gps_max_accuracy_meters <= 0.0
            or cfg.geo_gps_max_accuracy_meters > _MAX_GPS_ACCURACY_LIMIT_METERS
        ):
            errors.append(
                f"GEO_GPS_CAPTURE_ENABLED requer GEO_GPS_MAX_ACCURACY_METERS em (0, {_MAX_GPS_ACCURACY_LIMIT_METERS}]."
            )

    return errors


def _disabled_state(
    *,
    source_status: str = "PROVISIONAL_DERIVED",
    errors: tuple[str, ...] = (),
    error_code: str | None = None,
) -> GeoRuntimeState:
    return GeoRuntimeState(
        contract_version=GEO_CONTRACT_VERSION,
        geo_enabled=False,
        source_status=source_status if source_status in _ALLOWED_SOURCE_STATUSES else "UNAVAILABLE",
        dataset_version=None,
        capabilities={key: False for key in GEO_CAPABILITY_KEYS},
        jurisdiction_available=False,
        authoritative_jurisdiction_allowed=False,
        validation_errors=errors,
        error_code=error_code,
    )


def evaluate_geo_capabilities(cfg: GeoConfigInput) -> GeoRuntimeState:
    """Evaluate validated capability state atomically; any error yields fully disabled state."""
    errors = validate_geo_config(cfg)
    raw_status = cfg.geo_source_status.strip().upper() if isinstance(cfg.geo_source_status, str) else "UNAVAILABLE"
    if errors:
        return _disabled_state(
            source_status=raw_status,
            errors=tuple(errors),
            error_code="GEO_CONFIG_INVALID",
        )
    if not cfg.geo_enabled:
        return _disabled_state(
            source_status=raw_status,
            errors=(),
            error_code=None,
        )

    official_ok = (
        is_origin_allowed_for_jurisdiction(raw_status)
        and bool(cfg.geo_dataset_version.strip())
        and not _is_provisional_dataset_version(cfg.geo_dataset_version)
        and bool(_SHA256_HEX_RE.match(cfg.geo_dataset_checksum_sha256.strip()))
    )
    jurisdiction_active = bool(cfg.geo_jurisdiction_enabled and official_ok)
    resolved_dataset = (
        cfg.geo_dataset_version.strip()
        if cfg.geo_dataset_version.strip()
        else TERRITORIAL_DATASET_VERSION
    )

    caps = {
        "territorial_catalog_read": bool(cfg.geo_catalog_enabled),
        "svg_visual_projection": bool(cfg.geo_visual_projection_enabled),
        "jurisdictional_resolution": jurisdiction_active,
        "external_tiles": bool(cfg.geo_external_tiles_enabled),
        "gps_capture": bool(cfg.geo_gps_capture_enabled),
    }

    return GeoRuntimeState(
        contract_version=GEO_CONTRACT_VERSION,
        geo_enabled=True,
        source_status=raw_status,
        dataset_version=resolved_dataset,
        capabilities=caps,
        jurisdiction_available=jurisdiction_active,
        authoritative_jurisdiction_allowed=official_ok,
        validation_errors=(),
        error_code=None,
    )


def safe_resolve_geo_runtime_state(
    loader: Callable[[], GeoConfigInput],
) -> GeoRuntimeState:
    """Fail-closed wrapper: configuration/validation exceptions keep geo layer completely disabled."""
    try:
        cfg = loader()
    except Exception:
        return _disabled_state(
            source_status="UNAVAILABLE",
            errors=("Falha de validação/carregamento da configuração geoespacial.",),
            error_code="GEO_CONFIG_LOAD_FAILED",
        )
    return evaluate_geo_capabilities(cfg)


@dataclass(frozen=True)
class GeoVisualFallbackState:
    """Non-blocking visual rendering state with graceful local vector fallback."""

    runtime: GeoRuntimeState
    visual_fallback_active: bool
    fallback_mode: str
    fallback_warnings: tuple[str, ...]
    tile_layer_mode: str


def resolve_visual_geo_fallback_state(cfg: GeoConfigInput) -> GeoVisualFallbackState:
    """Resolve visual projection state without blocking local rendering on checksum/tile warnings.

    Authoritative jurisdiction remains strictly gated by `evaluate_geo_capabilities`
    (requiring verified `OFFICIAL_IGCA` metadata + valid SHA-256 checksum).
    """
    strict = evaluate_geo_capabilities(cfg)
    if strict.geo_enabled and strict.error_code is None:
        return GeoVisualFallbackState(
            runtime=strict,
            visual_fallback_active=False,
            fallback_mode="none",
            fallback_warnings=(),
            tile_layer_mode="external-licensed" if strict.capabilities["external_tiles"] else "local-vector",
        )

    if cfg.geo_enabled is True and cfg.geo_visual_projection_enabled is True:
        warnings = list(strict.validation_errors)
        gps_ok = (
            cfg.geo_gps_capture_enabled is True
            and not isinstance(cfg.geo_gps_max_accuracy_meters, bool)
            and math.isfinite(cfg.geo_gps_max_accuracy_meters)
            and 0.0 < cfg.geo_gps_max_accuracy_meters <= _MAX_GPS_ACCURACY_LIMIT_METERS
        )
        has_tiles_config = (
            cfg.geo_external_tiles_enabled is True
            and bool(cfg.geo_tiles_provider_id.strip())
            and bool(cfg.geo_tiles_license_ref.strip())
        )
        if cfg.geo_external_tiles_enabled is True and not has_tiles_config:
            warnings.append("Tiles externos sem metadados completos: fallback vectorial local activo.")

        fallback_runtime = GeoRuntimeState(
            contract_version=GEO_CONTRACT_VERSION,
            geo_enabled=True,
            source_status="PROVISIONAL_DERIVED",
            dataset_version=TERRITORIAL_DATASET_VERSION,
            capabilities={
                "territorial_catalog_read": True,
                "svg_visual_projection": True,
                "jurisdictional_resolution": False,
                "external_tiles": has_tiles_config,
                "gps_capture": gps_ok,
            },
            jurisdiction_available=False,
            authoritative_jurisdiction_allowed=False,
            validation_errors=strict.validation_errors,
            error_code=None,
        )
        return GeoVisualFallbackState(
            runtime=fallback_runtime,
            visual_fallback_active=True,
            fallback_mode="local-vector-osm-fallback",
            fallback_warnings=tuple(warnings) if warnings else ("Fallback visual local activo.",),
            tile_layer_mode="external-licensed" if has_tiles_config else "local-vector",
        )

    return GeoVisualFallbackState(
        runtime=strict,
        visual_fallback_active=False,
        fallback_mode="none",
        fallback_warnings=(),
        tile_layer_mode="local-vector",
    )
