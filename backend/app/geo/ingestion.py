"""SINSE 2.0 — Pure geospatial ingestion & input validator (Phase G3).

Technology-agnostic: zero DB drivers, zero PostGIS/SQLAlchemy/GeoAlchemy2, zero FastAPI/Pydantic.
Enforces explicit SRID, WGS84 bbox, bitemporal window, SHA-256 checksum, and provenance rules
without inventing IGCA official codes, SRIDs, or coordinates.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .config import is_origin_allowed_for_jurisdiction, _is_provisional_dataset_version
from .domain import (
    OFFICIAL_PROVINCE_CODE_SET,
    OFFICIAL_PROVINCE_ID_SET,
    TERRITORIAL_SRID,
    GeoProvenance,
    validate_temporal_validity,
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SUPPORTED_SRIDS: frozenset[str] = frozenset({TERRITORIAL_SRID})


class GeoValidationError(ValueError):
    """Raised when geospatial input, provenance, bbox, SRID, or manifest fails validation."""

    def __init__(self, message: str, *, code: str = "GEO_VALIDATION_ERROR", details: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.code = code
        self.details = tuple(details)


class GeoJurisdictionUnavailableError(RuntimeError):
    """Raised fail-closed when authoritative jurisdiction resolution is unavailable or blocked."""

    def __init__(self, message: str, *, code: str = "GEO_JURISDICTION_UNAVAILABLE") -> None:
        super().__init__(message)
        self.code = code


class GeoPersistenceUnavailableError(RuntimeError):
    """Raised fail-closed when the isolated geo persistence layer is unavailable or fails."""

    def __init__(self, message: str, *, code: str = "GEO_PERSISTENCE_UNAVAILABLE") -> None:
        super().__init__(message)
        self.code = code


def validate_srid(srid: str | None) -> str:
    """Strictly validates SRID against the supported domain SRID (no invented official SRIDs)."""
    if not isinstance(srid, str) or not srid.strip():
        raise GeoValidationError("SRID obrigatório.", code="GEO_INVALID_SRID")
    normalized = srid.strip().upper()
    if normalized not in _SUPPORTED_SRIDS:
        raise GeoValidationError(
            f"SRID não suportado: {srid!r}. Permitido: {', '.join(sorted(_SUPPORTED_SRIDS))}.",
            code="GEO_INVALID_SRID",
        )
    return normalized


def validate_wgs84_point(latitude: object, longitude: object) -> tuple[float, float]:
    """Strictly validates finite non-boolean WGS84 latitude/longitude."""
    if isinstance(latitude, bool) or not isinstance(latitude, (int, float)) or not math.isfinite(latitude):
        raise GeoValidationError("Latitude inválida (exige número finito).", code="GEO_INVALID_COORDINATE")
    if isinstance(longitude, bool) or not isinstance(longitude, (int, float)) or not math.isfinite(longitude):
        raise GeoValidationError("Longitude inválida (exige número finito).", code="GEO_INVALID_COORDINATE")
    lat = float(latitude)
    lon = float(longitude)
    if lat < -90.0 or lat > 90.0:
        raise GeoValidationError("Latitude fora do intervalo WGS84 [-90, 90].", code="GEO_INVALID_COORDINATE")
    if lon < -180.0 or lon > 180.0:
        raise GeoValidationError("Longitude fora do intervalo WGS84 [-180, 180].", code="GEO_INVALID_COORDINATE")
    return (lat, lon)


def validate_bbox(
    min_lat: object,
    max_lat: object,
    min_lon: object,
    max_lon: object,
) -> tuple[float, float, float, float]:
    """Strictly validates a WGS84 bounding box (finite, non-boolean, min < max)."""
    min_lat_f, min_lon_f = validate_wgs84_point(min_lat, min_lon)
    max_lat_f, max_lon_f = validate_wgs84_point(max_lat, max_lon)
    if min_lat_f >= max_lat_f:
        raise GeoValidationError("bbox inválido: min_lat deve ser < max_lat.", code="GEO_INVALID_BBOX")
    if min_lon_f >= max_lon_f:
        raise GeoValidationError("bbox inválido: min_lon deve ser < max_lon.", code="GEO_INVALID_BBOX")
    return (min_lat_f, max_lat_f, min_lon_f, max_lon_f)


def validate_sha256_checksum(checksum: str | None, *, required: bool = False) -> str | None:
    """Validates optional or required 64-hex SHA-256 checksum."""
    if checksum is None or (isinstance(checksum, str) and not checksum.strip()):
        if required:
            raise GeoValidationError(
                "Checksum SHA-256 obrigatório (64 hexadecimais).",
                code="GEO_INVALID_CHECKSUM",
            )
        return None
    if not isinstance(checksum, str) or not _SHA256_HEX_RE.match(checksum.strip()):
        raise GeoValidationError(
            "Checksum SHA-256 inválido (exige exactamente 64 caracteres hexadecimais).",
            code="GEO_INVALID_CHECKSUM",
        )
    return checksum.strip().lower()


def validate_bitemporal_window(
    valid_from: str,
    valid_to: str | None = None,
    *,
    as_of_date: str | None = None,
) -> list[str]:
    """Validates valid_from/valid_to dates and optional as_of_date query filter."""
    errors: list[str] = []
    if not isinstance(valid_from, str):
        errors.append("valid_from deve ser string ISO YYYY-MM-DD.")
    else:
        errors.extend(validate_temporal_validity(valid_from, valid_to))
    if as_of_date is not None:
        if not isinstance(as_of_date, str):
            errors.append("as_of_date deve ser string ISO YYYY-MM-DD.")
        else:
            errors.extend(validate_temporal_validity(as_of_date, None))
    return errors


def validate_provenance_for_ingestion(
    provenance: GeoProvenance,
    *,
    require_official_for_jurisdiction: bool = False,
) -> list[str]:
    """Validates provenance metadata for ingestion; blocks implicit promotion of provisional data."""
    errors: list[str] = []
    if not isinstance(provenance.origin, str) or not provenance.origin.strip():
        errors.append("provenance.origin obrigatório.")
    if not isinstance(provenance.source_id, str) or not provenance.source_id.strip():
        errors.append("provenance.source_id obrigatório.")
    if not isinstance(provenance.dataset_version, str) or not provenance.dataset_version.strip():
        errors.append("provenance.dataset_version obrigatório.")

    try:
        validate_srid(provenance.srid)
    except GeoValidationError as exc:
        errors.append(str(exc))

    norm_origin = provenance.origin.strip().upper() if isinstance(provenance.origin, str) else ""
    is_official = is_origin_allowed_for_jurisdiction(norm_origin)

    if is_official:
        if provenance.is_synthetic:
            errors.append("Fonte OFFICIAL_IGCA não pode ser marcada como sintética (is_synthetic=True).")
        if isinstance(provenance.dataset_version, str) and _is_provisional_dataset_version(
            provenance.dataset_version
        ):
            errors.append(
                "Promoção implícita bloqueada: dataset provisório não pode declarar origem OFFICIAL_IGCA."
            )
        if not isinstance(provenance.diploma_ref, str) or not provenance.diploma_ref.strip():
            errors.append("provenance.diploma_ref obrigatório para origem OFFICIAL_IGCA.")
        try:
            validate_sha256_checksum(provenance.checksum_sha256, required=True)
        except GeoValidationError as exc:
            errors.append(str(exc))
    else:
        if provenance.checksum_sha256:
            try:
                validate_sha256_checksum(provenance.checksum_sha256, required=False)
            except GeoValidationError as exc:
                errors.append(str(exc))
        if require_official_for_jurisdiction:
            errors.append(
                f"Origem {provenance.origin!r} rejeitada para resolução jurisdicional oficial (exige OFFICIAL_IGCA)."
            )

    return errors


def validate_pagination_bounds(limit: int, offset: int, *, max_limit: int = 100) -> tuple[int, int]:
    """Strictly validates bounded read pagination."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > max_limit:
        raise GeoValidationError(
            f"limit inválido (exige inteiro entre 1 e {max_limit}).",
            code="GEO_INVALID_PAGINATION",
        )
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise GeoValidationError(
            "offset inválido (exige inteiro >= 0).",
            code="GEO_INVALID_PAGINATION",
        )
    return (limit, offset)


@dataclass(frozen=True)
class IgcaPackageValidationResult:
    valid: bool
    errors: tuple[str, ...]
    dataset_version: str | None
    checksum_sha256: str | None
    official_ready: bool


def validate_igca_package_manifest(manifest: Mapping[str, Any]) -> IgcaPackageValidationResult:
    """Offline validator for future official IGCA territorial package manifests.

    Strictly rejects missing checksums, provisional markers, unsupported SRIDs,
    invalid bitemporality, missing diploma references, or unknown province IDs/codes.
    """
    errors: list[str] = []
    if not isinstance(manifest, Mapping):
        return IgcaPackageValidationResult(
            valid=False,
            errors=("Manifesto IGCA deve ser um mapeamento.",),
            dataset_version=None,
            checksum_sha256=None,
            official_ready=False,
        )

    origin = str(manifest.get("origin", "")).strip().upper()
    dataset_version = str(manifest.get("dataset_version", "")).strip()
    source_id = str(manifest.get("source_id", "")).strip()
    diploma_ref = str(manifest.get("diploma_ref", "")).strip()
    srid = str(manifest.get("srid", "")).strip()
    raw_checksum = manifest.get("checksum_sha256")
    valid_from = manifest.get("valid_from")
    valid_to = manifest.get("valid_to")
    is_synthetic = bool(manifest.get("is_synthetic", False))

    prov = GeoProvenance(
        origin=origin,
        source_id=source_id,
        dataset_version=dataset_version,
        srid=srid,
        diploma_ref=diploma_ref or None,
        checksum_sha256=raw_checksum if isinstance(raw_checksum, str) else None,
        attribution=str(manifest.get("attribution", "")).strip() or None,
        fetched_at_utc=None,
        is_synthetic=is_synthetic,
    )
    errors.extend(validate_provenance_for_ingestion(prov, require_official_for_jurisdiction=True))

    if isinstance(valid_from, str):
        errors.extend(
            validate_bitemporal_window(
                valid_from,
                valid_to if isinstance(valid_to, str) else None,
            )
        )
    else:
        errors.append("valid_from obrigatório no formato YYYY-MM-DD.")

    bbox = manifest.get("bbox")
    if isinstance(bbox, Mapping):
        try:
            validate_bbox(
                bbox.get("min_lat"),
                bbox.get("max_lat"),
                bbox.get("min_lon"),
                bbox.get("max_lon"),
            )
        except GeoValidationError as exc:
            errors.append(str(exc))
    else:
        errors.append("bbox obrigatório (min_lat, max_lat, min_lon, max_lon).")

    units = manifest.get("units")
    if not isinstance(units, Sequence) or isinstance(units, (str, bytes)) or len(units) == 0:
        errors.append("Lista 'units' obrigatória e não vazia.")
    else:
        seen_ids: set[str] = set()
        for idx, unit in enumerate(units):
            if not isinstance(unit, Mapping):
                errors.append(f"units[{idx}] deve ser um mapeamento.")
                continue
            uid = str(unit.get("province_id", "")).strip()
            code = str(unit.get("code", "")).strip().upper()
            official_code = unit.get("official_code")
            if uid not in OFFICIAL_PROVINCE_ID_SET:
                errors.append(f"units[{idx}].province_id desconhecido: {uid!r}.")
            if code not in OFFICIAL_PROVINCE_CODE_SET:
                errors.append(f"units[{idx}].code desconhecido: {code!r}.")
            if not isinstance(official_code, str) or not official_code.strip():
                errors.append(f"units[{idx}].official_code oficial obrigatório (não inventar códigos IGCA).")
            if uid in seen_ids:
                errors.append(f"units[{idx}].province_id duplicado: {uid!r}.")
            seen_ids.add(uid)

    normalized_checksum: str | None = None
    if isinstance(raw_checksum, str) and _SHA256_HEX_RE.match(raw_checksum.strip()):
        normalized_checksum = raw_checksum.strip().lower()

    is_valid = len(errors) == 0
    return IgcaPackageValidationResult(
        valid=is_valid,
        errors=tuple(errors),
        dataset_version=dataset_version or None,
        checksum_sha256=normalized_checksum,
        official_ready=is_valid,
    )
