"""SINSE 2.0 — Authoritative jurisdictional resolution service (Phase G3).

Strictly separates pure visual projection from authoritative jurisdiction.
Depends exclusively on domain, config, ingestion, and neutral ports (zero DB/SQL/framework imports).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .config import (
    GeoConfigInput,
    evaluate_geo_capabilities,
    is_origin_allowed_for_jurisdiction,
)
from .domain import (
    GeoProvenance,
    assert_no_coordinate_leak_in_audit,
)
from .ingestion import (
    GeoJurisdictionUnavailableError,
    GeoPersistenceUnavailableError,
    GeoValidationError,
    validate_bitemporal_window,
    validate_provenance_for_ingestion,
    validate_srid,
    validate_wgs84_point,
)
from .ports import JurisdictionalResolverPort

AuditSink = Callable[[dict[str, Any]], None]


@dataclass(frozen=True)
class JurisdictionalResolutionResult:
    """Authoritative containment outcome (strictly backed by OFFICIAL_IGCA provenance)."""

    matches: tuple[Mapping[str, Any], ...]
    provenance: GeoProvenance
    srid: str
    as_of_date: str | None
    authoritative: bool


class JurisdictionalResolutionService:
    """Fail-closed service guarding authoritative ST_Covers resolution behind G2 flags and IGCA provenance."""

    def __init__(
        self,
        *,
        config_loader: Callable[[], GeoConfigInput],
        resolver: JurisdictionalResolverPort | None,
        audit_sink: AuditSink | None = None,
    ) -> None:
        self._config_loader = config_loader
        self._resolver = resolver
        self._audit_sink = audit_sink

    def _emit_audit(
        self,
        *,
        event: str,
        outcome: str,
        reason: str,
        dataset_version: str | None = None,
        origin: str | None = None,
        match_count: int | None = None,
    ) -> None:
        if self._audit_sink is None:
            return
        payload: dict[str, Any] = {
            "event": event,
            "outcome": outcome,
            "reason": reason,
            "dataset_version": dataset_version,
            "origin": origin,
            "match_count": match_count,
        }
        assert_no_coordinate_leak_in_audit(payload)
        self._audit_sink(payload)

    def resolve(
        self,
        *,
        latitude: float,
        longitude: float,
        srid: str = "EPSG:4326",
        as_of_date: str | None = None,
    ) -> JurisdictionalResolutionResult:
        """Resolve authoritative territory containment or fail closed without visual fallback."""
        norm_srid = validate_srid(srid)
        lat, lon = validate_wgs84_point(latitude, longitude)
        if as_of_date is not None:
            temporal_errors = validate_bitemporal_window(as_of_date, None)
            if temporal_errors:
                raise GeoValidationError(
                    "as_of_date inválido para consulta jurisdicional.",
                    code="GEO_INVALID_AS_OF_DATE",
                    details=temporal_errors,
                )

        try:
            cfg = self._config_loader()
            state = evaluate_geo_capabilities(cfg)
        except Exception as exc:
            self._emit_audit(
                event="GEO_JURISDICTION_DENIED",
                outcome="DENIED",
                reason="GEO_CONFIG_LOAD_FAILED",
            )
            raise GeoJurisdictionUnavailableError(
                "Configuração geoespacial indisponível (fail-closed).",
                code="GEO_CONFIG_LOAD_FAILED",
            ) from exc

        if not state.geo_enabled or not state.jurisdiction_available or not state.authoritative_jurisdiction_allowed:
            reason = state.error_code or "GEO_JURISDICTION_DISABLED_OR_PROVISIONAL"
            self._emit_audit(
                event="GEO_JURISDICTION_DENIED",
                outcome="DENIED",
                reason=reason,
                dataset_version=state.dataset_version,
                origin=state.source_status,
            )
            raise GeoJurisdictionUnavailableError(
                "Resolução jurisdicional indisponível: exige GEO_ENABLED=true, GEO_JURISDICTION_ENABLED=true e fonte OFFICIAL_IGCA verificada.",
                code=reason,
            )

        if self._resolver is None:
            self._emit_audit(
                event="GEO_JURISDICTION_DENIED",
                outcome="DENIED",
                reason="GEO_RESOLVER_NOT_CONFIGURED",
                dataset_version=state.dataset_version,
                origin=state.source_status,
            )
            raise GeoJurisdictionUnavailableError(
                "Resolver PostGIS jurisdicional não configurado.",
                code="GEO_RESOLVER_NOT_CONFIGURED",
            )

        try:
            raw_matches, provenance = self._resolver.resolve_coordinate(
                latitude=lat,
                longitude=lon,
                srid=norm_srid,
                as_of_date=as_of_date,
            )
        except (GeoJurisdictionUnavailableError, GeoValidationError):
            raise
        except GeoPersistenceUnavailableError:
            self._emit_audit(
                event="GEO_JURISDICTION_FAILED",
                outcome="ERROR",
                reason="GEO_PERSISTENCE_UNAVAILABLE",
                dataset_version=state.dataset_version,
                origin=state.source_status,
            )
            raise
        except Exception as exc:
            self._emit_audit(
                event="GEO_JURISDICTION_FAILED",
                outcome="ERROR",
                reason="GEO_PERSISTENCE_UNAVAILABLE",
                dataset_version=state.dataset_version,
                origin=state.source_status,
            )
            raise GeoPersistenceUnavailableError(
                "Camada de persistência geoespacial indisponível.",
                code="GEO_PERSISTENCE_UNAVAILABLE",
            ) from exc

        prov_errors = validate_provenance_for_ingestion(
            provenance,
            require_official_for_jurisdiction=True,
        )
        if prov_errors or not is_origin_allowed_for_jurisdiction(provenance.origin):
            self._emit_audit(
                event="GEO_JURISDICTION_DENIED",
                outcome="DENIED",
                reason="GEO_PROVENANCE_NOT_OFFICIAL",
                dataset_version=provenance.dataset_version,
                origin=provenance.origin,
            )
            raise GeoJurisdictionUnavailableError(
                "Resposta rejeitada: proveniência não corresponde a fonte OFFICIAL_IGCA verificada.",
                code="GEO_PROVENANCE_NOT_OFFICIAL",
            )

        matches: tuple[Mapping[str, Any], ...] = tuple(dict(m) for m in raw_matches)
        self._emit_audit(
            event="GEO_JURISDICTION_RESOLVED",
            outcome="ALLOWED",
            reason="OFFICIAL_IGCA_ST_COVERS",
            dataset_version=provenance.dataset_version,
            origin=provenance.origin,
            match_count=len(matches),
        )
        return JurisdictionalResolutionResult(
            matches=matches,
            provenance=provenance,
            srid=norm_srid,
            as_of_date=as_of_date,
            authoritative=True,
        )
