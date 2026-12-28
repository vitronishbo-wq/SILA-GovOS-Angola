"""SINSE 2.0 — Neutral geospatial ports (Protocols).

Vendor-neutral: zero IGCA HTTP clients, PostGIS/SQLAlchemy/GeoAlchemy2 drivers,
Google Maps, OSM Nominatim, or Firestore dependencies.
"""

from __future__ import annotations

from typing import Any, Protocol, Sequence

from .domain import (
    Commune,
    GeoAuthzRef,
    GeoCoordinateSample,
    GeoProvenance,
    Municipality,
    Province,
    SpatialObservation,
)


class TerritorialCatalogPort(Protocol):
    """Official territorial catalog source (e.g., IGCA package, PostGIS geo_ref)."""

    def list_provinces(
        self,
        *,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Province], int, GeoProvenance]: ...

    def list_municipalities(
        self,
        *,
        province_id: str | None = None,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Municipality], int, GeoProvenance]: ...

    def list_communes(
        self,
        *,
        province_id: str | None = None,
        municipality_id: str | None = None,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Commune], int, GeoProvenance]: ...


class JurisdictionalResolverPort(Protocol):
    """Authoritative server-side containment resolver (e.g., PostGIS ST_Covers on geo_ref)."""

    def resolve_coordinate(
        self,
        *,
        latitude: float,
        longitude: float,
        srid: str = "EPSG:4326",
        as_of_date: str | None = None,
    ) -> tuple[Sequence[dict[str, Any]], GeoProvenance]: ...


class SpatialObservationRepositoryPort(Protocol):
    """Isolated operational observations repository (`geo_ops`)."""

    def save_observation(self, observation: SpatialObservation) -> SpatialObservation: ...

    def list_observations(
        self,
        *,
        authz: GeoAuthzRef,
        province_id: str | None = None,
        include_synthetic: bool = False,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[SpatialObservation], int]: ...


class TileLayerProviderPort(Protocol):
    """Vendor-neutral licensed road/satellite tile layers contract (fail-closed)."""

    def list_available_layers(self) -> Sequence[dict[str, Any]]: ...


class GeocodingProviderPort(Protocol):
    """Vendor-neutral forward geocoding contract."""

    def geocode(
        self,
        *,
        text: str,
        limit: int,
        correlation_id: str,
    ) -> tuple[Sequence[dict[str, Any]], GeoProvenance]: ...


class DeviceLocationPort(Protocol):
    """Consent-only one-shot GPS capture contract."""

    def check_authorization(self) -> str: ...

    def capture_once(
        self,
        *,
        max_acceptable_accuracy_meters: float,
        timeout_ms: int,
        authorization_ref: str,
    ) -> GeoCoordinateSample: ...
