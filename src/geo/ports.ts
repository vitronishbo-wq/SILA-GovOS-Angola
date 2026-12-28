/**
 * SINSE 2.0 — Neutral hexagonal ports for geospatial integration.
 * Vendor-neutral: zero IGCA HTTP clients, Google Maps, Leaflet/MapLibre, PostGIS, or Firestore imports.
 */

import type {
  AdminLevel,
  Commune,
  GeoAuthzRef,
  GeoCoordinateSample,
  GeoProvenance,
  Municipality,
  OfficialProvinceId,
  Province,
  SpatialObservation,
} from './domain/geography.ts';

export interface TerritorialCatalogPage<T> {
  items: readonly T[];
  total: number;
  provenance: GeoProvenance;
}

/** Neutral port for official territorial catalog sources (e.g., IGCA package, PostGIS geo_ref). */
export interface TerritorialCatalogPort {
  listProvinces(options?: {
    asOfDate?: string;
    datasetVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<TerritorialCatalogPage<Province>>;

  listMunicipalities(options?: {
    provinceId?: OfficialProvinceId;
    asOfDate?: string;
    datasetVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<TerritorialCatalogPage<Municipality>>;

  listCommunes(options?: {
    provinceId?: OfficialProvinceId;
    municipalityId?: string;
    asOfDate?: string;
    datasetVersion?: string;
    limit?: number;
    offset?: number;
  }): Promise<TerritorialCatalogPage<Commune>>;
}

export interface JurisdictionalMatch {
  unitCode: string;
  provinceId: OfficialProvinceId;
  adminLevel: AdminLevel;
  datasetVersion: string;
  authoritative: boolean;
}

/**
 * Authoritative server-side spatial containment contract (e.g., PostGIS ST_Covers on geo_ref).
 * Strictly separated from client-side SVG visual helpers.
 */
export interface JurisdictionalResolverPort {
  resolveCoordinate(input: {
    latitude: number;
    longitude: number;
    srid: 'EPSG:4326';
    asOfDate?: string;
  }): Promise<{
    matches: readonly JurisdictionalMatch[];
    provenance: GeoProvenance;
  }>;
}

/** Isolated operational observations repository contract (`geo_ops`). */
export interface SpatialObservationRepositoryPort {
  saveObservation(observation: SpatialObservation): Promise<SpatialObservation>;
  listObservations(query: {
    authz: Pick<GeoAuthzRef, 'tenantId' | 'classificationRank' | 'compartmentId'>;
    provinceId?: OfficialProvinceId;
    includeSynthetic?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<{ items: readonly SpatialObservation[]; total: number }>;
}

export interface TileLayerDescriptor {
  layerId: string;
  kind: 'roads' | 'satellite' | 'topographic';
  label: string;
  attribution: string;
  licenseValid: boolean;
  enabled: boolean;
  minZoom: number;
  maxZoom: number;
  urlTemplate: string | null;
  unavailableReason: string | null;
}

/** Vendor-neutral port for licensed road/satellite tile layers (fail-closed when disabled/unlicensed). */
export interface TileLayerProviderPort {
  listAvailableLayers(): Promise<readonly TileLayerDescriptor[]>;
}

/** Vendor-neutral forward geocoding port (replaces hard coupling to any external geocoder). */
export interface GeocodingProviderPort {
  geocode(query: {
    text: string;
    limit: number;
    correlationId: string;
  }): Promise<{
    items: ReadonlyArray<{
      label: string;
      latitude: number;
      longitude: number;
      srid: 'EPSG:4326';
      sourceId: string;
    }>;
    provenance: GeoProvenance;
  }>;
}

/** Consent-only one-shot GPS capture port (never continuous background tracking). */
export interface DeviceLocationPort {
  checkAuthorization(): Promise<'granted' | 'prompt' | 'denied' | 'unsupported'>;
  captureOnce(options: {
    maxAcceptableAccuracyMeters: number;
    timeoutMs: number;
    authorizationRef: string;
  }): Promise<GeoCoordinateSample>;
}
