/**
 * SINSE 2.0 — Declarative geospatial capability contract consumer (Phase G2).
 *
 * IMPORTANT:
 * - `schemas/contracts/geo.v1.json` is strictly a capability contract, NOT a second config source.
 * - Runtime flags live exclusively in `backend/app/config.py`.
 * - Functions here evaluate explicit configuration inputs fail-closed with zero partial activation
 *   and block PROVISIONAL_DERIVED from ever entering jurisdiction/authorization decisions.
 */

import rawGeoContract from '../../schemas/contracts/geo.v1.json' with { type: 'json' };
import {
  TERRITORIAL_DATASET_VERSION,
  TERRITORIAL_GEOMETRY_STATUS,
  TERRITORIAL_SRID,
} from './domain/angolaGeography.ts';
import {
  assertNoCoordinateLeakInAudit,
  type GeoTrustOrigin,
} from './domain/geography.ts';

export type GeoCapabilityKey =
  | 'territorial_catalog_read'
  | 'svg_visual_projection'
  | 'jurisdictional_resolution'
  | 'external_tiles'
  | 'gps_capture';

export type GeoSourceStatus = 'PROVISIONAL_DERIVED' | 'OFFICIAL_IGCA';

export interface GeoConfigInput {
  geoEnabled: boolean;
  geoCatalogEnabled: boolean;
  geoVisualProjectionEnabled: boolean;
  geoJurisdictionEnabled: boolean;
  geoExternalTilesEnabled: boolean;
  geoGpsCaptureEnabled: boolean;
  geoSourceStatus: GeoSourceStatus | string;
  geoDatasetVersion: string;
  geoDatasetChecksumSha256: string;
  geoTilesProviderId: string;
  geoTilesLicenseRef: string;
  geoGpsMaxAccuracyMeters: number;
}

export interface GeoRuntimeState {
  contractVersion: string;
  geoEnabled: boolean;
  sourceStatus: string;
  datasetVersion: string | null;
  capabilities: Readonly<Record<GeoCapabilityKey, boolean>>;
  jurisdictionAvailable: boolean;
  authoritativeJurisdictionAllowed: boolean;
  validationErrors: readonly string[];
  errorCode: string | null;
}

const META = rawGeoContract['x-sinse-geo-meta'];
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const ALLOWED_SOURCE_STATUSES: ReadonlySet<string> = new Set([
  'PROVISIONAL_DERIVED',
  'OFFICIAL_IGCA',
]);
const MAX_GPS_ACCURACY_LIMIT_METERS = 5000;

export const GEO_CONTRACT_ID: string = META.contractId;
export const GEO_CONTRACT_VERSION: string = META.contractVersion;
export const GEO_CAPABILITY_KEYS: readonly GeoCapabilityKey[] = Object.freeze(
  Object.keys(META.capabilities) as GeoCapabilityKey[],
);
export const GEO_OFFICIAL_JURISDICTION_ORIGINS: ReadonlySet<string> = new Set(
  META.provenance.officialJurisdictionOrigins,
);
export const GEO_PROHIBITED_JURISDICTION_ORIGINS: ReadonlySet<string> = new Set(
  META.provenance.prohibitedJurisdictionOrigins,
);
export const GEO_PROVISIONAL_MARKERS: readonly string[] = Object.freeze(
  META.provenance.provisionalDatasetMarkers.map((m: string) => m.toLowerCase()),
);

// Verify contract stays aligned with G1 single-source territorial seed.
if (
  META.seedReference.datasetVersion !== TERRITORIAL_DATASET_VERSION ||
  META.seedReference.geometryStatus !== TERRITORIAL_GEOMETRY_STATUS ||
  META.seedReference.srid !== TERRITORIAL_SRID
) {
  throw new Error('Contrato geo.v1.json diverge da sementeira territorial G1.');
}

export function isOriginAllowedForJurisdiction(origin: GeoTrustOrigin | string): boolean {
  if (typeof origin !== 'string') return false;
  const norm = origin.trim().toUpperCase();
  if (GEO_PROHIBITED_JURISDICTION_ORIGINS.has(norm)) return false;
  return GEO_OFFICIAL_JURISDICTION_ORIGINS.has(norm);
}

export function assertOriginAllowedForJurisdiction(origin: GeoTrustOrigin | string): void {
  if (!isOriginAllowedForJurisdiction(origin)) {
    throw new Error(
      `Origem geoespacial proibida para jurisdição/autorização/decisão administrativa: '${String(origin)}'.`,
    );
  }
}

function isProvisionalDatasetVersion(version: string): boolean {
  const norm = version.trim().toLowerCase();
  return GEO_PROVISIONAL_MARKERS.some((marker) => norm.includes(marker));
}

export function validateGeoConfig(cfg: GeoConfigInput): string[] {
  const errors: string[] = [];

  const boolFields: Array<[string, unknown]> = [
    ['GEO_ENABLED', cfg.geoEnabled],
    ['GEO_CATALOG_ENABLED', cfg.geoCatalogEnabled],
    ['GEO_VISUAL_PROJECTION_ENABLED', cfg.geoVisualProjectionEnabled],
    ['GEO_JURISDICTION_ENABLED', cfg.geoJurisdictionEnabled],
    ['GEO_EXTERNAL_TILES_ENABLED', cfg.geoExternalTilesEnabled],
    ['GEO_GPS_CAPTURE_ENABLED', cfg.geoGpsCaptureEnabled],
  ];
  for (const [name, value] of boolFields) {
    if (typeof value !== 'boolean') {
      errors.push(`${name} deve ser booleano.`);
    }
  }

  if (typeof cfg.geoSourceStatus !== 'string') {
    errors.push('GEO_SOURCE_STATUS deve ser string.');
    return errors;
  }

  const sourceStatus = cfg.geoSourceStatus.trim().toUpperCase();
  if (!ALLOWED_SOURCE_STATUSES.has(sourceStatus)) {
    errors.push(
      `GEO_SOURCE_STATUS inválido: '${cfg.geoSourceStatus}'. Permitidos: PROVISIONAL_DERIVED, OFFICIAL_IGCA.`,
    );
  }

  const datasetVersion = (cfg.geoDatasetVersion ?? '').trim();
  const checksum = (cfg.geoDatasetChecksumSha256 ?? '').trim();
  const providerId = (cfg.geoTilesProviderId ?? '').trim();
  const licenseRef = (cfg.geoTilesLicenseRef ?? '').trim();

  if (typeof cfg.geoGpsMaxAccuracyMeters !== 'number' || !Number.isFinite(cfg.geoGpsMaxAccuracyMeters)) {
    errors.push('GEO_GPS_MAX_ACCURACY_METERS deve ser numérico finito.');
  } else if (cfg.geoGpsMaxAccuracyMeters < 0) {
    errors.push('GEO_GPS_MAX_ACCURACY_METERS não pode ser negativo.');
  }

  const anySubflag = boolFields.some(([name, value]) => name !== 'GEO_ENABLED' && value === true);
  if (cfg.geoEnabled === false && anySubflag) {
    errors.push('Configuração contraditória: subflags GEO_* activas enquanto GEO_ENABLED=false.');
  }

  if (sourceStatus === 'OFFICIAL_IGCA') {
    if (!datasetVersion) {
      errors.push('GEO_DATASET_VERSION obrigatório quando GEO_SOURCE_STATUS=OFFICIAL_IGCA.');
    } else if (isProvisionalDatasetVersion(datasetVersion)) {
      errors.push(
        'Promoção implícita bloqueada: dataset provisório não pode ser marcado como OFFICIAL_IGCA.',
      );
    }
    if (!checksum || !SHA256_HEX_RE.test(checksum)) {
      errors.push('GEO_DATASET_CHECKSUM_SHA256 inválido (exige 64 hexadecimais) para OFFICIAL_IGCA.');
    }
  } else if (checksum && !SHA256_HEX_RE.test(checksum)) {
    errors.push('GEO_DATASET_CHECKSUM_SHA256 inválido (exige 64 hexadecimais).');
  }

  if (cfg.geoVisualProjectionEnabled && !cfg.geoCatalogEnabled) {
    errors.push('GEO_VISUAL_PROJECTION_ENABLED requer GEO_CATALOG_ENABLED=true.');
  }

  if (cfg.geoJurisdictionEnabled) {
    if (!isOriginAllowedForJurisdiction(sourceStatus)) {
      errors.push(
        'GEO_JURISDICTION_ENABLED bloqueado: PROVISIONAL_DERIVED nunca entra em jurisdição ou decisão administrativa.',
      );
    }
    if (!datasetVersion) {
      errors.push('GEO_JURISDICTION_ENABLED requer GEO_DATASET_VERSION oficial.');
    } else if (isProvisionalDatasetVersion(datasetVersion)) {
      errors.push('GEO_JURISDICTION_ENABLED bloqueado: dataset provisório rejeitado.');
    }
    if (!checksum || !SHA256_HEX_RE.test(checksum)) {
      errors.push('GEO_JURISDICTION_ENABLED requer GEO_DATASET_CHECKSUM_SHA256 válido (64 hex).');
    }
  }

  if (cfg.geoExternalTilesEnabled) {
    if (!providerId) errors.push('GEO_EXTERNAL_TILES_ENABLED requer GEO_TILES_PROVIDER_ID.');
    if (!licenseRef) errors.push('GEO_EXTERNAL_TILES_ENABLED requer GEO_TILES_LICENSE_REF.');
  }

  if (cfg.geoGpsCaptureEnabled) {
    if (
      typeof cfg.geoGpsMaxAccuracyMeters !== 'number' ||
      !Number.isFinite(cfg.geoGpsMaxAccuracyMeters) ||
      cfg.geoGpsMaxAccuracyMeters <= 0 ||
      cfg.geoGpsMaxAccuracyMeters > MAX_GPS_ACCURACY_LIMIT_METERS
    ) {
      errors.push(
        `GEO_GPS_CAPTURE_ENABLED requer GEO_GPS_MAX_ACCURACY_METERS em (0, ${MAX_GPS_ACCURACY_LIMIT_METERS}].`,
      );
    }
  }

  return errors;
}

function disabledState(
  sourceStatus: string,
  validationErrors: readonly string[],
  errorCode: string | null,
): GeoRuntimeState {
  const safeStatus = ALLOWED_SOURCE_STATUSES.has(sourceStatus) ? sourceStatus : 'UNAVAILABLE';
  return Object.freeze({
    contractVersion: GEO_CONTRACT_VERSION,
    geoEnabled: false,
    sourceStatus: safeStatus,
    datasetVersion: null,
    capabilities: Object.freeze({
      territorial_catalog_read: false,
      svg_visual_projection: false,
      jurisdictional_resolution: false,
      external_tiles: false,
      gps_capture: false,
    }),
    jurisdictionAvailable: false,
    authoritativeJurisdictionAllowed: false,
    validationErrors: Object.freeze([...validationErrors]),
    errorCode,
  });
}

export function evaluateGeoCapabilities(cfg: GeoConfigInput): GeoRuntimeState {
  const errors = validateGeoConfig(cfg);
  const rawStatus =
    typeof cfg.geoSourceStatus === 'string'
      ? cfg.geoSourceStatus.trim().toUpperCase()
      : 'UNAVAILABLE';

  if (errors.length > 0) {
    return disabledState(rawStatus, errors, 'GEO_CONFIG_INVALID');
  }
  if (!cfg.geoEnabled) {
    return disabledState(rawStatus, [], null);
  }

  const officialOk =
    isOriginAllowedForJurisdiction(rawStatus) &&
    cfg.geoDatasetVersion.trim().length > 0 &&
    !isProvisionalDatasetVersion(cfg.geoDatasetVersion) &&
    SHA256_HEX_RE.test(cfg.geoDatasetChecksumSha256.trim());

  const jurisdictionActive = cfg.geoJurisdictionEnabled && officialOk;
  const datasetVersion = cfg.geoDatasetVersion.trim() || TERRITORIAL_DATASET_VERSION;

  return Object.freeze({
    contractVersion: GEO_CONTRACT_VERSION,
    geoEnabled: true,
    sourceStatus: rawStatus,
    datasetVersion,
    capabilities: Object.freeze({
      territorial_catalog_read: cfg.geoCatalogEnabled,
      svg_visual_projection: cfg.geoVisualProjectionEnabled,
      jurisdictional_resolution: jurisdictionActive,
      external_tiles: cfg.geoExternalTilesEnabled,
      gps_capture: cfg.geoGpsCaptureEnabled,
    }),
    jurisdictionAvailable: jurisdictionActive,
    authoritativeJurisdictionAllowed: officialOk,
    validationErrors: Object.freeze([]),
    errorCode: null,
  });
}

export function toGeoRuntimeAuditSummary(state: GeoRuntimeState): Record<string, unknown> {
  const summary: Record<string, unknown> = {
    contractVersion: state.contractVersion,
    geoEnabled: state.geoEnabled,
    sourceStatus: state.sourceStatus,
    datasetVersion: state.datasetVersion,
    capabilities: { ...state.capabilities },
    jurisdictionAvailable: state.jurisdictionAvailable,
    authoritativeJurisdictionAllowed: state.authoritativeJurisdictionAllowed,
    errorCode: state.errorCode,
  };
  assertNoCoordinateLeakInAudit(summary);
  return summary;
}

export interface GeoVisualFallbackState extends GeoRuntimeState {
  visualFallbackActive: boolean;
  fallbackMode: 'none' | 'local-vector-osm-fallback';
  fallbackWarnings: readonly string[];
  tileLayerMode: 'external-licensed' | 'local-vector';
}

/**
 * Non-blocking visual projection resolver for interactive tactical map & GPS layers.
 * Preserves strict evaluateGeoCapabilities invariants for authoritative jurisdiction,
 * while gracefully falling back to local PROVISIONAL_DERIVED vector rendering when
 * GEO_ENABLED=true and GEO_VISUAL_PROJECTION_ENABLED=true (even on checksum mismatch
 * or unconfigured/offline external tile metadata).
 */
export function resolveVisualGeoFallbackState(cfg: GeoConfigInput): GeoVisualFallbackState {
  const strict = evaluateGeoCapabilities(cfg);
  if (strict.geoEnabled && strict.errorCode === null) {
    return Object.freeze({
      ...strict,
      visualFallbackActive: false,
      fallbackMode: 'none',
      fallbackWarnings: Object.freeze([]),
      tileLayerMode: strict.capabilities.external_tiles ? 'external-licensed' : 'local-vector',
    });
  }

  if (cfg.geoEnabled === true && cfg.geoVisualProjectionEnabled === true) {
    const warnings = [...strict.validationErrors];
    const gpsOk =
      cfg.geoGpsCaptureEnabled === true &&
      typeof cfg.geoGpsMaxAccuracyMeters === 'number' &&
      Number.isFinite(cfg.geoGpsMaxAccuracyMeters) &&
      cfg.geoGpsMaxAccuracyMeters > 0 &&
      cfg.geoGpsMaxAccuracyMeters <= MAX_GPS_ACCURACY_LIMIT_METERS;
    const hasTilesConfig =
      cfg.geoExternalTilesEnabled === true &&
      cfg.geoTilesProviderId.trim().length > 0 &&
      cfg.geoTilesLicenseRef.trim().length > 0;

    if (cfg.geoExternalTilesEnabled === true && !hasTilesConfig) {
      warnings.push('Tiles externos sem metadados completos: fallback vectorial local activo.');
    }

    return Object.freeze({
      contractVersion: GEO_CONTRACT_VERSION,
      geoEnabled: true,
      sourceStatus: 'PROVISIONAL_DERIVED',
      datasetVersion: TERRITORIAL_DATASET_VERSION,
      capabilities: Object.freeze({
        territorial_catalog_read: true,
        svg_visual_projection: true,
        jurisdictional_resolution: false,
        external_tiles: hasTilesConfig,
        gps_capture: gpsOk,
      }),
      jurisdictionAvailable: false,
      authoritativeJurisdictionAllowed: false,
      validationErrors: Object.freeze(strict.validationErrors),
      errorCode: null,
      visualFallbackActive: true,
      fallbackMode: 'local-vector-osm-fallback',
      fallbackWarnings: Object.freeze(
        warnings.length > 0 ? warnings : ['Fallback visual local activo.'],
      ),
      tileLayerMode: hasTilesConfig ? 'external-licensed' : 'local-vector',
    });
  }

  return Object.freeze({
    ...strict,
    visualFallbackActive: false,
    fallbackMode: 'none',
    fallbackWarnings: Object.freeze([]),
    tileLayerMode: 'local-vector',
  });
}
