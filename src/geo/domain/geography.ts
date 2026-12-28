/**
 * SINSE 2.0 — Pure territorial & spatial observation domain types and validators.
 * Technology-agnostic: zero UI, HTTP, storage, Firestore, or vendor SDK imports.
 */

export const OFFICIAL_PROVINCE_IDS = [
  'cabinda',
  'zaire',
  'uige',
  'bengo',
  'icolo_e_bengo',
  'luanda',
  'cuanza_norte',
  'cuanza_sul',
  'malanje',
  'lunda_norte',
  'lunda_sul',
  'moxico',
  'moxico_leste',
  'bie',
  'huambo',
  'benguela',
  'namibe',
  'huila',
  'cunene',
  'cubango',
  'cuando',
] as const;

export type OfficialProvinceId = (typeof OFFICIAL_PROVINCE_IDS)[number];

export const OFFICIAL_PROVINCE_CODES = [
  'CAB',
  'ZAI',
  'UIG',
  'BGO',
  'ICB',
  'LDA',
  'CNO',
  'CSU',
  'MAL',
  'LNO',
  'LSU',
  'MOX',
  'MLS',
  'BIE',
  'HUA',
  'BEN',
  'NAM',
  'HUI',
  'CNN',
  'CUB',
  'CND',
] as const;

export type OfficialProvinceCode = (typeof OFFICIAL_PROVINCE_CODES)[number];

export type GeoTrustOrigin =
  | 'OFFICIAL_IGCA'
  | 'PROVISIONAL_DERIVED'
  | 'LICENSED_VENDOR'
  | 'USER_AUTHORIZED_GPS'
  | 'MANUAL_DECLARED'
  | 'SYNTHETIC_DEMO'
  | 'UNAVAILABLE';

export type GeoGeometryStatus = 'PROVISIONAL_DERIVED' | 'OFFICIAL_IGCA';

export type GeoRecordStatus = 'ACTIVE' | 'INACTIVE' | 'HISTORICAL';

export type AdminLevel = 'province' | 'municipality' | 'commune';

export type GeoCaptureSource =
  | 'GPS_AUTHORIZED'
  | 'MANUAL_DECLARED'
  | 'GEOCODER_LICENSED'
  | 'SYNTHETIC_DEMO';

export interface TemporalValidity {
  validFrom: string; // ISO YYYY-MM-DD
  validTo: string | null; // ISO YYYY-MM-DD or null when open-ended
  supersedesId: string | null;
}

export interface GeoProvenance {
  origin: GeoTrustOrigin;
  sourceId: string;
  datasetVersion: string;
  srid: string;
  diplomaRef?: string;
  checksumSha256?: string | null;
  attribution?: string | null;
  fetchedAtUtc?: string | null;
  isSynthetic: boolean;
}

export interface GeoAuthzRef {
  tenantId: string | null;
  classificationRank: number;
  compartmentId: string | null;
  authorizationRef: string;
}

export interface Province extends TemporalValidity {
  id: OfficialProvinceId;
  code: OfficialProvinceCode;
  officialCode: string | null;
  name: string;
  legacyName: string;
  capital: string;
  region: string;
  diplomaRef: string;
  status: GeoRecordStatus;
  provenance: GeoProvenance;
}

export interface Municipality extends TemporalValidity {
  id: string;
  provinceId: OfficialProvinceId;
  officialCode: string | null;
  name: string;
  isProvincialSeat: boolean;
  diplomaRef: string;
  status: GeoRecordStatus;
  provenance: GeoProvenance;
}

export interface Commune extends TemporalValidity {
  id: string;
  municipalityId: string;
  provinceId: OfficialProvinceId;
  officialCode: string | null;
  name: string;
  diplomaRef: string;
  status: GeoRecordStatus;
  provenance: GeoProvenance;
}

/**
 * Isolated `geo_ops` coordinate sample.
 * Intentionally kept outside `core.v1.json` MetadataRecord attributes (`piiDeniedKeys`).
 */
export interface GeoCoordinateSample {
  latitude: number;
  longitude: number;
  srid: 'EPSG:4326';
  accuracyMeters: number;
  capturedAtUtc: string;
  source: GeoCaptureSource;
  verificationState: 'VERIFIED' | 'PROVISIONAL';
  authorizationRef: string;
}

/**
 * Isolated `geo_ops` operational spatial observation.
 * Raw coordinates are optional and NEVER emitted in audit summaries.
 */
export interface SpatialObservation {
  observationId: string;
  provinceId: OfficialProvinceId;
  resolvedUnitCode: string | null;
  coordinateSample: GeoCoordinateSample | null;
  authz: GeoAuthzRef;
  provenance: GeoProvenance;
  isSynthetic: boolean;
  expiresAtUtc: string | null;
}

export interface SpatialObservationAuditSummary {
  observationId: string;
  provinceId: OfficialProvinceId;
  resolvedUnitCode: string | null;
  captureSource: GeoCaptureSource | 'ADMINISTRATIVE_ONLY';
  verificationState: 'VERIFIED' | 'PROVISIONAL' | 'NONE';
  accuracyMeters: number | null;
  datasetVersion: string;
  origin: GeoTrustOrigin;
  tenantId: string | null;
  classificationRank: number;
  compartmentId: string | null;
  authorizationRef: string;
  isSynthetic: boolean;
}

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

const FORBIDDEN_AUDIT_COORDINATE_KEYS = new Set([
  'lat',
  'lon',
  'lng',
  'latitude',
  'longitude',
  'coordinates',
  'coordenadas',
  'coords',
  'gps',
  'coordinatesample',
  'geom',
  'geometry',
]);

export function validateTemporalValidity(validity: TemporalValidity): string[] {
  const errors: string[] = [];
  if (!ISO_DATE_RE.test(validity.validFrom)) {
    errors.push(`validFrom inválido (esperado YYYY-MM-DD): '${validity.validFrom}'.`);
  }
  if (validity.validTo !== null) {
    if (!ISO_DATE_RE.test(validity.validTo)) {
      errors.push(`validTo inválido (esperado YYYY-MM-DD ou null): '${validity.validTo}'.`);
    } else if (ISO_DATE_RE.test(validity.validFrom) && validity.validTo < validity.validFrom) {
      errors.push(`validTo (${validity.validTo}) anterior a validFrom (${validity.validFrom}).`);
    }
  }
  return errors;
}

export function validateCoordinateSample(sample: GeoCoordinateSample): string[] {
  const errors: string[] = [];
  if (sample.srid !== 'EPSG:4326') {
    errors.push(`SRID não suportado em GeoCoordinateSample: '${String(sample.srid)}'.`);
  }
  if (!Number.isFinite(sample.latitude) || sample.latitude < -90 || sample.latitude > 90) {
    errors.push('Latitude fora do intervalo WGS84 [-90, 90].');
  }
  if (!Number.isFinite(sample.longitude) || sample.longitude < -180 || sample.longitude > 180) {
    errors.push('Longitude fora do intervalo WGS84 [-180, 180].');
  }
  if (!Number.isFinite(sample.accuracyMeters) || sample.accuracyMeters < 0) {
    errors.push('accuracyMeters deve ser finito e >= 0.');
  }
  if (!ISO_DATETIME_RE.test(sample.capturedAtUtc)) {
    errors.push('capturedAtUtc deve ser timestamp ISO-8601 com fuso horário.');
  }
  if (!sample.authorizationRef || !sample.authorizationRef.trim()) {
    errors.push('authorizationRef obrigatório para observação com coordenadas.');
  }
  return errors;
}

export function validateSpatialObservation(obs: SpatialObservation): string[] {
  const errors: string[] = [];
  if (!obs.observationId || !obs.observationId.trim()) {
    errors.push('observationId obrigatório.');
  }
  if (!(OFFICIAL_PROVINCE_IDS as readonly string[]).includes(obs.provinceId)) {
    errors.push(`provinceId inválido: '${String(obs.provinceId)}'.`);
  }
  if (!obs.authz.authorizationRef || !obs.authz.authorizationRef.trim()) {
    errors.push('authz.authorizationRef obrigatório.');
  }
  if (!Number.isInteger(obs.authz.classificationRank) || obs.authz.classificationRank < 0) {
    errors.push('authz.classificationRank deve ser inteiro >= 0.');
  }
  if (obs.expiresAtUtc !== null && !ISO_DATETIME_RE.test(obs.expiresAtUtc)) {
    errors.push('expiresAtUtc deve ser timestamp ISO-8601 com fuso horário ou null.');
  }
  if (obs.coordinateSample !== null) {
    errors.push(...validateCoordinateSample(obs.coordinateSample));
    if (obs.coordinateSample.source === 'SYNTHETIC_DEMO' && !obs.isSynthetic) {
      errors.push('Amostra SYNTHETIC_DEMO exige observation.isSynthetic=true.');
    }
  }
  if (obs.provenance.isSynthetic !== obs.isSynthetic) {
    errors.push('Inconsistência: provenance.isSynthetic difere de observation.isSynthetic.');
  }
  return errors;
}

/**
 * Produces an audit-safe representation guaranteed to omit raw coordinates.
 */
export function toSpatialObservationAuditSummary(
  obs: SpatialObservation,
): SpatialObservationAuditSummary {
  const summary: SpatialObservationAuditSummary = {
    observationId: obs.observationId,
    provinceId: obs.provinceId,
    resolvedUnitCode: obs.resolvedUnitCode,
    captureSource: obs.coordinateSample ? obs.coordinateSample.source : 'ADMINISTRATIVE_ONLY',
    verificationState: obs.coordinateSample ? obs.coordinateSample.verificationState : 'NONE',
    accuracyMeters: obs.coordinateSample ? obs.coordinateSample.accuracyMeters : null,
    datasetVersion: obs.provenance.datasetVersion,
    origin: obs.provenance.origin,
    tenantId: obs.authz.tenantId,
    classificationRank: obs.authz.classificationRank,
    compartmentId: obs.authz.compartmentId,
    authorizationRef: obs.authz.authorizationRef,
    isSynthetic: obs.isSynthetic,
  };
  assertNoCoordinateLeakInAudit(summary);
  return summary;
}

export function assertNoCoordinateLeakInAudit(payload: unknown): void {
  const visited = new WeakSet<object>();
  const walk = (node: unknown, path: string): void => {
    if (node === null || typeof node !== 'object') return;
    if (visited.has(node as object)) {
      throw new Error(`Ciclo detectado em payload de auditoria (${path}).`);
    }
    visited.add(node as object);
    if (Array.isArray(node)) {
      node.forEach((item, idx) => walk(item, `${path}[${idx}]`));
      return;
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (FORBIDDEN_AUDIT_COORDINATE_KEYS.has(key.trim().toLowerCase())) {
        throw new Error(`Chave geográfica sensível proibida em auditoria/log: '${path}.${key}'.`);
      }
      walk(value, `${path}.${key}`);
    }
  };
  walk(payload, 'audit');
}
