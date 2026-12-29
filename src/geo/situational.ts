/**
 * SINSE 2.0 — Pure client-side situational territory projection helper.
 *
 * CRITICAL BOUNDARY:
 * - Operates strictly on PROVISIONAL_DERIVED SVG space [0..500, 0..550].
 * - NEVER invents GPS coordinates (coordinateSample is only set when explicitly provided & valid).
 * - NEVER resolves or claims authoritative jurisdiction (OFFICIAL_IGCA / PostGIS ST_Covers).
 */

import {
  OFFICIAL_PROVINCES_SEED,
  TERRITORIAL_DATASET_VERSION,
  TERRITORIAL_GEOMETRY_STATUS,
  TERRITORIAL_SRID,
  slugifyTerritorialPart,
} from './domain/angolaGeography.ts';
import type {
  GeoCoordinateSample,
  OfficialProvinceId,
  SpatialObservation,
} from './domain/geography.ts';

export type SituationalSourceKind = 'triage' | 'dossier' | 'metadata';

export type SituationalOriginClass =
  | 'PERSISTED'
  | 'SYNTHETIC'
  | 'DERIVED_PROVISIONAL'
  | 'UNAVAILABLE';

export type SituationalAnchorKind =
  | 'EXPLICIT_COORDINATE'
  | 'INFERRED_TERRITORIAL_TEXT'
  | 'UNANCHORED';

export interface SituationalRecord {
  id: string;
  kind: SituationalSourceKind;
  originClass: SituationalOriginClass;
  title: string;
  summary: string;
  sourceLabel: string;
  timestamp: string | null;
  isSynthetic: boolean;
  validationState: string | null;
  classificationLevel: string | null;
  searchText: string;
  matchedProvinceIds: OfficialProvinceId[];
  coordinateSample: GeoCoordinateSample | null;
  anchorKind: SituationalAnchorKind;
  targetWindow: 'connectors' | 'workspace' | 'search';
  targetDossierId?: string;
  targetQuery?: string;
}

export interface ProvinceSituationalBucket {
  provinceId: OfficialProvinceId;
  records: SituationalRecord[];
  triageCount: number;
  dossierCount: number;
  metadataCount: number;
  syntheticCount: number;
  persistedCount: number;
  derivedCount: number;
  explicitCoordCount: number;
  inferredTextCount: number;
  observations: SpatialObservation[];
}

interface ProvinceTermEntry {
  provinceId: OfficialProvinceId;
  slug: string;
  regex: RegExp;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildProvinceTermMatchers(): ProvinceTermEntry[] {
  const entries: ProvinceTermEntry[] = [];
  const seen = new Set<string>();

  for (const prov of OFFICIAL_PROVINCES_SEED) {
    const candidates = [prov.name, prov.legacyName, prov.id, prov.capital];
    for (const raw of candidates) {
      const slug = slugifyTerritorialPart(raw);
      if (!slug || slug.length < 3) continue;
      const key = `${prov.id}::${slug}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const phrase = slug.replace(/_/g, '\\s+');
      entries.push({
        provinceId: prov.id,
        slug,
        regex: new RegExp(`(?:^|[^a-z0-9])${phrase}(?:$|[^a-z0-9])`),
      });
    }
  }

  return entries.sort((a, b) => b.slug.length - a.slug.length);
}

const PROVINCE_TERM_MATCHERS = buildProvinceTermMatchers();

const DISAMBIGUATING_SUPER_PROVINCES: ReadonlyArray<{
  specific: OfficialProvinceId;
  generic: OfficialProvinceId;
  specificTerm: RegExp;
}> = [
  {
    specific: 'icolo_e_bengo',
    generic: 'bengo',
    specificTerm: /(?:^|[^a-z0-9])icolo\s+e\s+bengo(?:$|[^a-z0-9])/,
  },
  {
    specific: 'moxico_leste',
    generic: 'moxico',
    specificTerm: /(?:^|[^a-z0-9])moxico\s+leste(?:$|[^a-z0-9])/,
  },
  {
    specific: 'lunda_norte',
    generic: 'lunda_sul',
    specificTerm: /(?:^|[^a-z0-9])lunda\s+norte(?:$|[^a-z0-9])/,
  },
];

function toFiniteCoord(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  return null;
}

/**
 * Extracts explicit WGS84 coordinates only when genuinely present and valid in a record.
 * NEVER fabricates or infers coordinates from names or province centers.
 */
export function extractExplicitCoordinateSample(
  raw: Record<string, unknown> | null | undefined,
  options?: { isSynthetic?: boolean; fallbackTimestamp?: string | null },
): GeoCoordinateSample | null {
  if (!raw || typeof raw !== 'object') return null;

  const lat = toFiniteCoord(raw.latitude ?? raw.lat);
  const lon = toFiniteCoord(raw.longitude ?? raw.lon ?? raw.lng);
  if (lat === null || lon === null) return null;
  if (lat < -90 || lat > 90 || lon < -180 || lon > 180) return null;

  const rawAccuracy = toFiniteCoord(raw.accuracyMeters ?? raw.accuracy_meters);
  const accuracyMeters = rawAccuracy !== null && rawAccuracy >= 0 ? rawAccuracy : 0;
  const rawTimestamp =
    typeof raw.capturedAtUtc === 'string'
      ? raw.capturedAtUtc
      : typeof raw.captured_at_utc === 'string'
        ? raw.captured_at_utc
        : options?.fallbackTimestamp ?? null;
  const capturedAtUtc = rawTimestamp && rawTimestamp.trim() ? rawTimestamp.trim() : '1970-01-01T00:00:00Z';
  const isSynthetic = options?.isSynthetic === true;

  return {
    latitude: lat,
    longitude: lon,
    srid: 'EPSG:4326',
    accuracyMeters,
    capturedAtUtc,
    source: isSynthetic ? 'SYNTHETIC_DEMO' : 'MANUAL_DECLARED',
    verificationState: 'PROVISIONAL',
    authorizationRef: isSynthetic ? 'ui-explicit-synthetic' : 'ui-explicit-coordinate',
  };
}

export function classifyAnchorKind(
  coordinateSample: GeoCoordinateSample | null | undefined,
  matchedProvinceIds: readonly OfficialProvinceId[],
): SituationalAnchorKind {
  if (coordinateSample && coordinateSample.srid === 'EPSG:4326') {
    return 'EXPLICIT_COORDINATE';
  }
  if (matchedProvinceIds.length > 0) {
    return 'INFERRED_TERRITORIAL_TEXT';
  }
  return 'UNANCHORED';
}

function classificationRankFromLevel(level: string | null): number {
  const norm = (level ?? '').trim().toUpperCase();
  if (norm === 'MUITO_SECRETO' || norm === 'ULTRA_SECRETO') return 4;
  if (norm === 'SECRETO') return 3;
  if (norm === 'CONFIDENCIAL') return 2;
  if (norm === 'RESTRITO' || norm === 'RESERVADO') return 1;
  return 0;
}

/**
 * Extracts explicit mentions of Angola's 21 official provinces (Lei n.º 14/24) from text.
 * Fail-closed: returns [] when no explicit province mention exists (NEVER defaults to 'luanda').
 */
export function extractProvinceMentions(rawText: string | null | undefined): OfficialProvinceId[] {
  if (typeof rawText !== 'string' || !rawText.trim()) return [];
  const normalized = rawText
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[_/.,;:()[\]{}"'-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  if (!normalized) return [];

  const matched = new Set<OfficialProvinceId>();

  for (const matcher of PROVINCE_TERM_MATCHERS) {
    if (matcher.regex.test(normalized)) {
      matched.add(matcher.provinceId);
    }
  }

  for (const rule of DISAMBIGUATING_SUPER_PROVINCES) {
    if (rule.specificTerm.test(normalized) && matched.has(rule.specific)) {
      if (rule.specific === 'icolo_e_bengo' && rule.generic === 'bengo') {
        const stripped = normalized.replace(/(?:^|[^a-z0-9])icolo\s+e\s+bengo(?:$|[^a-z0-9])/g, ' ');
        if (!/(?:^|[^a-z0-9])bengo(?:$|[^a-z0-9])/.test(stripped)) {
          matched.delete('bengo');
        }
      } else if (rule.specific === 'moxico_leste' && rule.generic === 'moxico') {
        const stripped = normalized.replace(/(?:^|[^a-z0-9])moxico\s+leste(?:$|[^a-z0-9])/g, ' ');
        if (!/(?:^|[^a-z0-9])moxico(?:$|[^a-z0-9])/.test(stripped)) {
          matched.delete('moxico');
        }
      }
    }
  }

  for (const prov of OFFICIAL_PROVINCES_SEED) {
    const codeRe = new RegExp(`(?:\\[|\\bPROV(?:INCIA)?\\s*[:=]\\s*)${escapeRegExp(prov.code)}(?:\\]|\\b)`);
    if (codeRe.test(rawText.toUpperCase())) {
      matched.add(prov.id);
    }
  }

  return Array.from(matched).sort();
}

/**
 * Builds isolated PROVISIONAL_DERIVED / SYNTHETIC_DEMO SpatialObservation records.
 * Preserves explicit coordinates strictly when genuinely supplied; otherwise keeps null.
 */
export function buildSituationalObservations(
  records: readonly SituationalRecord[],
): SpatialObservation[] {
  const observations: SpatialObservation[] = [];

  for (const rec of records) {
    const synthetic = rec.isSynthetic || rec.originClass === 'SYNTHETIC';
    for (const provinceId of rec.matchedProvinceIds) {
      observations.push({
        observationId: `sit:${rec.kind}:${rec.id}:${provinceId}`,
        provinceId,
        resolvedUnitCode: null,
        coordinateSample: rec.anchorKind === 'EXPLICIT_COORDINATE' ? rec.coordinateSample : null,
        authz: {
          tenantId: null,
          classificationRank: classificationRankFromLevel(rec.classificationLevel),
          compartmentId: null,
          authorizationRef: synthetic ? 'ui-situational-synthetic' : 'ui-situational-read-only',
        },
        provenance: {
          origin: synthetic ? 'SYNTHETIC_DEMO' : TERRITORIAL_GEOMETRY_STATUS,
          sourceId: rec.sourceLabel,
          datasetVersion: TERRITORIAL_DATASET_VERSION,
          srid: TERRITORIAL_SRID,
          diplomaRef: 'Lei n.º 14/24 (D.R. I Série)',
          checksumSha256: null,
          attribution: synthetic
            ? 'DADOS FICTÍCIOS — projecção visual provisória'
            : rec.anchorKind === 'EXPLICIT_COORDINATE'
              ? 'Coordenada explícita projectada em modo visual provisório'
              : 'Associação territorial inferida por texto (PROVISIONAL_DERIVED)',
          fetchedAtUtc: rec.timestamp,
          isSynthetic: synthetic,
        },
        isSynthetic: synthetic,
        expiresAtUtc: null,
      });
    }
  }

  return observations;
}

export interface SituationalOriginAndAnchorSummary {
  byOrigin: Record<SituationalOriginClass, number>;
  byAnchor: Record<SituationalAnchorKind, number>;
}

export function summarizeOriginsAndAnchors(
  records: readonly SituationalRecord[],
): SituationalOriginAndAnchorSummary {
  const byOrigin: Record<SituationalOriginClass, number> = {
    PERSISTED: 0,
    SYNTHETIC: 0,
    DERIVED_PROVISIONAL: 0,
    UNAVAILABLE: 0,
  };
  const byAnchor: Record<SituationalAnchorKind, number> = {
    EXPLICIT_COORDINATE: 0,
    INFERRED_TERRITORIAL_TEXT: 0,
    UNANCHORED: 0,
  };
  for (const rec of records) {
    byOrigin[rec.originClass] += 1;
    byAnchor[rec.anchorKind] += 1;
  }
  return { byOrigin, byAnchor };
}

export function groupRecordsByProvince(
  records: readonly SituationalRecord[],
): {
  byProvince: Map<OfficialProvinceId, ProvinceSituationalBucket>;
  unmatched: SituationalRecord[];
  observations: SpatialObservation[];
  summary: SituationalOriginAndAnchorSummary;
} {
  const observations = buildSituationalObservations(records);
  const obsByProvince = new Map<OfficialProvinceId, SpatialObservation[]>();
  for (const obs of observations) {
    const bucket = obsByProvince.get(obs.provinceId) ?? [];
    bucket.push(obs);
    obsByProvince.set(obs.provinceId, bucket);
  }

  const byProvince = new Map<OfficialProvinceId, ProvinceSituationalBucket>();
  const unmatched: SituationalRecord[] = [];

  for (const prov of OFFICIAL_PROVINCES_SEED) {
    byProvince.set(prov.id, {
      provinceId: prov.id,
      records: [],
      triageCount: 0,
      dossierCount: 0,
      metadataCount: 0,
      syntheticCount: 0,
      persistedCount: 0,
      derivedCount: 0,
      explicitCoordCount: 0,
      inferredTextCount: 0,
      observations: obsByProvince.get(prov.id) ?? [],
    });
  }

  for (const rec of records) {
    if (rec.matchedProvinceIds.length === 0) {
      unmatched.push(rec);
      continue;
    }
    for (const pid of rec.matchedProvinceIds) {
      const bucket = byProvince.get(pid);
      if (!bucket) continue;
      bucket.records.push(rec);
      if (rec.kind === 'triage') bucket.triageCount += 1;
      if (rec.kind === 'dossier') bucket.dossierCount += 1;
      if (rec.kind === 'metadata') bucket.metadataCount += 1;
      if (rec.originClass === 'SYNTHETIC' || rec.isSynthetic) bucket.syntheticCount += 1;
      if (rec.originClass === 'PERSISTED') bucket.persistedCount += 1;
      if (rec.originClass === 'DERIVED_PROVISIONAL') bucket.derivedCount += 1;
      if (rec.anchorKind === 'EXPLICIT_COORDINATE') bucket.explicitCoordCount += 1;
      if (rec.anchorKind === 'INFERRED_TERRITORIAL_TEXT') bucket.inferredTextCount += 1;
    }
  }

  return {
    byProvince,
    unmatched,
    observations,
    summary: summarizeOriginsAndAnchors(records),
  };
}
