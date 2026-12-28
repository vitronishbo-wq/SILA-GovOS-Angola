/**
 * SINSE 2.0 — Canonical Angola territorial catalog (Lei n.º 14/24 seed).
 * Reads directly from schemas/geo/angola_territorial_seed.v1.json (Single Source of Truth
 * shared with backend/app/geo/domain.py — zero duplicated arrays).
 */

import rawSeed from '../../../schemas/geo/angola_territorial_seed.v1.json' with { type: 'json' };
import {
  OFFICIAL_PROVINCE_CODES,
  OFFICIAL_PROVINCE_IDS,
  validateTemporalValidity,
  type Commune,
  type GeoGeometryStatus,
  type GeoProvenance,
  type GeoRecordStatus,
  type Municipality,
  type OfficialProvinceCode,
  type OfficialProvinceId,
  type Province,
} from './geography.ts';

interface RawSeedProvince {
  id: string;
  code: string;
  name: string;
  legacyName: string;
  capital: string;
  region: string;
  diplomaRef: string;
  officialCode: string | null;
  validFrom: string;
  validTo: string | null;
  supersedesId: string | null;
  status: string;
}

interface RawSeedMunicipality {
  id: string;
  provinceId: string;
  name: string;
  isProvincialSeat: boolean;
  diplomaRef: string;
  officialCode: string | null;
  validFrom: string;
  validTo: string | null;
  supersedesId: string | null;
  status: string;
}

interface RawSeedCommune {
  id: string;
  municipalityId: string;
  provinceId: string;
  name: string;
  diplomaRef: string;
  officialCode: string | null;
  validFrom: string;
  validTo: string | null;
  supersedesId: string | null;
  status: string;
}

const OFFICIAL_PROVINCE_ID_SET: ReadonlySet<string> = new Set(OFFICIAL_PROVINCE_IDS);
const OFFICIAL_PROVINCE_CODE_SET: ReadonlySet<string> = new Set(OFFICIAL_PROVINCE_CODES);

export const TERRITORIAL_SEED_ORIGIN: string = rawSeed.seedOrigin;
export const TERRITORIAL_SEED_VERSION: string = rawSeed.seedVersion;
export const TERRITORIAL_DATASET_VERSION: string = rawSeed.datasetVersion;
export const TERRITORIAL_GEOMETRY_STATUS: GeoGeometryStatus =
  rawSeed.geometryStatus as GeoGeometryStatus;
export const TERRITORIAL_SRID: string = rawSeed.srid;
export const TERRITORIAL_KNOWN_LIMITATIONS: readonly string[] = Object.freeze([
  ...rawSeed.knownLimitations,
]);

export const OFFICIAL_PROVINCES_COUNT: number = rawSeed.officialCounts.provinces;
export const OFFICIAL_MUNICIPALITIES_COUNT: number = rawSeed.officialCounts.municipalities;
export const OFFICIAL_COMMUNES_COUNT: number = rawSeed.officialCounts.communes;

function makeSeedProvenance(diplomaRef: string): GeoProvenance {
  return Object.freeze({
    origin: TERRITORIAL_GEOMETRY_STATUS,
    sourceId: 'angola-rdpa-seed-v1',
    datasetVersion: TERRITORIAL_DATASET_VERSION,
    srid: TERRITORIAL_SRID,
    diplomaRef,
    checksumSha256: null,
    attribution: TERRITORIAL_SEED_ORIGIN,
    fetchedAtUtc: null,
    isSynthetic: false,
  });
}

export const OFFICIAL_PROVINCES_SEED: readonly Province[] = Object.freeze(
  (rawSeed.provinces as RawSeedProvince[]).map((p) => {
    if (!OFFICIAL_PROVINCE_ID_SET.has(p.id)) {
      throw new Error(`Seed inválido: province.id desconhecido '${p.id}'.`);
    }
    if (!OFFICIAL_PROVINCE_CODE_SET.has(p.code)) {
      throw new Error(`Seed inválido: province.code desconhecido '${p.code}'.`);
    }
    return Object.freeze({
      id: p.id as OfficialProvinceId,
      code: p.code as OfficialProvinceCode,
      officialCode: p.officialCode,
      name: p.name,
      legacyName: p.legacyName,
      capital: p.capital,
      region: p.region,
      diplomaRef: p.diplomaRef,
      validFrom: p.validFrom,
      validTo: p.validTo,
      supersedesId: p.supersedesId,
      status: p.status as GeoRecordStatus,
      provenance: makeSeedProvenance(p.diplomaRef),
    });
  }),
);

export const OFFICIAL_MUNICIPALITIES_SEED: readonly Municipality[] = Object.freeze(
  (rawSeed.municipalities as RawSeedMunicipality[]).map((m) => {
    if (!OFFICIAL_PROVINCE_ID_SET.has(m.provinceId)) {
      throw new Error(`Seed inválido: municipality.provinceId desconhecido '${m.provinceId}'.`);
    }
    return Object.freeze({
      id: m.id,
      provinceId: m.provinceId as OfficialProvinceId,
      officialCode: m.officialCode,
      name: m.name,
      isProvincialSeat: m.isProvincialSeat,
      diplomaRef: m.diplomaRef,
      validFrom: m.validFrom,
      validTo: m.validTo,
      supersedesId: m.supersedesId,
      status: m.status as GeoRecordStatus,
      provenance: makeSeedProvenance(m.diplomaRef),
    });
  }),
);

export const OFFICIAL_COMMUNES_SEED: readonly Commune[] = Object.freeze(
  (rawSeed.communes as RawSeedCommune[]).map((c) => {
    if (!OFFICIAL_PROVINCE_ID_SET.has(c.provinceId)) {
      throw new Error(`Seed inválido: commune.provinceId desconhecido '${c.provinceId}'.`);
    }
    return Object.freeze({
      id: c.id,
      municipalityId: c.municipalityId,
      provinceId: c.provinceId as OfficialProvinceId,
      officialCode: c.officialCode,
      name: c.name,
      diplomaRef: c.diplomaRef,
      validFrom: c.validFrom,
      validTo: c.validTo,
      supersedesId: c.supersedesId,
      status: c.status as GeoRecordStatus,
      provenance: makeSeedProvenance(c.diplomaRef),
    });
  }),
);

export const PROVINCE_BY_ID: ReadonlyMap<OfficialProvinceId, Province> = new Map(
  OFFICIAL_PROVINCES_SEED.map((p) => [p.id, p]),
);

export const PROVINCE_BY_CODE: ReadonlyMap<OfficialProvinceCode, Province> = new Map(
  OFFICIAL_PROVINCES_SEED.map((p) => [p.code, p]),
);

export function slugifyTerritorialPart(value: string): string {
  return value
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_|_$/g, '');
}

const NORMALIZED_LOOKUP = new Map<string, OfficialProvinceId>();
for (const p of OFFICIAL_PROVINCES_SEED) {
  NORMALIZED_LOOKUP.set(p.id, p.id);
  NORMALIZED_LOOKUP.set(p.code.toLowerCase(), p.id);
  NORMALIZED_LOOKUP.set(slugifyTerritorialPart(p.name), p.id);
  NORMALIZED_LOOKUP.set(slugifyTerritorialPart(p.legacyName), p.id);
}

/**
 * Fail-closed province normalizer.
 * Returns `null` for unknown/invalid inputs — NEVER falls back silently to 'luanda'.
 */
export function normalizeProvinceId(
  value: string | null | undefined,
  dynamicProvinces?: readonly Province[],
): OfficialProvinceId | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const lower = trimmed.toLowerCase();
  const slug = slugifyTerritorialPart(trimmed);
  if (!slug) return null;

  if (dynamicProvinces && dynamicProvinces.length > 0) {
    for (const p of dynamicProvinces) {
      if (
        p.id === trimmed ||
        p.id.toLowerCase() === lower ||
        p.code.toLowerCase() === lower ||
        (p.officialCode !== null && p.officialCode.toLowerCase() === lower) ||
        slugifyTerritorialPart(p.name) === slug ||
        slugifyTerritorialPart(p.legacyName) === slug
      ) {
        return p.id;
      }
    }
    return null;
  }

  return NORMALIZED_LOOKUP.get(lower) ?? NORMALIZED_LOOKUP.get(slug) ?? null;
}

export function assertOfficialProvinceId(
  value: string | null | undefined,
  dynamicProvinces?: readonly Province[],
): OfficialProvinceId {
  const resolved = normalizeProvinceId(value, dynamicProvinces);
  if (resolved === null) {
    throw new Error(`Identificador de província inválido ou desconhecido: '${String(value)}'.`);
  }
  return resolved;
}

export function getProvinceById(
  provinceId: string,
  dynamicProvinces?: readonly Province[],
): Province | undefined {
  const resolved = normalizeProvinceId(provinceId, dynamicProvinces);
  if (resolved === null) return undefined;
  if (dynamicProvinces) {
    return dynamicProvinces.find((p) => p.id === resolved);
  }
  return PROVINCE_BY_ID.get(resolved);
}

export interface OfficialCatalogSeedAudit {
  valid: boolean;
  errors: string[];
  stats: {
    provinces: number;
    municipalities: number;
    communes: number;
  };
}

export function validateOfficialCatalogSeed(
  provinces: readonly Province[] = OFFICIAL_PROVINCES_SEED,
  municipalities: readonly Municipality[] = OFFICIAL_MUNICIPALITIES_SEED,
  communes: readonly Commune[] = OFFICIAL_COMMUNES_SEED,
  options?: { enforceOfficialTotals?: boolean },
): OfficialCatalogSeedAudit {
  const errors: string[] = [];
  const enforceTotals = options?.enforceOfficialTotals ?? true;

  if (provinces.length !== OFFICIAL_PROVINCES_COUNT) {
    errors.push(
      `Número de províncias inválido: esperado ${OFFICIAL_PROVINCES_COUNT}, encontrado ${provinces.length}.`,
    );
  }
  if (enforceTotals && municipalities.length !== OFFICIAL_MUNICIPALITIES_COUNT) {
    errors.push(
      `Número de municípios inválido: esperado ${OFFICIAL_MUNICIPALITIES_COUNT}, encontrado ${municipalities.length}.`,
    );
  }
  if (enforceTotals && communes.length !== OFFICIAL_COMMUNES_COUNT) {
    errors.push(
      `Número de comunas inválido: esperado ${OFFICIAL_COMMUNES_COUNT}, encontrado ${communes.length}.`,
    );
  }

  const provIdSet = new Set<OfficialProvinceId>();
  const provCodeSet = new Set<string>();
  for (const p of provinces) {
    if (provIdSet.has(p.id)) errors.push(`Província duplicada: ${p.id}.`);
    if (provCodeSet.has(p.code)) errors.push(`Código de província duplicado: ${p.code}.`);
    provIdSet.add(p.id);
    provCodeSet.add(p.code);
    for (const err of validateTemporalValidity(p)) {
      errors.push(`Província ${p.id}: ${err}`);
    }
  }
  for (const requiredId of OFFICIAL_PROVINCE_IDS) {
    if (!provIdSet.has(requiredId)) {
      errors.push(`Província oficial ausente: ${requiredId}.`);
    }
  }

  const munById = new Map<string, Municipality>();
  const munKeys = new Set<string>();
  const seatCountByProv = new Map<OfficialProvinceId, number>();

  for (const mun of municipalities) {
    if (!provIdSet.has(mun.provinceId)) {
      errors.push(`Município ${mun.id} com província inválida: ${mun.provinceId}.`);
    }
    const expectedId = `${mun.provinceId}__${slugifyTerritorialPart(mun.name)}`;
    if (mun.id !== expectedId) {
      errors.push(`ID não determinístico no município ${mun.name}: ${mun.id} != ${expectedId}.`);
    }
    if (munById.has(mun.id)) {
      errors.push(`ID de município duplicado: ${mun.id}.`);
    }
    const normKey = `${mun.provinceId}::${slugifyTerritorialPart(mun.name)}`;
    if (munKeys.has(normKey)) {
      errors.push(`Município duplicado na província ${mun.provinceId}: ${mun.name}.`);
    }
    munKeys.add(normKey);
    munById.set(mun.id, mun);
    if (mun.isProvincialSeat) {
      seatCountByProv.set(mun.provinceId, (seatCountByProv.get(mun.provinceId) ?? 0) + 1);
    }
    for (const err of validateTemporalValidity(mun)) {
      errors.push(`Município ${mun.id}: ${err}`);
    }
  }

  for (const pid of OFFICIAL_PROVINCE_IDS) {
    const seats = seatCountByProv.get(pid) ?? 0;
    if (seats !== 1) {
      errors.push(`Província ${pid} deve ter exactamente 1 sede registada (encontrado: ${seats}).`);
    }
  }

  const comIdSet = new Set<string>();
  const comKeys = new Set<string>();
  for (const com of communes) {
    if (!provIdSet.has(com.provinceId)) {
      errors.push(`Comuna ${com.id} com província inválida: ${com.provinceId}.`);
    }
    const parentMun = munById.get(com.municipalityId);
    if (!parentMun) {
      errors.push(`Comuna ${com.id} sem município pai válido: ${com.municipalityId}.`);
    } else if (parentMun.provinceId !== com.provinceId) {
      errors.push(
        `Comuna ${com.id} tem provinceId (${com.provinceId}) diferente do município (${parentMun.provinceId}).`,
      );
    }
    const expectedId = `${com.municipalityId}__${slugifyTerritorialPart(com.name)}`;
    if (com.id !== expectedId) {
      errors.push(`ID não determinístico na comuna ${com.name}: ${com.id} != ${expectedId}.`);
    }
    if (comIdSet.has(com.id)) {
      errors.push(`ID de comuna duplicado: ${com.id}.`);
    }
    const normKey = `${com.municipalityId}::${slugifyTerritorialPart(com.name)}`;
    if (comKeys.has(normKey)) {
      errors.push(`Comuna duplicada no município ${com.municipalityId}: ${com.name}.`);
    }
    comIdSet.add(com.id);
    comKeys.add(normKey);
    for (const err of validateTemporalValidity(com)) {
      errors.push(`Comuna ${com.id}: ${err}`);
    }
  }

  return {
    valid: errors.length === 0,
    errors,
    stats: {
      provinces: provinces.length,
      municipalities: municipalities.length,
      communes: communes.length,
    },
  };
}

export function assertValidOfficialCatalogSeed(): OfficialCatalogSeedAudit {
  const audit = validateOfficialCatalogSeed();
  if (!audit.valid) {
    throw new Error(`Auditoria da Base Lei n.º 14/24 falhou: ${audit.errors.slice(0, 5).join(' | ')}`);
  }
  return audit;
}
