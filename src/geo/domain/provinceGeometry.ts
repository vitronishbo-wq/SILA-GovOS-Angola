/**
 * SINSE 2.0 — Pure SVG geometry parsing, bounds, visual-only projection, and deterministic
 * marker aggregation.
 *
 * CRITICAL BOUNDARY:
 * - Functions here operate strictly on PROVISIONAL_DERIVED SVG space [0..500, 0..550].
 * - They NEVER constitute authoritative jurisdictional boundary resolution.
 *   Authoritative point-in-territory decisions belong exclusively to JurisdictionalResolverPort
 *   (server-side PostGIS ST_Covers against official IGCA boundaries).
 */

import {
  ANGOLA_BBOX,
  ANGOLA_MAP_GEOMETRY_STATUS,
  ANGOLA_PROJECTED_PROVINCES,
  ANGOLA_VIEWBOX_HEIGHT,
  ANGOLA_VIEWBOX_WIDTH,
  PROVINCE_GEOMETRY_BY_ID,
} from './angolaVectorMapData.ts';
import type {
  OfficialProvinceId,
  SpatialObservation,
} from './geography.ts';

export interface ProvinceBounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
  width: number;
  height: number;
  viewBox: string;
}

export type VisualMarkerSource =
  | 'GPS_VERIFIED'
  | 'GPS_PROVISIONAL'
  | 'PROVINCE_ESTIMATE'
  | 'CLUSTER_AGGREGATE';

export interface VisualMarkerSlot {
  x: number;
  y: number;
  source: VisualMarkerSource;
  weight: number;
  observationIds: readonly string[];
  geometryStatus: typeof ANGOLA_MAP_GEOMETRY_STATUS;
  authoritativeJurisdiction: false;
}

const SVG_CMD_OR_NUM_RE = /[A-Za-z]|-?\d+(?:\.\d+)?/g;
const NUMERIC_TOKEN_RE = /^-?\d+(?:\.\d+)?$/;

/**
 * Strictly parses a single closed SVG polygon path using ONLY absolute M, L, and Z commands.
 * Explicitly throws on any unsupported command (m, l, c, q, s, t, H, V, A, etc.),
 * malformed tokens, multiple subpaths, or unclosed rings. No silent fallback.
 */
export function strictParseSvgAbsolutePolygonPath(
  pathD: string,
): Array<[number, number]> {
  if (typeof pathD !== 'string' || !pathD.trim()) {
    throw new Error('SVG path vazio ou inválido.');
  }

  // Reject any unexpected characters before tokenization (commas allowed as separators).
  const sanitized = pathD.replace(/,/g, ' ').trim();
  if (/[^A-Za-z0-9.\s-]/.test(sanitized)) {
    throw new Error(`SVG path contém caracteres não suportados: '${pathD.slice(0, 48)}'.`);
  }

  const tokens = sanitized.match(SVG_CMD_OR_NUM_RE);
  if (!tokens || tokens.length === 0) {
    throw new Error('SVG path sem tokens válidos.');
  }

  const points: Array<[number, number]> = [];
  let idx = 0;
  let started = false;
  let closed = false;

  const readNumber = (cmd: string): number => {
    const tok = tokens[idx++];
    if (tok === undefined || !NUMERIC_TOKEN_RE.test(tok)) {
      throw new Error(`Número inválido após comando SVG '${cmd}': '${String(tok)}'.`);
    }
    const n = Number(tok);
    if (!Number.isFinite(n)) {
      throw new Error(`Coordenada SVG não finita após comando '${cmd}': '${tok}'.`);
    }
    return n;
  };

  while (idx < tokens.length) {
    const cmd = tokens[idx++];
    if (closed) {
      throw new Error(`Comando SVG inesperado após fechamento 'Z': '${cmd}'.`);
    }
    if (cmd === 'M') {
      if (started) {
        throw new Error('Múltiplos subpaths SVG (segundo comando M) não suportados.');
      }
      started = true;
      points.push([readNumber('M'), readNumber('M')]);
      // Implicit absolute lineto pairs after M are disallowed in strict mode for clarity.
      if (idx < tokens.length && NUMERIC_TOKEN_RE.test(tokens[idx])) {
        throw new Error("Coordenadas implícitas após 'M' não suportadas; utilize 'L' explícito.");
      }
    } else if (cmd === 'L') {
      if (!started) {
        throw new Error("Comando SVG 'L' recebido antes de 'M'.");
      }
      points.push([readNumber('L'), readNumber('L')]);
      if (idx < tokens.length && NUMERIC_TOKEN_RE.test(tokens[idx])) {
        throw new Error("Coordenadas implícitas após 'L' não suportadas; utilize 'L' explícito.");
      }
    } else if (cmd === 'Z') {
      if (!started) {
        throw new Error("Comando SVG 'Z' recebido antes de 'M'.");
      }
      closed = true;
    } else {
      throw new Error(
        `Comando SVG não suportado: '${cmd}'. Apenas comandos absolutos M, L e Z são permitidos.`,
      );
    }
  }

  if (!closed) {
    throw new Error("SVG path não fechado (comando final 'Z' obrigatório).");
  }
  if (points.length < 3) {
    throw new Error(`Polígono SVG inválido: esperado >= 3 vértices, encontrado ${points.length}.`);
  }

  return points;
}

export function parsePathBounds(
  pathD: string,
  fallbackCenter: readonly [number, number],
): ProvinceBounds {
  const points = strictParseSvgAbsolutePolygonPath(pathD);
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;

  for (const [x, y] of points) {
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  }

  if (!Number.isFinite(minX)) {
    const [cx, cy] = fallbackCenter;
    return {
      minX: cx - 50,
      minY: cy - 50,
      maxX: cx + 50,
      maxY: cy + 50,
      width: 100,
      height: 100,
      viewBox: `${cx - 50} ${cy - 50} 100 100`,
    };
  }

  const rawW = Math.max(12, maxX - minX);
  const rawH = Math.max(12, maxY - minY);
  const padX = Math.max(rawW * 0.24, 16);
  const padY = Math.max(rawH * 0.24, 16);
  const vbW = Math.max(rawW + padX * 2, 88);
  const vbH = Math.max(rawH + padY * 2, 88);
  const cx = (minX + maxX) / 2;
  const cy = (minY + maxY) / 2;
  const vbX = Math.max(-10, Math.min(ANGOLA_VIEWBOX_WIDTH + 10 - vbW, cx - vbW / 2));
  const vbY = Math.max(-10, Math.min(ANGOLA_VIEWBOX_HEIGHT + 10 - vbH, cy - vbH / 2));

  return {
    minX,
    minY,
    maxX,
    maxY,
    width: rawW,
    height: rawH,
    viewBox: `${vbX.toFixed(1)} ${vbY.toFixed(1)} ${vbW.toFixed(1)} ${vbH.toFixed(1)}`,
  };
}

const POLYGON_CACHE = new Map<OfficialProvinceId, readonly (readonly [number, number])[]>();
const BOUNDS_CACHE = new Map<OfficialProvinceId, ProvinceBounds>();

for (const prov of ANGOLA_PROJECTED_PROVINCES) {
  const poly = strictParseSvgAbsolutePolygonPath(prov.pathD);
  POLYGON_CACHE.set(prov.provinceId, poly);
  BOUNDS_CACHE.set(prov.provinceId, parsePathBounds(prov.pathD, prov.center));
}

export function getProvinceBounds(provinceId: OfficialProvinceId): ProvinceBounds {
  const bounds = BOUNDS_CACHE.get(provinceId);
  if (!bounds) {
    throw new Error(`Limites SVG indisponíveis para província desconhecida: '${String(provinceId)}'.`);
  }
  return bounds;
}

export function getProvincePolygon(
  provinceId: OfficialProvinceId,
): readonly (readonly [number, number])[] {
  const poly = POLYGON_CACHE.get(provinceId);
  if (!poly) {
    throw new Error(`Polígono SVG indisponível para província desconhecida: '${String(provinceId)}'.`);
  }
  return poly;
}

/**
 * Coarse bounding-box pre-filter only.
 * Does NOT verify jurisdictional membership inside Angola or a specific province.
 */
export function isWithinAngolaBboxCoarse(
  latitude: number,
  longitude: number,
  toleranceDeg = 0.5,
): boolean {
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return false;
  if (!Number.isFinite(toleranceDeg) || toleranceDeg < 0) return false;
  return (
    latitude >= ANGOLA_BBOX.minLat - toleranceDeg &&
    latitude <= ANGOLA_BBOX.maxLat + toleranceDeg &&
    longitude >= ANGOLA_BBOX.minLon - toleranceDeg &&
    longitude <= ANGOLA_BBOX.maxLon + toleranceDeg
  );
}

/**
 * Visual-only equirectangular projection from WGS84 into provisional SVG space [0..500, 0..550].
 * Throws explicitly on non-finite or out-of-range WGS84 values.
 */
export function wgs84ToSvgVisualOnly(latitude: number, longitude: number): [number, number] {
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) {
    throw new Error('Latitude inválida para projecção visual WGS84.');
  }
  if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    throw new Error('Longitude inválida para projecção visual WGS84.');
  }
  const x =
    ((longitude - ANGOLA_BBOX.minLon) / (ANGOLA_BBOX.maxLon - ANGOLA_BBOX.minLon)) *
    ANGOLA_VIEWBOX_WIDTH;
  const y =
    ((ANGOLA_BBOX.maxLat - latitude) / (ANGOLA_BBOX.maxLat - ANGOLA_BBOX.minLat)) *
    ANGOLA_VIEWBOX_HEIGHT;
  return [Number(x.toFixed(1)), Number(y.toFixed(1))];
}

export function clampSvgMarkerPosition(
  x: number,
  y: number,
  margin = 4,
): [number, number] {
  if (!Number.isFinite(x) || !Number.isFinite(y)) {
    throw new Error('Coordenadas SVG não finitas para enquadramento visual.');
  }
  return [
    Number(Math.max(margin, Math.min(ANGOLA_VIEWBOX_WIDTH - margin, x)).toFixed(1)),
    Number(Math.max(margin, Math.min(ANGOLA_VIEWBOX_HEIGHT - margin, y)).toFixed(1)),
  ];
}

export function isPointInPolygon(
  x: number,
  y: number,
  polygon: ReadonlyArray<readonly [number, number]>,
): boolean {
  if (!Number.isFinite(x) || !Number.isFinite(y) || polygon.length < 3) return false;
  let inside = false;
  for (let i = 0, j = polygon.length - 1; i < polygon.length; j = i++) {
    const [xi, yi] = polygon[i];
    const [xj, yj] = polygon[j];
    const intersects =
      yi > y !== yj > y && x < ((xj - xi) * (y - yi)) / (yj - yi || 1e-12) + xi;
    if (intersects) inside = !inside;
  }
  return inside;
}

/**
 * Visual-only polygon containment test against PROVISIONAL_DERIVED SVG paths.
 * NEVER use for authoritative jurisdictional assignment.
 */
export function isPointInsideProvinceSvgVisualOnly(
  x: number,
  y: number,
  provinceId: OfficialProvinceId,
): boolean {
  return isPointInPolygon(x, y, getProvincePolygon(provinceId));
}

function pullPointInsidePolygon(
  candidateX: number,
  candidateY: number,
  centerX: number,
  centerY: number,
  polygon: ReadonlyArray<readonly [number, number]>,
): [number, number] {
  for (const factor of [1, 0.75, 0.5, 0.25, 0]) {
    const px = Number((centerX + (candidateX - centerX) * factor).toFixed(1));
    const py = Number((centerY + (candidateY - centerY) * factor).toFixed(1));
    if (factor === 0 || isPointInPolygon(px, py, polygon)) {
      return [px, py];
    }
  }
  return [Number(centerX.toFixed(1)), Number(centerY.toFixed(1))];
}

/**
 * Deterministic, non-overlapping visual marker slots bounded inside the province SVG polygon.
 * When `count > maxIndividualMarkers`, collapses excess items into an explicit cluster slot
 * (`isCluster: true`) so `sum(slot.weight) === count` and markers are never stacked by modulo.
 */
export function getDeterministicProvinceMarkerSlots(
  provinceId: OfficialProvinceId,
  count: number,
  options?: { maxIndividualMarkers?: number },
): Array<{ x: number; y: number; weight: number; isCluster: boolean }> {
  if (!Number.isInteger(count) || count < 0) {
    throw new Error('count deve ser inteiro >= 0.');
  }
  if (count === 0) return [];

  const projected = PROVINCE_GEOMETRY_BY_ID.get(provinceId);
  if (!projected) {
    throw new Error(`Província desconhecida para agregação visual: '${String(provinceId)}'.`);
  }
  const polygon = getProvincePolygon(provinceId);
  const bounds = getProvinceBounds(provinceId);
  const [cx, cy] = projected.center;
  const maxIndividual = Math.max(1, options?.maxIndividualMarkers ?? 6);

  if (count === 1) {
    const [x, y] = clampSvgMarkerPosition(cx, cy);
    return [{ x, y, weight: 1, isCluster: false }];
  }

  const spreadX = Math.min(Math.max(bounds.width * 0.2, 5), 22);
  const spreadY = Math.min(Math.max(bounds.height * 0.18, 5), 18);
  const baseOffsets: readonly (readonly [number, number])[] = [
    [0, -spreadY * 0.35],
    [-spreadX * 0.75, spreadY * 0.45],
    [spreadX * 0.75, spreadY * 0.45],
    [0, spreadY * 0.85],
    [-spreadX * 0.8, -spreadY * 0.6],
    [spreadX * 0.8, -spreadY * 0.6],
  ];

  const makeSlot = (slotIndex: number, weight: number, isCluster: boolean) => {
    const [dx, dy] = baseOffsets[slotIndex % baseOffsets.length];
    const [inX, inY] = pullPointInsidePolygon(cx + dx, cy + dy, cx, cy, polygon);
    const [x, y] = clampSvgMarkerPosition(inX, inY);
    return { x, y, weight, isCluster };
  };

  if (count <= maxIndividual && count <= baseOffsets.length) {
    return Array.from({ length: count }, (_, idx) => makeSlot(idx, 1, false));
  }

  const individualCount = Math.min(maxIndividual - 1, baseOffsets.length - 1);
  const clusterWeight = count - individualCount;
  const slots = Array.from({ length: individualCount }, (_, idx) => makeSlot(idx, 1, false));
  slots.push(makeSlot(individualCount, clusterWeight, true));
  return slots;
}

/**
 * Resolves visual-only positions for isolated `geo_ops` observations within a province.
 * Never claims jurisdictional validity; never invents coordinates.
 */
export function resolveObservationVisualPositions(
  observations: readonly SpatialObservation[],
  provinceId: OfficialProvinceId,
  options?: { maxIndividualMarkers?: number },
): VisualMarkerSlot[] {
  const matching = observations
    .filter((obs) => obs.provinceId === provinceId)
    .slice()
    .sort((a, b) => a.observationId.localeCompare(b.observationId));

  const positioned: VisualMarkerSlot[] = [];
  const fallback: SpatialObservation[] = [];

  for (const obs of matching) {
    const sample = obs.coordinateSample;
    if (sample && isWithinAngolaBboxCoarse(sample.latitude, sample.longitude)) {
      const [rawX, rawY] = wgs84ToSvgVisualOnly(sample.latitude, sample.longitude);
      const [x, y] = clampSvgMarkerPosition(rawX, rawY);
      positioned.push({
        x,
        y,
        source: sample.verificationState === 'VERIFIED' ? 'GPS_VERIFIED' : 'GPS_PROVISIONAL',
        weight: 1,
        observationIds: [obs.observationId],
        geometryStatus: ANGOLA_MAP_GEOMETRY_STATUS,
        authoritativeJurisdiction: false,
      });
    } else {
      fallback.push(obs);
    }
  }

  if (fallback.length > 0) {
    const slots = getDeterministicProvinceMarkerSlots(provinceId, fallback.length, options);
    let cursor = 0;
    for (const slot of slots) {
      const ids = fallback.slice(cursor, cursor + slot.weight).map((o) => o.observationId);
      cursor += slot.weight;
      positioned.push({
        x: slot.x,
        y: slot.y,
        source: slot.isCluster ? 'CLUSTER_AGGREGATE' : 'PROVINCE_ESTIMATE',
        weight: slot.weight,
        observationIds: ids,
        geometryStatus: ANGOLA_MAP_GEOMETRY_STATUS,
        authoritativeJurisdiction: false,
      });
    }
  }

  return positioned;
}
