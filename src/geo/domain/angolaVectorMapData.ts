/**
 * SINSE 2.0 — Projected SVG province geometries (PROVISIONAL_DERIVED).
 * Single Source of Truth: schemas/geo/angola_territorial_seed.v1.json.
 * Pastel presentation colors are intentionally excluded; presentation styling belongs to UI layer.
 */

import rawSeed from '../../../schemas/geo/angola_territorial_seed.v1.json' with { type: 'json' };
import type {
  GeoGeometryStatus,
  OfficialProvinceCode,
  OfficialProvinceId,
} from './geography.ts';

export interface ProjectedProvince {
  provinceId: OfficialProvinceId;
  code: OfficialProvinceCode;
  name: string;
  capital: string;
  region: string;
  isCapitalProvince: boolean;
  geometryStatus: GeoGeometryStatus;
  datasetVersion: string;
  center: readonly [number, number];
  pathD: string;
}

export interface GeoBoundingBox {
  readonly minLat: number;
  readonly maxLat: number;
  readonly minLon: number;
  readonly maxLon: number;
}

export const ANGOLA_MAP_GEOMETRY_STATUS: GeoGeometryStatus =
  rawSeed.geometryStatus as GeoGeometryStatus;

export const ANGOLA_MAP_DATASET_VERSION: string = rawSeed.datasetVersion;
export const ANGOLA_MAP_SRID: string = rawSeed.srid;
export const ANGOLA_VIEWBOX: string = rawSeed.viewBox;
export const ANGOLA_VIEWBOX_WIDTH: number = rawSeed.viewBoxDimensions.width;
export const ANGOLA_VIEWBOX_HEIGHT: number = rawSeed.viewBoxDimensions.height;

export const ANGOLA_BBOX: GeoBoundingBox = Object.freeze({
  minLat: rawSeed.bbox.minLat,
  maxLat: rawSeed.bbox.maxLat,
  minLon: rawSeed.bbox.minLon,
  maxLon: rawSeed.bbox.maxLon,
});

export const ANGOLA_PROJECTED_PROVINCES: readonly ProjectedProvince[] = Object.freeze(
  rawSeed.provinces.map((p) => {
    const [cx, cy] = p.geometry.center;
    if (!Number.isFinite(cx) || !Number.isFinite(cy)) {
      throw new Error(`Centróide inválido para província '${p.id}'.`);
    }
    return Object.freeze({
      provinceId: p.id as OfficialProvinceId,
      code: p.code as OfficialProvinceCode,
      name: p.name,
      capital: p.capital,
      region: p.region,
      isCapitalProvince: p.geometry.isCapitalProvince,
      geometryStatus: ANGOLA_MAP_GEOMETRY_STATUS,
      datasetVersion: ANGOLA_MAP_DATASET_VERSION,
      center: Object.freeze([cx, cy] as const),
      pathD: p.geometry.pathD,
    });
  }),
);

export const PROVINCE_GEOMETRY_BY_ID: ReadonlyMap<OfficialProvinceId, ProjectedProvince> = new Map(
  ANGOLA_PROJECTED_PROVINCES.map((p) => [p.provinceId, p]),
);
