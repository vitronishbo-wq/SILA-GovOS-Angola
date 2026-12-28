import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import {
  OFFICIAL_COMMUNES_COUNT,
  OFFICIAL_COMMUNES_SEED,
  OFFICIAL_MUNICIPALITIES_COUNT,
  OFFICIAL_MUNICIPALITIES_SEED,
  OFFICIAL_PROVINCES_COUNT,
  OFFICIAL_PROVINCES_SEED,
  TERRITORIAL_GEOMETRY_STATUS,
  assertOfficialProvinceId,
  assertValidOfficialCatalogSeed,
  getProvinceById,
  normalizeProvinceId,
  validateOfficialCatalogSeed,
} from '../src/geo/domain/angolaGeography.ts';
import {
  ANGOLA_MAP_GEOMETRY_STATUS,
  ANGOLA_PROJECTED_PROVINCES,
  ANGOLA_VIEWBOX_HEIGHT,
  ANGOLA_VIEWBOX_WIDTH,
} from '../src/geo/domain/angolaVectorMapData.ts';
import {
  OFFICIAL_PROVINCE_IDS,
  assertNoCoordinateLeakInAudit,
  toSpatialObservationAuditSummary,
  validateCoordinateSample,
  validateSpatialObservation,
  validateTemporalValidity,
  type SpatialObservation,
} from '../src/geo/domain/geography.ts';
import {
  getDeterministicProvinceMarkerSlots,
  getProvinceBounds,
  isPointInsideProvinceSvgVisualOnly,
  isWithinAngolaBboxCoarse,
  resolveObservationVisualPositions,
  strictParseSvgAbsolutePolygonPath,
  wgs84ToSvgVisualOnly,
} from '../src/geo/domain/provinceGeometry.ts';

test('G1 catalog seed passes full audit (21 provinces, 326 municipalities, 378 communes)', () => {
  const audit = assertValidOfficialCatalogSeed();
  assert.equal(audit.valid, true);
  assert.deepEqual(audit.stats, {
    provinces: OFFICIAL_PROVINCES_COUNT,
    municipalities: OFFICIAL_MUNICIPALITIES_COUNT,
    communes: OFFICIAL_COMMUNES_COUNT,
  });
  assert.equal(TERRITORIAL_GEOMETRY_STATUS, 'PROVISIONAL_DERIVED');
  assert.equal(ANGOLA_MAP_GEOMETRY_STATUS, 'PROVISIONAL_DERIVED');
  assert.equal(OFFICIAL_PROVINCES_SEED.length, 21);
  assert.equal(OFFICIAL_MUNICIPALITIES_SEED.length, 326);
  assert.equal(OFFICIAL_COMMUNES_SEED.length, 378);
});

test('G1 normalizeProvinceId is fail-closed (never defaults to luanda)', () => {
  assert.equal(normalizeProvinceId('Uíge'), 'uige');
  assert.equal(normalizeProvinceId('ICB'), 'icolo_e_bengo');
  assert.equal(normalizeProvinceId('Moxico Leste'), 'moxico_leste');
  assert.equal(normalizeProvinceId('UNKNOWN_PROVINCE'), null);
  assert.equal(normalizeProvinceId(''), null);
  assert.equal(normalizeProvinceId(null), null);
  assert.equal(normalizeProvinceId('   '), null);
  assert.equal(getProvinceById('inexistente'), undefined);
  assert.throws(() => assertOfficialProvinceId('prov_falsa'));
});

test('G1 all 21 SVG polygons parse strictly, stay within viewBox, and contain their centers', () => {
  assert.equal(ANGOLA_PROJECTED_PROVINCES.length, 21);
  const provIds = ANGOLA_PROJECTED_PROVINCES.map((p) => p.provinceId);
  assert.deepEqual(provIds, [...OFFICIAL_PROVINCE_IDS]);

  for (const prov of ANGOLA_PROJECTED_PROVINCES) {
    assert.equal(prov.geometryStatus, 'PROVISIONAL_DERIVED');
    assert.equal('fillColor' in prov, false);
    const pts = strictParseSvgAbsolutePolygonPath(prov.pathD);
    assert.ok(pts.length >= 3, `${prov.provinceId} has <3 vertices`);
    for (const [x, y] of pts) {
      assert.ok(x >= 0 && x <= ANGOLA_VIEWBOX_WIDTH, `${prov.provinceId} x OOB: ${x}`);
      assert.ok(y >= 0 && y <= ANGOLA_VIEWBOX_HEIGHT, `${prov.provinceId} y OOB: ${y}`);
    }
    const [cx, cy] = prov.center;
    assert.equal(
      isPointInsideProvinceSvgVisualOnly(cx, cy, prov.provinceId),
      true,
      `Center outside polygon for ${prov.provinceId}`,
    );
    const bounds = getProvinceBounds(prov.provinceId);
    assert.ok(bounds.width > 0 && bounds.height > 0);
  }
});

test('G1 strict SVG parser rejects unsupported commands, implicit coords, unclosed rings, and multi-subpaths', () => {
  assert.throws(() => strictParseSvgAbsolutePolygonPath('m10 10 L20 20 L10 30 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 l10 10 L10 30 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 C20 20 30 30 40 40 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 Q20 20 30 30 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 H20 V30 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 A5 5 0 0 1 20 20 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 L20 20 L30 10'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 20 20 L30 10 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 L20 20 L30 10 Z M40 40 L50 50 L60 40 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath('M10 10 L20 20 Z'));
  assert.throws(() => strictParseSvgAbsolutePolygonPath(''));
});

test('G1 deterministic marker aggregation bounds inside polygons and clusters > 6 without stacking', () => {
  for (const pid of OFFICIAL_PROVINCE_IDS) {
    const slots10 = getDeterministicProvinceMarkerSlots(pid, 10);
    const totalWeight = slots10.reduce((sum, s) => sum + s.weight, 0);
    assert.equal(totalWeight, 10);
    assert.equal(slots10.filter((s) => s.isCluster).length, 1);
    const cluster = slots10.find((s) => s.isCluster)!;
    assert.equal(cluster.weight, 5);
    for (const slot of slots10) {
      assert.equal(
        isPointInsideProvinceSvgVisualOnly(slot.x, slot.y, pid),
        true,
        `Marker slot outside ${pid}: (${slot.x}, ${slot.y})`,
      );
    }
    const repeat = getDeterministicProvinceMarkerSlots(pid, 10);
    assert.deepEqual(slots10, repeat);
  }
});

test('G1 visual projection rejects invalid coords; coarse bbox filter works', () => {
  assert.throws(() => wgs84ToSvgVisualOnly(95, 13));
  assert.throws(() => wgs84ToSvgVisualOnly(-8.8, 200));
  assert.throws(() => wgs84ToSvgVisualOnly(Number.NaN, 13));
  assert.equal(isWithinAngolaBboxCoarse(-8.8383, 13.2344), true);
  assert.equal(isWithinAngolaBboxCoarse(38.7223, -9.1393), false);
});

test('G1 spatial observation validation & audit redaction prevent coordinate leakage', () => {
  const validObs: SpatialObservation = {
    observationId: 'obs-001',
    provinceId: 'luanda',
    resolvedUnitCode: null,
    coordinateSample: {
      latitude: -8.8383,
      longitude: 13.2344,
      srid: 'EPSG:4326',
      accuracyMeters: 12.5,
      capturedAtUtc: '2026-12-28T10:00:00Z',
      source: 'SYNTHETIC_DEMO',
      verificationState: 'PROVISIONAL',
      authorizationRef: 'AUTH-G1-TEST-001',
    },
    authz: {
      tenantId: null,
      classificationRank: 1,
      compartmentId: null,
      authorizationRef: 'AUTH-G1-TEST-001',
    },
    provenance: {
      origin: 'SYNTHETIC_DEMO',
      sourceId: 'g1-unit-test',
      datasetVersion: 'angola-rdpa-2024.14.2-provisional.v1',
      srid: 'EPSG:4326',
      isSynthetic: true,
    },
    isSynthetic: true,
    expiresAtUtc: null,
  };

  assert.deepEqual(validateSpatialObservation(validObs), []);
  const auditSummary = toSpatialObservationAuditSummary(validObs);
  const serialized = JSON.stringify(auditSummary);
  assert.equal(serialized.includes('-8.8383'), false);
  assert.equal(serialized.includes('13.2344'), false);
  assert.doesNotThrow(() => assertNoCoordinateLeakInAudit(auditSummary));
  assert.throws(() => assertNoCoordinateLeakInAudit({ latitude: -8.8383 }));
  assert.throws(() => assertNoCoordinateLeakInAudit({ nested: { coordenadas: [1, 2] } }));

  const visual = resolveObservationVisualPositions([validObs], 'luanda');
  assert.equal(visual.length, 1);
  assert.equal(visual[0].authoritativeJurisdiction, false);
  assert.equal(visual[0].geometryStatus, 'PROVISIONAL_DERIVED');

  assert.ok(
    validateCoordinateSample({ ...validObs.coordinateSample!, accuracyMeters: -1 }).length > 0,
  );
  assert.ok(
    validateCoordinateSample({ ...validObs.coordinateSample!, authorizationRef: '' }).length > 0,
  );
  assert.ok(
    validateTemporalValidity({ validFrom: '2026-01-01', validTo: '2025-12-31', supersedesId: null })
      .length > 0,
  );
  assert.equal(
    validateOfficialCatalogSeed(OFFICIAL_PROVINCES_SEED.slice(0, 18), [], [], {
      enforceOfficialTotals: false,
    }).valid,
    false,
  );
});

test('G1 domain modules contain zero legacy references (SINCRA, Firestore, fillColor, Unit)', () => {
  const geoFiles = [
    'src/geo/domain/geography.ts',
    'src/geo/domain/angolaGeography.ts',
    'src/geo/domain/angolaVectorMapData.ts',
    'src/geo/domain/provinceGeometry.ts',
    'src/geo/ports.ts',
    'backend/app/geo/domain.py',
    'backend/app/geo/ports.py',
  ];
  const forbidden = ['SINCRA', 'SyncMetadata', 'ADMIN_NACIONAL', "from '../types/domain'", 'firebase'];
  for (const rel of geoFiles) {
    const src = fs.readFileSync(path.resolve(process.cwd(), rel), 'utf-8');
    for (const token of forbidden) {
      assert.equal(src.includes(token), false, `Forbidden legacy token '${token}' in ${rel}`);
    }
    if (rel.endsWith('angolaVectorMapData.ts')) {
      assert.equal(src.includes('#bce4f5'), false);
    }
  }
});
