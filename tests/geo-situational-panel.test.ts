import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  buildSituationalObservations,
  classifyAnchorKind,
  extractExplicitCoordinateSample,
  extractProvinceMentions,
  groupRecordsByProvince,
  type SituationalRecord,
} from '../src/geo/situational.ts';
import { resolveObservationVisualPositions } from '../src/geo/domain/provinceGeometry.ts';
import {
  OFFICIAL_PROVINCES_COUNT,
  TERRITORIAL_GEOMETRY_STATUS,
} from '../src/geo/domain/angolaGeography.ts';

const ROOT = process.cwd();
const read = (rel: string) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

test('E2E 1-3: province extraction, explicit vs inferred vs unanchored separation, source filtering, and deterministic clustering', () => {
  assert.deepEqual(extractProvinceMentions(''), []);
  assert.deepEqual(extractProvinceMentions('Evento técnico genérico sem local'), []);
  assert.deepEqual(extractProvinceMentions('Registo interno ENT-MIN-DEMO-01'), []);

  // Disambiguates Icolo e Bengo vs Bengo and Moxico Leste vs Moxico
  assert.deepEqual(extractProvinceMentions('Alerta na província de Icolo e Bengo'), ['icolo_e_bengo']);
  assert.deepEqual(extractProvinceMentions('Ocorrência em Bengo e também em Icolo e Bengo'), [
    'bengo',
    'icolo_e_bengo',
  ]);
  assert.deepEqual(extractProvinceMentions('Infraestrutura em Moxico Leste'), ['moxico_leste']);
  assert.deepEqual(extractProvinceMentions('Deslocamento em Luanda e Huambo [BIE]'), [
    'bie',
    'huambo',
    'luanda',
  ]);
  assert.deepEqual(extractProvinceMentions('Relatório referente a Cuanza-Norte e Cubango'), [
    'cuanza_norte',
    'cubango',
  ]);

  // Explicit coordinate validator never fabricates invalid or missing coords
  assert.equal(extractExplicitCoordinateSample({}), null);
  assert.equal(extractExplicitCoordinateSample({ latitude: 99, longitude: 13 }), null);
  assert.equal(extractExplicitCoordinateSample({ latitude: -8.83, longitude: Number.NaN }), null);
  const explicitCoord = extractExplicitCoordinateSample(
    { latitude: -14.917, longitude: 13.492, accuracyMeters: 25, capturedAtUtc: '2026-12-28T10:00:00Z' },
    { isSynthetic: false },
  );
  assert.ok(explicitCoord);
  assert.equal(explicitCoord.srid, 'EPSG:4326');
  assert.equal(explicitCoord.source, 'MANUAL_DECLARED');

  const records: SituationalRecord[] = Array.from({ length: 8 }, (_, idx) => {
    const isCoord = idx === 1;
    const isSynthetic = idx === 0;
    const matched = ['huila'] as const;
    const coord = isCoord ? explicitCoord : null;
    return {
      id: `t-${idx}`,
      kind: idx % 2 === 0 ? 'triage' : 'dossier',
      originClass: isSynthetic ? 'SYNTHETIC' : idx < 4 ? 'PERSISTED' : 'DERIVED_PROVISIONAL',
      title: `Registo em Huíla #${idx}`,
      summary: 'Teste visual',
      sourceLabel: isSynthetic ? 'DEMO' : 'TRIAGEM',
      timestamp: '2026-12-28T10:00:00Z',
      isSynthetic,
      validationState: 'UNVERIFIED',
      classificationLevel: idx === 2 ? 'CONFIDENCIAL' : 'PUBLICO',
      searchText: `Huíla ${idx}`,
      matchedProvinceIds: [...matched],
      coordinateSample: coord,
      anchorKind: classifyAnchorKind(coord, matched),
      targetWindow: idx % 2 === 0 ? 'connectors' : 'workspace',
    };
  });
  records.push({
    id: 'unmatched-1',
    kind: 'metadata',
    originClass: 'DERIVED_PROVISIONAL',
    title: 'Sem localização declarada',
    summary: 'Chave sem província',
    sourceLabel: 'META',
    timestamp: null,
    isSynthetic: false,
    validationState: null,
    classificationLevel: null,
    searchText: 'chave generica 123',
    matchedProvinceIds: [],
    coordinateSample: null,
    anchorKind: classifyAnchorKind(null, []),
    targetWindow: 'search',
  });

  // Full grouping
  const grouped = groupRecordsByProvince(records);
  assert.equal(grouped.byProvince.size, OFFICIAL_PROVINCES_COUNT);
  assert.equal(grouped.unmatched.length, 1);
  assert.equal(grouped.byProvince.get('luanda')?.records.length, 0);
  assert.equal(grouped.byProvince.get('huila')?.records.length, 8);
  assert.equal(grouped.byProvince.get('huila')?.triageCount, 4);
  assert.equal(grouped.byProvince.get('huila')?.dossierCount, 4);
  assert.equal(grouped.byProvince.get('huila')?.explicitCoordCount, 1);
  assert.equal(grouped.byProvince.get('huila')?.inferredTextCount, 7);
  assert.equal(grouped.summary.byOrigin.SYNTHETIC, 1);
  assert.equal(grouped.summary.byOrigin.PERSISTED, 3);
  assert.equal(grouped.summary.byOrigin.DERIVED_PROVISIONAL, 5);
  assert.equal(grouped.summary.byAnchor.EXPLICIT_COORDINATE, 1);
  assert.equal(grouped.summary.byAnchor.INFERRED_TERRITORIAL_TEXT, 7);
  assert.equal(grouped.summary.byAnchor.UNANCHORED, 1);

  // Source filter slice (metadata only)
  const metaOnly = groupRecordsByProvince(records.filter((r) => r.kind === 'metadata'));
  assert.equal(metaOnly.unmatched.length, 1);
  assert.equal(metaOnly.observations.length, 0);

  // Observations isolate provenance & clearance rank honestly
  const observations = buildSituationalObservations(records);
  assert.equal(observations.length, 8);
  assert.equal(observations[0].provenance.origin, 'SYNTHETIC_DEMO');
  assert.equal(observations[0].isSynthetic, true);
  assert.equal(observations[0].coordinateSample, null);
  assert.equal(observations[1].coordinateSample?.latitude, -14.917);
  assert.equal(observations[2].authz.classificationRank, 2); // CONFIDENCIAL
  for (const obs of observations) {
    assert.equal(obs.resolvedUnitCode, null);
    assert.equal(obs.provenance.isSynthetic, obs.isSynthetic);
  }

  const slots = resolveObservationVisualPositions(observations, 'huila');
  assert.equal(slots.reduce((acc, s) => acc + s.weight, 0), 8);
  for (const slot of slots) {
    assert.equal(slot.authoritativeJurisdiction, false);
    assert.equal(slot.geometryStatus, TERRITORIAL_GEOMETRY_STATUS);
  }
});

test('E2E 4: desktop WindowManager and mobile AppShell/MobileShell preserve territorial navigation payloads', () => {
  const appShell = read('src/components/AppShell.tsx');
  assert.match(appShell, /selectMobileWindow = useCallback\(\s*\(type: WindowType, payload\?: OperationalWindow\['payload'\]\)/);
  assert.match(appShell, /openWindow\(type, payload\);/);

  const mobile = read('src/components/MobileShell.tsx');
  assert.match(mobile, /onSelectWindow: \(type: WindowType, payload\?: OperationalWindow\['payload'\]\) => void;/);
  assert.match(mobile, /initialTab=\{activeWindow\.payload\?\.initialSearchTab\}/);
  assert.match(mobile, /initialCorrelationKeys=\{activeWindow\.payload\?\.initialCorrelationKeys\}/);
  assert.match(mobile, /initialDossierId=\{activeWindow\.payload\?\.initialDossierId\}/);
  assert.match(mobile, /<ConnectorsPanel onOpenWindow=\{onSelectWindow\} \/>/);
  assert.match(mobile, /<GeoSituationalPanel onOpenWindow=\{onSelectWindow\} \/>/);

  const searchBody = read('src/components/SearchWindowBody.tsx');
  assert.match(searchBody, /resolveSearchWindowTab\(initialTab, canMetadata, canCrossLink\)/);

  const panel = read('src/components/GeoSituationalPanel.tsx');
  assert.match(panel, /initialSearchTab: 'crosslink'/);
  assert.match(panel, /initialCorrelationKeys: \[selectedProvince\.name, selectedProvince\.code\]/);
  assert.match(panel, /initialQuery: selectedProvince\.name/);
  assert.match(panel, /initialDossierId: rec\.targetDossierId/);
  assert.match(panel, /correlationContext: \{/);
  assert.match(panel, /persisted: false,/);

  // Command palette parity across FastAPI and Express node-preview
  const serverCore = read('server/core.ts');
  assert.match(serverCore, /id: 'open-geo'/);
  assert.match(serverCore, /windowType: 'geo'/);
});

test('E2E 5-6: provenance, RBAC/ABAC gating, revocation reset, and explicit FastAPI unavailability in node-preview', () => {
  const panel = read('src/components/GeoSituationalPanel.tsx');
  assert.match(panel, /data-testid="geo-provenance-badge"/);
  assert.match(panel, /data-testid="geo-jurisdiction-blocked-badge"/);
  assert.match(panel, /data-testid="geo-loading-state"/);
  assert.match(panel, /data-testid="geo-error-state"/);
  assert.match(panel, /data-testid="geo-partial-error-state"/);
  assert.match(panel, /failedOperationalSources\.length === 0/);
  assert.match(panel, /data-testid="geo-empty-state"/);
  assert.match(panel, /data-testid="geo-catalog-unavailable-note"/);
  assert.match(panel, /Aguarda API oficial IGCA/);
  assert.match(panel, /Sem ligação/);
  assert.doesNotMatch(panel, /DEMO_MODE_BANNER/);
  assert.doesNotMatch(panel, /TERRITORIAL_KNOWN_LIMITATIONS/);
  assert.match(panel, /batchSynthetic = res\.is_synthetic === true/);
  assert.match(panel, /const support = resolveRouteSupport\(activeRuntime\);/);
  assert.match(panel, /support\.fastapiGeoCatalog/);
  assert.match(panel, /apiClient\.correlateMetadata/);
  assert.match(panel, /hasPermission\('crosslink:execute'\)/);
  assert.match(panel, /hasPermission\('metadata:read'\)/);
  assert.match(panel, /canRenderDemoFallback/);
  assert.match(panel, /node-preview/);
  assert.doesNotMatch(panel, /ST_Covers\(/);
  assert.doesNotMatch(panel, /GEO_JURISDICTION_ENABLED\s*=\s*true/);

  const ciYml = read('.github/workflows/ci.yml');
  assert.match(ciYml, /run: npx tsc --noEmit/);
  assert.match(ciYml, /run: npm test/);
  assert.match(ciYml, /run: npm run build/);
  assert.match(ciYml, /run: python3 -m unittest discover -s backend\/tests -v/);
  assert.match(ciYml, /if: github\.event_name == 'workflow_dispatch' && inputs\.run_migrations == true/);
  assert.match(ciYml, /needs: \[verify-core, detect-frontend-changes\]/);

  const renderYaml = read('render.yaml');
  assert.match(renderYaml, /key:\s*GEO_SOURCE_STATUS\s*\n\s*value:\s*PROVISIONAL_DERIVED/);
  assert.match(renderYaml, /key:\s*GEO_JURISDICTION_ENABLED\s*\n\s*value:\s*"false"/);

  const mainPy = read('backend/app/main.py');
  assert.match(mainPy, /@app\.get\("\/api\/geo\/catalog"\)/);
  assert.match(mainPy, /_require_permission\("search:execute"\)/);
  assert.match(mainPy, /"code": "GEO_DISABLED"/);
  assert.match(mainPy, /"code": "GEO_CATALOG_DISABLED"/);
  assert.match(mainPy, /"code": "INVALID_PROVINCE_ID"/);
  assert.match(mainPy, /"authoritativeJurisdictionAllowed": False/);
  assert.match(mainPy, /"jurisdictionAvailable": False/);
  assert.match(mainPy, /"jurisdictionStatus": "BLOCKED"/);
  assert.match(mainPy, /"postgisStatus": "UNAVAILABLE_NOT_PROMOTED"/);

  const pepPy = read('backend/app/pep.py');
  assert.match(pepPy, /\("GET", "\/api\/geo\/catalog"\):\s*_public_resource\("api:geo:catalog", "search:execute"\)/);

  // Geo PostGIS SQL draft remains strictly unpromoted and rebased onto 0009_watchlists_outbox
  const draftGeoPath = path.join(ROOT, 'schemas/migrations_draft/0009_geo_postgis_foundation.sql');
  assert.equal(fs.existsSync(draftGeoPath), true);
  const draftGeoSql = fs.readFileSync(draftGeoPath, 'utf8');
  assert.match(draftGeoSql, /revision\s*=\s*'0010_geo_postgis_foundation'/);
  assert.match(draftGeoSql, /down_revision\s*=\s*'0009_watchlists_outbox'/);
  assert.doesNotMatch(draftGeoSql, /revision\s*=\s*'0009_geo_postgis_foundation'/);
  assert.equal(fs.existsSync(path.join(ROOT, 'backend/alembic/versions/0009_geo_postgis_foundation.py')), false);
  assert.equal(fs.existsSync(path.join(ROOT, 'backend/alembic/versions/0010_geo_postgis_foundation.py')), false);

  const envExample = read('.env.example');
  assert.match(envExample, /^GEO_ENABLED=false$/m);
  assert.match(envExample, /^GEO_JURISDICTION_ENABLED=false$/m);
  assert.match(envExample, /^GEO_SOURCE_STATUS=PROVISIONAL_DERIVED$/m);
});
