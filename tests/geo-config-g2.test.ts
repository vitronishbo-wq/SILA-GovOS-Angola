import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';

import {
  GEO_CAPABILITY_KEYS,
  GEO_CONTRACT_ID,
  GEO_CONTRACT_VERSION,
  GEO_OFFICIAL_JURISDICTION_ORIGINS,
  GEO_PROHIBITED_JURISDICTION_ORIGINS,
  assertOriginAllowedForJurisdiction,
  evaluateGeoCapabilities,
  isOriginAllowedForJurisdiction,
  resolveVisualGeoFallbackState,
  toGeoRuntimeAuditSummary,
  validateGeoConfig,
  type GeoConfigInput,
} from '../src/geo/config.ts';
import {
  TERRITORIAL_DATASET_VERSION,
  TERRITORIAL_GEOMETRY_STATUS,
  TERRITORIAL_SRID,
} from '../src/geo/domain/angolaGeography.ts';
import { assertNoCoordinateLeakInAudit } from '../src/geo/domain/geography.ts';

const VALID_SHA256 = 'a'.repeat(64);
const OFFICIAL_DATASET_VERSION = 'igca-rdpa-2026.1-official';

function defaultConfig(overrides: Partial<GeoConfigInput> = {}): GeoConfigInput {
  return {
    geoEnabled: false,
    geoCatalogEnabled: false,
    geoVisualProjectionEnabled: false,
    geoJurisdictionEnabled: false,
    geoExternalTilesEnabled: false,
    geoGpsCaptureEnabled: false,
    geoSourceStatus: 'PROVISIONAL_DERIVED',
    geoDatasetVersion: '',
    geoDatasetChecksumSha256: '',
    geoTilesProviderId: '',
    geoTilesLicenseRef: '',
    geoGpsMaxAccuracyMeters: 0,
    ...overrides,
  };
}

function assertFullyDisabled(state: ReturnType<typeof evaluateGeoCapabilities>, expectedErrorCode: string | null): void {
  assert.equal(state.geoEnabled, false);
  assert.equal(state.datasetVersion, null);
  assert.equal(state.jurisdictionAvailable, false);
  assert.equal(state.authoritativeJurisdictionAllowed, false);
  assert.equal(state.errorCode, expectedErrorCode);
  for (const key of GEO_CAPABILITY_KEYS) {
    assert.equal(state.capabilities[key], false, `Capability '${key}' deve estar false.`);
  }
}

test('geo.v1.json é contrato declarativo alinhado com G1 e sem defaults runtime', () => {
  const contractPath = resolve(process.cwd(), 'schemas/contracts/geo.v1.json');
  const raw = JSON.parse(readFileSync(contractPath, 'utf8'));
  const meta = raw['x-sinse-geo-meta'];

  assert.equal(GEO_CONTRACT_ID, 'sinse.geo.capabilities.v1');
  assert.equal(GEO_CONTRACT_VERSION, '1.0.0');
  assert.equal(meta.masterConfigOwner, 'backend/app/config.py');
  assert.equal(meta.seedReference.datasetVersion, TERRITORIAL_DATASET_VERSION);
  assert.equal(meta.seedReference.geometryStatus, TERRITORIAL_GEOMETRY_STATUS);
  assert.equal(meta.seedReference.srid, TERRITORIAL_SRID);
  assert.equal(meta.provenance.noImplicitPromotion, true);
  assert.equal(meta.privacyInvariants.failClosedOnConfigError, true);
  assert.equal(meta.privacyInvariants.noPartialActivation, true);
  assert.equal(meta.privacyInvariants.coordinatesForbiddenInLogs, true);

  for (const [key, cap] of Object.entries<Record<string, unknown>>(meta.capabilities)) {
    assert.equal('default' in cap, false, `Capability '${key}' não deve declarar default runtime.`);
    assert.equal('defaultValue' in cap, false, `Capability '${key}' não deve declarar defaultValue runtime.`);
    assert.equal('enabled' in cap, false, `Capability '${key}' não deve declarar estado enabled runtime.`);
    assert.equal(typeof cap.envFlag, 'string');
  }

  assert.equal(GEO_OFFICIAL_JURISDICTION_ORIGINS.has('OFFICIAL_IGCA'), true);
  assert.equal(GEO_OFFICIAL_JURISDICTION_ORIGINS.size, 1);
  assert.equal(GEO_PROHIBITED_JURISDICTION_ORIGINS.has('PROVISIONAL_DERIVED'), true);
});

test('configuração por defeito mantém camada geoespacial integralmente desativada', () => {
  const state = evaluateGeoCapabilities(defaultConfig());
  assertFullyDisabled(state, null);
  assert.equal(state.sourceStatus, 'PROVISIONAL_DERIVED');
  assert.deepEqual(state.validationErrors, []);
  const summary = toGeoRuntimeAuditSummary(state);
  assert.doesNotThrow(() => assertNoCoordinateLeakInAudit(summary));
});

test('ativações válidas respeitam escopo mínimo e separam visualização de jurisdição', () => {
  // Master ON sem subflags => zero capacidades ativas
  const emptyOn = evaluateGeoCapabilities(defaultConfig({ geoEnabled: true }));
  assert.equal(emptyOn.geoEnabled, true);
  assert.equal(emptyOn.errorCode, null);
  assert.equal(emptyOn.jurisdictionAvailable, false);
  assert.equal(emptyOn.authoritativeJurisdictionAllowed, false);
  for (const key of GEO_CAPABILITY_KEYS) {
    assert.equal(emptyOn.capabilities[key], false);
  }

  // Catálogo + projeção SVG com PROVISIONAL_DERIVED => jurisdição permanece indisponível
  const visualState = evaluateGeoCapabilities(
    defaultConfig({
      geoEnabled: true,
      geoCatalogEnabled: true,
      geoVisualProjectionEnabled: true,
      geoSourceStatus: 'PROVISIONAL_DERIVED',
    }),
  );
  assert.equal(visualState.geoEnabled, true);
  assert.equal(visualState.datasetVersion, TERRITORIAL_DATASET_VERSION);
  assert.equal(visualState.capabilities.territorial_catalog_read, true);
  assert.equal(visualState.capabilities.svg_visual_projection, true);
  assert.equal(visualState.capabilities.jurisdictional_resolution, false);
  assert.equal(visualState.capabilities.external_tiles, false);
  assert.equal(visualState.capabilities.gps_capture, false);
  assert.equal(visualState.jurisdictionAvailable, false);
  assert.equal(visualState.authoritativeJurisdictionAllowed, false);

  // Tiles licenciados + GPS consentido válidos em modo provisório
  const auxState = evaluateGeoCapabilities(
    defaultConfig({
      geoEnabled: true,
      geoExternalTilesEnabled: true,
      geoTilesProviderId: 'licensed-provider-ao',
      geoTilesLicenseRef: 'LIC-2026-001',
      geoGpsCaptureEnabled: true,
      geoGpsMaxAccuracyMeters: 50,
    }),
  );
  assert.equal(auxState.geoEnabled, true);
  assert.equal(auxState.capabilities.external_tiles, true);
  assert.equal(auxState.capabilities.gps_capture, true);
  assert.equal(auxState.capabilities.territorial_catalog_read, false);
  assert.equal(auxState.jurisdictionAvailable, false);

  // OFFICIAL_IGCA válido ativa resolução jurisdicional explícita
  const officialState = evaluateGeoCapabilities(
    defaultConfig({
      geoEnabled: true,
      geoCatalogEnabled: true,
      geoJurisdictionEnabled: true,
      geoSourceStatus: 'OFFICIAL_IGCA',
      geoDatasetVersion: OFFICIAL_DATASET_VERSION,
      geoDatasetChecksumSha256: VALID_SHA256,
    }),
  );
  assert.equal(officialState.geoEnabled, true);
  assert.equal(officialState.sourceStatus, 'OFFICIAL_IGCA');
  assert.equal(officialState.datasetVersion, OFFICIAL_DATASET_VERSION);
  assert.equal(officialState.capabilities.territorial_catalog_read, true);
  assert.equal(officialState.capabilities.svg_visual_projection, false);
  assert.equal(officialState.capabilities.jurisdictional_resolution, true);
  assert.equal(officialState.jurisdictionAvailable, true);
  assert.equal(officialState.authoritativeJurisdictionAllowed, true);
  assert.equal(officialState.errorCode, null);
});

test('rejeições atómicas: zero ativação parcial em configs inválidas/contraditórias/incompletas', () => {
  const invalidCases: Array<[string, GeoConfigInput]> = [
    [
      'subflag órfã com GEO_ENABLED=false',
      defaultConfig({ geoEnabled: false, geoCatalogEnabled: true }),
    ],
    [
      'projeção SVG sem catálogo',
      defaultConfig({ geoEnabled: true, geoVisualProjectionEnabled: true }),
    ],
    [
      'jurisdição com PROVISIONAL_DERIVED',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoJurisdictionEnabled: true,
        geoSourceStatus: 'PROVISIONAL_DERIVED',
        geoDatasetVersion: OFFICIAL_DATASET_VERSION,
        geoDatasetChecksumSha256: VALID_SHA256,
      }),
    ],
    [
      'promoção implícita de versão provisória para OFFICIAL_IGCA',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoJurisdictionEnabled: true,
        geoSourceStatus: 'OFFICIAL_IGCA',
        geoDatasetVersion: TERRITORIAL_DATASET_VERSION,
        geoDatasetChecksumSha256: VALID_SHA256,
      }),
    ],
    [
      'OFFICIAL_IGCA sem versão',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoSourceStatus: 'OFFICIAL_IGCA',
        geoDatasetVersion: '',
        geoDatasetChecksumSha256: VALID_SHA256,
      }),
    ],
    [
      'OFFICIAL_IGCA com checksum inválido',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoSourceStatus: 'OFFICIAL_IGCA',
        geoDatasetVersion: OFFICIAL_DATASET_VERSION,
        geoDatasetChecksumSha256: 'deadbeef',
      }),
    ],
    [
      'tiles sem provider',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoExternalTilesEnabled: true,
        geoTilesLicenseRef: 'LIC-2026-001',
      }),
    ],
    [
      'tiles sem licença',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoExternalTilesEnabled: true,
        geoTilesProviderId: 'licensed-provider-ao',
      }),
    ],
    [
      'GPS com precisão 0',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoGpsCaptureEnabled: true,
        geoGpsMaxAccuracyMeters: 0,
      }),
    ],
    [
      'GPS com precisão negativa',
      defaultConfig({
        geoEnabled: true,
        geoGpsCaptureEnabled: true,
        geoGpsMaxAccuracyMeters: -10,
      }),
    ],
    [
      'GPS com NaN',
      defaultConfig({
        geoEnabled: true,
        geoGpsCaptureEnabled: true,
        geoGpsMaxAccuracyMeters: Number.NaN,
      }),
    ],
    [
      'GPS acima do limite de 5000m',
      defaultConfig({
        geoEnabled: true,
        geoGpsCaptureEnabled: true,
        geoGpsMaxAccuracyMeters: 5000.1,
      }),
    ],
    [
      'source status inválido',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoSourceStatus: 'GOOGLE_MAPS_FREE',
      }),
    ],
    [
      'checksum malformado mesmo em PROVISIONAL_DERIVED',
      defaultConfig({
        geoEnabled: true,
        geoCatalogEnabled: true,
        geoDatasetChecksumSha256: '1234',
      }),
    ],
    [
      'flag booleana inválida (runtime coercion)',
      defaultConfig({
        geoEnabled: 'true' as unknown as boolean,
        geoCatalogEnabled: true,
      }),
    ],
  ];

  for (const [label, cfg] of invalidCases) {
    const errors = validateGeoConfig(cfg);
    assert.ok(errors.length > 0, `Esperado erro de validação para: ${label}`);
    const state = evaluateGeoCapabilities(cfg);
    assertFullyDisabled(state, 'GEO_CONFIG_INVALID');
    assert.ok(state.validationErrors.length > 0, `Esperados validationErrors para: ${label}`);
  }
});

test('PROVISIONAL_DERIVED e origens não oficiais são estritamente bloqueadas para jurisdição', () => {
  assert.equal(isOriginAllowedForJurisdiction('OFFICIAL_IGCA'), true);
  assert.doesNotThrow(() => assertOriginAllowedForJurisdiction('OFFICIAL_IGCA'));

  const blocked = [
    'PROVISIONAL_DERIVED',
    'LICENSED_VENDOR',
    'USER_AUTHORIZED_GPS',
    'MANUAL_DECLARED',
    'SYNTHETIC_DEMO',
    'UNAVAILABLE',
    '',
    'UNKNOWN_ORIGIN',
  ];
  for (const origin of blocked) {
    assert.equal(isOriginAllowedForJurisdiction(origin), false, `Origem deveria ser bloqueada: '${origin}'`);
    assert.throws(() => assertOriginAllowedForJurisdiction(origin));
  }
});

test('resumo de auditoria runtime não expõe coordenadas sensíveis', () => {
  const state = evaluateGeoCapabilities(
    defaultConfig({
      geoEnabled: true,
      geoCatalogEnabled: true,
      geoVisualProjectionEnabled: true,
      geoGpsCaptureEnabled: true,
      geoGpsMaxAccuracyMeters: 25,
    }),
  );
  const summary = toGeoRuntimeAuditSummary(state);
  assert.doesNotThrow(() => assertNoCoordinateLeakInAudit(summary));
  const serialized = JSON.stringify(summary).toLowerCase();
  for (const forbidden of ['latitude', 'longitude', 'coordinates', 'coordenadas', '"lat"', '"lon"', '"lng"', '"gps"']) {
    assert.equal(serialized.includes(forbidden), false, `Chave proibida encontrada no resumo: ${forbidden}`);
  }
});

test('resolveVisualGeoFallbackState mantém fallback estritamente visual e nunca promove PROVISIONAL_DERIVED a jurisdição', () => {
  // Checksum malformado + tentativa de jurisdição com PROVISIONAL_DERIVED e GEO_ENABLED=true
  const provisionalAttempt = resolveVisualGeoFallbackState(
    defaultConfig({
      geoEnabled: true,
      geoCatalogEnabled: false,
      geoVisualProjectionEnabled: true,
      geoJurisdictionEnabled: true,
      geoSourceStatus: 'PROVISIONAL_DERIVED',
      geoDatasetChecksumSha256: 'bad-checksum',
      geoExternalTilesEnabled: true,
      geoGpsCaptureEnabled: true,
      geoGpsMaxAccuracyMeters: 0,
    }),
  );
  assert.equal(provisionalAttempt.geoEnabled, true);
  assert.equal(provisionalAttempt.visualFallbackActive, true);
  assert.equal(provisionalAttempt.fallbackMode, 'local-vector-osm-fallback');
  assert.equal(provisionalAttempt.tileLayerMode, 'local-vector');
  assert.equal(provisionalAttempt.sourceStatus, 'PROVISIONAL_DERIVED');
  assert.equal(provisionalAttempt.datasetVersion, TERRITORIAL_DATASET_VERSION);
  assert.equal(provisionalAttempt.capabilities.territorial_catalog_read, true);
  assert.equal(provisionalAttempt.capabilities.svg_visual_projection, true);
  assert.equal(provisionalAttempt.capabilities.jurisdictional_resolution, false);
  assert.equal(provisionalAttempt.capabilities.external_tiles, false);
  assert.equal(provisionalAttempt.capabilities.gps_capture, false);
  assert.equal(provisionalAttempt.jurisdictionAvailable, false);
  assert.equal(provisionalAttempt.authoritativeJurisdictionAllowed, false);

  // OFFICIAL_IGCA sem checksum + projecção visual -> rebaixa para PROVISIONAL_DERIVED sem autoridade jurisdicional
  const officialMissingChecksum = resolveVisualGeoFallbackState(
    defaultConfig({
      geoEnabled: true,
      geoCatalogEnabled: true,
      geoVisualProjectionEnabled: true,
      geoJurisdictionEnabled: true,
      geoSourceStatus: 'OFFICIAL_IGCA',
      geoDatasetVersion: OFFICIAL_DATASET_VERSION,
      geoDatasetChecksumSha256: '',
      geoGpsCaptureEnabled: true,
      geoGpsMaxAccuracyMeters: 50,
    }),
  );
  assert.equal(officialMissingChecksum.visualFallbackActive, true);
  assert.equal(officialMissingChecksum.sourceStatus, 'PROVISIONAL_DERIVED');
  assert.equal(officialMissingChecksum.capabilities.jurisdictional_resolution, false);
  assert.equal(officialMissingChecksum.capabilities.gps_capture, true);
  assert.equal(officialMissingChecksum.jurisdictionAvailable, false);
  assert.equal(officialMissingChecksum.authoritativeJurisdictionAllowed, false);

  // Sem GEO_ENABLED ou sem projecção visual -> mantém falha fechada
  const disabledFallback = resolveVisualGeoFallbackState(
    defaultConfig({ geoEnabled: false, geoVisualProjectionEnabled: true }),
  );
  assert.equal(disabledFallback.visualFallbackActive, false);
  assertFullyDisabled(disabledFallback, 'GEO_CONFIG_INVALID');
});
