import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  ROUTE_OWNERSHIP_MATRIX,
  buildApiUrl,
  classifyBackendRuntime,
  fetchBackendRuntime,
  normalizeBaseUrl,
  resetRuntimeCacheForTests,
  resolveApiBaseUrl,
  resolveRouteSupport,
} from '../src/api/runtime';
import {
  ApiError,
  apiClient,
  DOSSIERS_TRIAGE_PAGE_DEFAULT,
  DOSSIERS_TRIAGE_PAGE_MAX,
  validatePageBounds,
} from '../src/api/client';

const ROOT = path.resolve(process.cwd());

function normalizePath(rawPath: string): string {
  return rawPath.replace(/\{[^}]+\}/g, ':param').replace(/:[a-zA-Z0-9_]+/g, ':param');
}

function formatKey(method: string, routePath: string): string {
  return `${method.toUpperCase()} ${normalizePath(routePath)}`;
}

function extractFastApiRoutes(): Set<string> {
  const src = fs.readFileSync(path.join(ROOT, 'backend', 'app', 'main.py'), 'utf8');
  const routes = new Set<string>();
  const re = /@app\.(get|post|put|patch|delete)\(\s*["']([^"']+)["']/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(src)) !== null) {
    routes.add(formatKey(match[1], match[2]));
  }
  return routes;
}

function extractExpressRoutes(): Set<string> {
  const files = [
    path.join(ROOT, 'server.ts'),
    path.join(ROOT, 'server', 'connectorsPreview.ts'),
    path.join(ROOT, 'server', 'dossiersPreview.ts'),
    path.join(ROOT, 'server', 'mediaPreview.ts'),
    path.join(ROOT, 'server', 'watchlists.ts'),
  ];
  const routes = new Set<string>();
  const re = /app\.(get|post|put|patch|delete)\(\s*'([^']+)'/g;
  for (const file of files) {
    const src = fs.readFileSync(file, 'utf8');
    let match: RegExpExecArray | null;
    while ((match = re.exec(src)) !== null) {
      const routePath = match[2];
      if (routePath === '*') continue; // SPA HTML fallback, not an API route
      routes.add(formatKey(match[1], routePath));
    }
  }
  return routes;
}

test('route ownership matrix matches actual FastAPI and Express routes (31 shared, 28 FastAPI-only, 15 Express-only)', () => {
  const fastapiRoutes = extractFastApiRoutes();
  const expressRoutes = extractExpressRoutes();

  const actualShared = [...fastapiRoutes].filter((r) => expressRoutes.has(r)).sort();
  const actualFastApiOnly = [...fastapiRoutes].filter((r) => !expressRoutes.has(r)).sort();
  const actualExpressOnly = [...expressRoutes].filter((r) => !fastapiRoutes.has(r)).sort();

  const expectedShared = ROUTE_OWNERSHIP_MATRIX.shared.map((r) => formatKey(r.method, r.path)).sort();
  const expectedFastApiOnly = ROUTE_OWNERSHIP_MATRIX.fastapiOnly.map((r) => formatKey(r.method, r.path)).sort();
  const expectedExpressOnly = ROUTE_OWNERSHIP_MATRIX.expressOnly.map((r) => formatKey(r.method, r.path)).sort();

  assert.equal(actualShared.length, 31);
  assert.equal(actualFastApiOnly.length, 28);
  assert.equal(actualExpressOnly.length, 15);

  assert.deepEqual(actualShared, expectedShared);
  assert.deepEqual(actualFastApiOnly, expectedFastApiOnly);
  assert.deepEqual(actualExpressOnly, expectedExpressOnly);
});

test('runtime classifier and route support gate exclusive routes cleanly', () => {
  assert.equal(classifyBackendRuntime('node-preview'), 'node-preview');
  assert.equal(classifyBackendRuntime('fastapi-postgresql'), 'fastapi-postgresql');
  assert.equal(classifyBackendRuntime('other'), 'unknown');
  assert.equal(classifyBackendRuntime(undefined), 'unknown');

  assert.deepEqual(resolveRouteSupport('node-preview'), {
    fastapiConnectors: false,
    fastapiOsintAndTriage: false,
    fastapiDossiers: false,
    fastapiGeoCatalog: false,
    fastapiWatchlists: false,
    expressPreviewOsint: true,
    expressPreviewDossiers: true,
    expressPreviewWatchlists: true,
  });
  assert.deepEqual(resolveRouteSupport('fastapi-postgresql'), {
    fastapiConnectors: true,
    fastapiOsintAndTriage: true,
    fastapiDossiers: true,
    fastapiGeoCatalog: true,
    fastapiWatchlists: true,
    expressPreviewOsint: false,
    expressPreviewDossiers: false,
    expressPreviewWatchlists: false,
  });
  assert.deepEqual(resolveRouteSupport('unknown'), {
    fastapiConnectors: false,
    fastapiOsintAndTriage: false,
    fastapiDossiers: false,
    fastapiGeoCatalog: false,
    fastapiWatchlists: false,
    expressPreviewOsint: false,
    expressPreviewDossiers: false,
    expressPreviewWatchlists: false,
  });
});

test('fetchBackendRuntime fails closed to unknown on error and caches known runtimes', async () => {
  resetRuntimeCacheForTests();
  const original = apiClient.getSystemStatus;

  try {
    apiClient.getSystemStatus = async () => {
      throw new Error('offline');
    };
    const fallback = await fetchBackendRuntime({ forceRefresh: true });
    assert.equal(fallback, 'unknown');

    apiClient.getSystemStatus = async () =>
      ({ runtime: 'fastapi-postgresql' }) as Awaited<ReturnType<typeof original>>;
    const resolved = await fetchBackendRuntime();
    assert.equal(resolved, 'fastapi-postgresql');

    let calls = 0;
    apiClient.getSystemStatus = async () => {
      calls += 1;
      return { runtime: 'node-preview' } as Awaited<ReturnType<typeof original>>;
    };
    assert.equal(await fetchBackendRuntime(), 'fastapi-postgresql');
    assert.equal(calls, 0);
    assert.equal(await fetchBackendRuntime({ forceRefresh: true }), 'node-preview');
    assert.equal(calls, 1);
  } finally {
    apiClient.getSystemStatus = original;
    resetRuntimeCacheForTests();
  }
});

test('UI panels gate exclusive runtime routes and never mask 401/403/404/503 as success', () => {
  const connectorsSrc = fs.readFileSync(
    path.join(ROOT, 'src', 'components', 'ConnectorsPanel.tsx'),
    'utf8',
  );
  const dossiersSrc = fs.readFileSync(
    path.join(ROOT, 'src', 'components', 'DossiersWorkspacePanel.tsx'),
    'utf8',
  );

  // ConnectorsPanel must check runtime before every exclusive call.
  assert.match(connectorsSrc, /resolveRouteSupport\(activeRuntime\)\.fastapiConnectors/);
  assert.match(connectorsSrc, /resolveRouteSupport\(activeRuntime\)\.expressPreviewOsint/);
  assert.match(connectorsSrc, /RUNTIME_ROUTE_UNAVAILABLE/);
  assert.match(connectorsSrc, /RUNTIME_UNKNOWN/);

  // DossiersWorkspacePanel must gate /api/dossiers to fastapi-postgresql and /api/preview/dossiers to node-preview.
  assert.match(dossiersSrc, /support\.fastapiDossiers/);
  assert.match(dossiersSrc, /support\.expressPreviewDossiers/);
  assert.match(dossiersSrc, /DOSSIER_STORAGE_NOT_CONFIGURED/);

  // Error statuses remain explicitly propagated as errors/unavailable, never rewritten to success.
  assert.match(connectorsSrc, /err\.status === 401/);
  assert.match(connectorsSrc, /err\.status === 403/);
  assert.match(connectorsSrc, /err\.status === 503/);
  assert.match(connectorsSrc, /httpStatus:\s*err\.status/);
  assert.match(dossiersSrc, /norm\.httpStatus === 401/);
  assert.match(dossiersSrc, /norm\.httpStatus === 403/);
  assert.match(dossiersSrc, /norm\.httpStatus === 404/);
  assert.match(dossiersSrc, /norm\.httpStatus === 503/);
  assert.match(dossiersSrc, /setError\(norm\)/);

  // Ensure FastAPI and Express do not register cross-runtime shims for exclusive paths.
  const fastapiRoutes = extractFastApiRoutes();
  const expressRoutes = extractExpressRoutes();
  assert.equal([...fastapiRoutes].some((r) => r.includes(' /api/preview/')), false);
  assert.equal([...expressRoutes].some((r) => r.includes(' /api/connectors/')), false);
  assert.equal([...expressRoutes].some((r) => r.includes(' /api/triage')), false);
  assert.equal([...expressRoutes].some((r) => r.includes(' /api/dossiers')), false);
});

test('apiClient enforces pagination 25/100 and does not mask HTTP 401/403/404/503', async () => {
  assert.equal(DOSSIERS_TRIAGE_PAGE_DEFAULT, 25);
  assert.equal(DOSSIERS_TRIAGE_PAGE_MAX, 100);
  assert.deepEqual(validatePageBounds(), { limit: 25, offset: 0 });
  assert.deepEqual(validatePageBounds(100, 50), { limit: 100, offset: 50 });

  for (const [badLimit, badOffset] of [
    [0, 0],
    [101, 0],
    [-1, 0],
    [1.5, 0],
    [25, -1],
  ]) {
    assert.throws(
      () => validatePageBounds(badLimit, badOffset),
      (err: unknown) => err instanceof ApiError && err.status === 400 && err.code === 'INVALID_PAGINATION',
    );
  }

  const origFetch = globalThis.fetch;
  try {
    for (const status of [401, 403, 404, 503]) {
      globalThis.fetch = (async () =>
        new Response(
          JSON.stringify({
            error: `erro ${status}`,
            code: status === 503 ? 'DOSSIER_STORAGE_NOT_CONFIGURED' : `HTTP_${status}`,
          }),
          { status, headers: { 'Content-Type': 'application/json' } },
        )) as typeof fetch;

      await assert.rejects(
        () => apiClient.listDossiers({ limit: 25, offset: 0 }),
        (err: unknown) => err instanceof ApiError && err.status === status,
      );
      await assert.rejects(
        () => apiClient.getTriage({ limit: 25, offset: 0 }),
        (err: unknown) => err instanceof ApiError && err.status === status,
      );
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('runtime URL resolution normalizes trailing slashes and avoids same-origin CORS drift', () => {
  assert.equal(normalizeBaseUrl('https://sinse-api.onrender.com///'), 'https://sinse-api.onrender.com');
  assert.equal(normalizeBaseUrl('ftp://invalid.example'), '');
  assert.equal(resolveApiBaseUrl({ envApiUrl: '', currentOrigin: 'http://localhost:3000' }), '');
  assert.equal(
    resolveApiBaseUrl({ envApiUrl: 'http://localhost:3000/', currentOrigin: 'http://localhost:3000' }),
    '',
  );
  assert.equal(
    resolveApiBaseUrl({ envApiUrl: 'https://sinse-api.onrender.com/', currentOrigin: 'https://sila-govos-angola.web.app' }),
    'https://sinse-api.onrender.com',
  );
  assert.equal(
    resolveApiBaseUrl({
      envApiUrl: 'https://sinse-api.onrender.com/',
      currentOrigin: 'https://ais-dev-3wj5uteaohogzxlg562aoh-973909698488.europe-west2.run.app',
    }),
    '',
  );
  assert.equal(
    resolveApiBaseUrl({
      envApiUrl: 'https://sinse-api.onrender.com/',
      currentOrigin: 'https://ais-pre-3wj5uteaohogzxlg562aoh-973909698488.europe-west2.run.app',
    }),
    '',
  );
  assert.equal(buildApiUrl('api/health', 'https://sinse-api.onrender.com/'), 'https://sinse-api.onrender.com/api/health');
  assert.equal(buildApiUrl('/api/health', ''), '/api/health');
});
