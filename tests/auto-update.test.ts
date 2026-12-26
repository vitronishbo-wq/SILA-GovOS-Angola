import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  canAttemptReload,
  createAutoUpdateController,
  extractApiContractVersion,
  hasBuildChanged,
  isSafeVersionManifest,
  recordReloadAttempt,
  shouldDeferReload,
  type StorageLike,
} from '../src/services/autoUpdate.ts';

function createMemoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => {
      map.set(key, value);
    },
  };
}

test('isSafeVersionManifest validates shape and rejects unsafe payloads', () => {
  assert.deepEqual(
    isSafeVersionManifest({
      app: 'sinse',
      buildId: 'abc123-def456',
      builtAt: '2026-12-26T00:00:00.000Z',
    }),
    {
      app: 'sinse',
      buildId: 'abc123-def456',
      builtAt: '2026-12-26T00:00:00.000Z',
    },
  );
  assert.equal(isSafeVersionManifest(null), null);
  assert.equal(isSafeVersionManifest({ app: 'other', buildId: 'abc123' }), null);
  assert.equal(isSafeVersionManifest({ app: 'sinse', buildId: '../evil?x=1' }), null);
  assert.equal(isSafeVersionManifest({ app: 'sinse', buildId: '' }), null);
});

test('hasBuildChanged ignores dev builds and detects real version changes', () => {
  assert.equal(hasBuildChanged('dev', 'abc123'), false);
  assert.equal(hasBuildChanged('abc123', 'dev'), false);
  assert.equal(hasBuildChanged('abc123', 'abc123'), false);
  assert.equal(hasBuildChanged('', 'abc123'), false);
  assert.equal(hasBuildChanged('abc123', 'def456'), true);
});

test('anti-loop guard blocks duplicate reloads inside cooldown and caps window attempts', () => {
  const storage = createMemoryStorage();
  const t0 = 1_000_000;

  assert.equal(canAttemptReload(storage, 'build-2', t0, 60_000, 300_000, 2), true);
  recordReloadAttempt(storage, 'build-2', t0, 300_000);

  // Same build inside cooldown -> blocked
  assert.equal(canAttemptReload(storage, 'build-2', t0 + 10_000, 60_000, 300_000, 2), false);
  // Different build still allowed once
  assert.equal(canAttemptReload(storage, 'build-3', t0 + 10_000, 60_000, 300_000, 2), true);

  recordReloadAttempt(storage, 'build-3', t0 + 10_000, 300_000);
  // Max attempts (2) reached inside 5-minute window -> blocked even for brand-new build
  assert.equal(canAttemptReload(storage, 'build-4', t0 + 20_000, 60_000, 300_000, 2), false);
  // After window expires -> allowed again
  assert.equal(canAttemptReload(storage, 'build-4', t0 + 320_000, 60_000, 300_000, 2), true);
});

test('shouldDeferReload protects active input without blocking background idle tabs', () => {
  const now = 50_000;
  // Actively focused input on visible tab -> defer
  assert.equal(
    shouldDeferReload({
      visibilityState: 'visible',
      activeElement: { tagName: 'INPUT', type: 'text', value: '' },
      lastInputAt: 0,
      now,
    }),
    true,
  );
  // Recent typing -> defer even on hidden tab
  assert.equal(
    shouldDeferReload({
      visibilityState: 'hidden',
      activeElement: null,
      lastInputAt: now - 3_000,
      now,
      idleGraceMs: 15_000,
    }),
    true,
  );
  // Empty focused input on hidden tab after idle grace -> allow background swap
  assert.equal(
    shouldDeferReload({
      visibilityState: 'hidden',
      activeElement: { tagName: 'INPUT', type: 'text', value: '   ' },
      lastInputAt: now - 20_000,
      now,
      idleGraceMs: 15_000,
    }),
    false,
  );
  // Dirty focused input on hidden tab -> defer to avoid losing unsaved text
  assert.equal(
    shouldDeferReload({
      visibilityState: 'hidden',
      activeElement: { tagName: 'TEXTAREA', value: 'relatorio pendente' },
      lastInputAt: now - 20_000,
      now,
      idleGraceMs: 15_000,
    }),
    true,
  );
  // Button focus on visible tab after idle grace -> allow reload
  assert.equal(
    shouldDeferReload({
      visibilityState: 'visible',
      activeElement: { tagName: 'INPUT', type: 'button', value: 'Abrir' },
      lastInputAt: 0,
      now,
    }),
    false,
  );
});

test('extractApiContractVersion validates API health contract field', () => {
  assert.equal(extractApiContractVersion({ apiContractVersion: '1.0.0' }), '1.0.0');
  assert.equal(extractApiContractVersion({ apiContractVersion: 'invalid space' }), null);
  assert.equal(extractApiContractVersion({}), null);
});

test('controller triggers silent reload on new buildId and suppresses repeat loop', async () => {
  const storage = createMemoryStorage();
  let reloads = 0;
  let remoteBuild = 'build-a';
  const requestedUrls: string[] = [];

  const controller = createAutoUpdateController({
    currentBuildId: 'build-a',
    manifestUrl: '/version.json',
    healthUrl: '/api/health',
    storage,
    fetchImpl: (async (url: string | URL | Request) => {
      const asStr = String(url);
      requestedUrls.push(asStr);
      if (asStr.startsWith('/version.json')) {
        return new Response(JSON.stringify({ app: 'sinse', buildId: remoteBuild }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ apiContractVersion: '1.0.0' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch,
    onReload: async () => {
      reloads += 1;
    },
  });

  try {
    // Same build -> no reload
    assert.equal(await controller.checkNow('poll'), false);
    assert.equal(reloads, 0);
    assert.ok(requestedUrls[0].includes('_='));

    // New build deployed -> silent reload triggered
    remoteBuild = 'build-b';
    assert.equal(await controller.checkNow('poll'), true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(reloads, 1);

    // Repeating same check inside cooldown -> blocked by anti-loop guard
    assert.equal(await controller.checkNow('poll'), true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(reloads, 1);
  } finally {
    controller.stop();
  }
});

test('controller detects Render backend apiContractVersion drift', async () => {
  const storage = createMemoryStorage();
  let reloads = 0;
  let contract = '1.0.0';

  const controller = createAutoUpdateController({
    currentBuildId: 'build-a',
    manifestUrl: '/version.json',
    healthUrl: 'https://sinse-api.onrender.com/api/health',
    healthPollIntervalMs: 0,
    storage,
    fetchImpl: (async (url: string | URL | Request) => {
      const asStr = String(url);
      if (asStr.startsWith('/version.json')) {
        return new Response(JSON.stringify({ app: 'sinse', buildId: 'build-a' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({ apiContractVersion: contract }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as typeof fetch,
    onReload: async () => {
      reloads += 1;
    },
  });

  try {
    assert.equal(await controller.checkNow('boot'), false);
    assert.equal(reloads, 0);

    contract = '1.1.0';
    assert.equal(await controller.checkNow('visibility'), true);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(reloads, 1);
  } finally {
    controller.stop();
  }
});

test('controller is completely inert in dev mode', async () => {
  let called = false;
  const controller = createAutoUpdateController({
    currentBuildId: 'dev',
    fetchImpl: (async () => {
      called = true;
      return new Response('{}', { status: 200 });
    }) as typeof fetch,
  });
  try {
    assert.equal(await controller.checkNow('poll'), false);
    assert.equal(called, false);
  } finally {
    controller.stop();
  }
});

test('firebase.json enforces no-cache on entry/manifest and immutable caching on hashed assets', () => {
  const raw = fs.readFileSync(path.join(process.cwd(), 'firebase.json'), 'utf8');
  const parsed = JSON.parse(raw) as {
    hosting?: { headers?: Array<{ source: string; headers: Array<{ key: string; value: string }> }> };
  };
  const rules = parsed.hosting?.headers ?? [];
  const headerValue = (source: string, key: string) =>
    rules.find((r) => r.source === source)?.headers.find((h) => h.key === key)?.value;

  assert.equal(headerValue('/', 'Cache-Control'), 'no-cache, no-store, must-revalidate');
  assert.equal(headerValue('**/*.html', 'Cache-Control'), 'no-cache, no-store, must-revalidate');
  assert.equal(headerValue('/version.json', 'Cache-Control'), 'no-cache, no-store, must-revalidate');
  assert.equal(headerValue('/assets/**', 'Cache-Control'), 'public, max-age=31536000, immutable');
});
