import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SecurityStore } from '../server/core.ts';
import {
  DOCUMENT_ORIGIN_DEMO,
  DOCUMENT_ORIGIN_PERSISTED,
  DOCUMENT_ORIGIN_UNAVAILABLE,
  OBJECT_STORAGE_STATUS,
  STORAGE_UNAVAILABLE_CODE,
  isSyntheticDemoDocumentsEnabled,
  resolveDocumentsSource,
} from '../server/demoDocuments.ts';
import { MemoryCoreRepository, type CoreRepository } from '../server/repositories.ts';
import { validateDocumentDetailResponse } from '../src/api/client.ts';

async function withServer(
  store: SecurityStore,
  repo: CoreRepository | null,
  fn: (baseUrl: string) => Promise<void>,
) {
  const app = createApp(store, repo);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

async function loginAsAdmin(baseUrl: string): Promise<string> {
  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SINSE-Client' },
    body: JSON.stringify({ identifier: 'admin.sinse', password: 'StrongPassword2026!' }),
  });
  assert.equal(loginRes.status, 200);
  const setCookie = loginRes.headers.get('set-cookie');
  assert(setCookie);
  return setCookie.split(';')[0];
}

test('isSyntheticDemoDocumentsEnabled requires explicit opt-in and stays false in production', () => {
  assert.equal(isSyntheticDemoDocumentsEnabled({}), false);
  assert.equal(isSyntheticDemoDocumentsEnabled({ SINSE_DEMO_DOCUMENTS: 'false' }), false);
  assert.equal(isSyntheticDemoDocumentsEnabled({ SINSE_DEMO_DOCUMENTS: 'true' }), true);
  assert.equal(
    isSyntheticDemoDocumentsEnabled({ APP_ENV: 'production', SINSE_DEMO_DOCUMENTS: 'true' }),
    false,
  );
  assert.equal(
    isSyntheticDemoDocumentsEnabled({ NODE_ENV: 'production', SINSE_DEMO_DOCUMENTS: 'true' }),
    false,
  );
});

test('resolveDocumentsSource strictly separates 200 empty store, explicit demo-synthetic, and unavailable 503', () => {
  const empty = resolveDocumentsSource([], { allowSyntheticFallback: true });
  assert.equal(empty.available, true);
  assert.deepEqual(empty.docs, []);
  assert.equal(empty.sourceConnected, true);
  assert.equal(empty.isSynthetic, false);
  assert.equal(empty.origin, DOCUMENT_ORIGIN_PERSISTED);

  const unavailable = resolveDocumentsSource(null, { allowSyntheticFallback: false });
  assert.equal(unavailable.available, false);
  assert.equal(unavailable.sourceConnected, false);
  assert.equal(unavailable.isSynthetic, false);
  assert.equal(unavailable.origin, DOCUMENT_ORIGIN_UNAVAILABLE);
  assert.equal(unavailable.errorCode, STORAGE_UNAVAILABLE_CODE);

  const demo = resolveDocumentsSource(null, { allowSyntheticFallback: true });
  assert.equal(demo.available, true);
  assert.ok(demo.docs.length > 0);
  assert.equal(demo.sourceConnected, false);
  assert.equal(demo.isSynthetic, true);
  assert.equal(demo.origin, DOCUMENT_ORIGIN_DEMO);
  assert.equal(demo.objectStorageStatus, OBJECT_STORAGE_STATUS);
});

test('Express routes return 503 STORAGE_UNAVAILABLE on missing/failing store, 200 [] on empty store, additive provenance on getDocument, and never mask 401/403', async () => {
  const store = new SecurityStore({
    adminIdentifier: 'admin.sinse',
    adminPassword: 'StrongPassword2026!',
  });

  // 1. Missing repo without explicit demo flag -> 401 unauthenticated, 503 authenticated
  const prevDemo = process.env.SINSE_DEMO_DOCUMENTS;
  delete process.env.SINSE_DEMO_DOCUMENTS;
  try {
    await withServer(store, null, async (baseUrl) => {
      // Auth is never masked by 503
      const unauth = await fetch(`${baseUrl}/api/documents`);
      assert.equal(unauth.status, 401);

      const cookie = await loginAsAdmin(baseUrl);
      for (const route of ['/api/search?q=x', '/api/documents', '/api/documents/missing']) {
        const res = await fetch(`${baseUrl}${route}`, { headers: { Cookie: cookie } });
        assert.equal(res.status, 503, `Expected 503 on ${route}`);
        const body = (await res.json()) as Record<string, unknown>;
        assert.equal(body.code, STORAGE_UNAVAILABLE_CODE);
        assert.equal(body.sourceConnected, false);
        assert.equal(body.isSynthetic, false);
        assert.equal(body.origin, DOCUMENT_ORIGIN_UNAVAILABLE);
        assert.equal(body.objectStorageStatus, OBJECT_STORAGE_STATUS);
      }
    });

    // 2. Real available empty repo -> 200 [] with isSynthetic: false, sourceConnected: true
    const emptyRepo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
    await withServer(store, emptyRepo, async (baseUrl) => {
      const cookie = await loginAsAdmin(baseUrl);
      const searchRes = await fetch(`${baseUrl}/api/search?q=nada`, {
        headers: { Cookie: cookie },
      });
      assert.equal(searchRes.status, 200);
      const searchBody = (await searchRes.json()) as Record<string, unknown>;
      assert.deepEqual(searchBody.items, []);
      assert.equal(searchBody.total, 0);
      assert.equal(searchBody.sourceConnected, true);
      assert.equal(searchBody.isSynthetic, false);
      assert.equal(searchBody.origin, DOCUMENT_ORIGIN_PERSISTED);

      const listRes = await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: cookie } });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as Record<string, unknown>;
      assert.deepEqual(listBody.items, []);
      assert.equal(listBody.sourceConnected, true);
      assert.equal(listBody.isSynthetic, false);
      assert.equal(listBody.origin, DOCUMENT_ORIGIN_PERSISTED);

      // 3. Populated repo -> GET /api/documents/:docId preserves nested document + top-level provenance
      const created = emptyRepo.createMetadata(
        {
          recordKey: 'PARITY-01',
          entityType: 'documento',
          entityRef: 'ENT-PARITY-01',
          provenance: 'FONTE-OFICIAL',
          sourceRef: 'SRC-PARITY-01',
          tags: ['parity'],
          attributes: { estado: 'activo' },
        },
        'admin.sinse',
      );
      const detailRes = await fetch(`${baseUrl}/api/documents/${encodeURIComponent(created.id)}`, {
        headers: { Cookie: cookie },
      });
      assert.equal(detailRes.status, 200);
      const detailRaw = await detailRes.json();
      const validated = validateDocumentDetailResponse(detailRaw);
      assert.equal(validated.document.id, created.id);
      assert.equal(validated.sourceConnected, true);
      assert.equal(validated.isSynthetic, false);
      assert.equal(validated.origin, DOCUMENT_ORIGIN_PERSISTED);
      assert.equal(validated.objectStorageStatus, OBJECT_STORAGE_STATUS);
    });

    // 4. Failing repo read -> ALWAYS 503 STORAGE_UNAVAILABLE even if SINSE_DEMO_DOCUMENTS=true
    process.env.SINSE_DEMO_DOCUMENTS = 'true';
    const failingRepo = {
      listMetadata() {
        throw new Error('DB read error simulated');
      },
    } as unknown as CoreRepository;
    await withServer(store, failingRepo, async (baseUrl) => {
      const cookie = await loginAsAdmin(baseUrl);
      const res = await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: cookie } });
      assert.equal(res.status, 503);
      const body = (await res.json()) as Record<string, unknown>;
      assert.equal(body.code, STORAGE_UNAVAILABLE_CODE);
      assert.equal(body.isSynthetic, false);
    });

    // 5. Explicit non-prod demo mode with null repo -> 200 demo-synthetic tagged
    await withServer(store, null, async (baseUrl) => {
      const cookie = await loginAsAdmin(baseUrl);
      const listRes = await fetch(`${baseUrl}/api/documents`, { headers: { Cookie: cookie } });
      assert.equal(listRes.status, 200);
      const listBody = (await listRes.json()) as {
        items: Array<{ id: string }>;
        isSynthetic: boolean;
        sourceConnected: boolean;
        origin: string;
      };
      assert.equal(listBody.isSynthetic, true);
      assert.equal(listBody.sourceConnected, false);
      assert.equal(listBody.origin, DOCUMENT_ORIGIN_DEMO);
      assert.ok(listBody.items.length > 0);

      const firstId = listBody.items[0].id;
      const detailRes = await fetch(`${baseUrl}/api/documents/${encodeURIComponent(firstId)}`, {
        headers: { Cookie: cookie },
      });
      assert.equal(detailRes.status, 200);
      const validated = validateDocumentDetailResponse(await detailRes.json());
      assert.equal(validated.isSynthetic, true);
      assert.equal(validated.sourceConnected, false);
      assert.equal(validated.origin, DOCUMENT_ORIGIN_DEMO);
      assert.equal(validated.objectStorageStatus, OBJECT_STORAGE_STATUS);
    });
  } finally {
    if (prevDemo === undefined) {
      delete process.env.SINSE_DEMO_DOCUMENTS;
    } else {
      process.env.SINSE_DEMO_DOCUMENTS = prevDemo;
    }
  }
});

test('validateDocumentDetailResponse rejects missing or contradictory provenance fail-closed', () => {
  const validDoc = { id: 'd1', title: 'T', content: 'C', isSynthetic: false };
  // Missing top-level provenance
  assert.throws(() => validateDocumentDetailResponse({ document: validDoc }));
  // Contradictory sourceConnected + isSynthetic
  assert.throws(() =>
    validateDocumentDetailResponse({
      document: { ...validDoc, isSynthetic: true },
      sourceConnected: true,
      isSynthetic: true,
      origin: 'demo-synthetic',
      objectStorageStatus: OBJECT_STORAGE_STATUS,
    }),
  );
  // Contradictory nested document.isSynthetic vs top-level isSynthetic
  assert.throws(() =>
    validateDocumentDetailResponse({
      document: { ...validDoc, isSynthetic: true },
      sourceConnected: true,
      isSynthetic: false,
      origin: 'metadata-persisted',
      objectStorageStatus: OBJECT_STORAGE_STATUS,
    }),
  );
});
