import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.js';
import { ROLES, SecurityStore } from '../server/core.js';
import { MemoryCoreRepository } from '../server/repositories.js';
import {
  resolveWatchlistsBasePath,
  validateWatchlistAlertFeedResponse,
  validateWatchlistEnvelope,
  validateWatchlistListResponse,
} from '../src/api/client.js';

async function startServer(app: ReturnType<typeof createApp>) {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Failed to bind ephemeral server port.');
  }
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

function createAuthedStore() {
  const store = new SecurityStore({
    enableBootstrap: false,
    adminIdentifier: 'admin.test',
    adminPassword: 'StrongPassword#2026',
  });
  store.seedUser('analyst.test', 'AnalystPass#2026', 'analyst');
  store.seedUser('auditor.test', 'AuditorPass#2026', 'auditor');
  return store;
}

async function login(baseUrl: string, identifier: string, password: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'SINSE-Client',
    },
    body: JSON.stringify({ identifier, password }),
  });
  assert.equal(res.status, 200);
  const cookie = res.headers.get('set-cookie');
  assert.ok(cookie);
  return cookie.split(';')[0];
}

test('watchlists fail closed with 503 when persistence repository is unconfigured', async () => {
  const store = createAuthedStore();
  const app = createApp(store, null);
  const srv = await startServer(app);
  try {
    const cookie = await login(srv.baseUrl, 'analyst.test', 'AnalystPass#2026');
    const res = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      headers: { Cookie: cookie },
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { code: string; status: string };
    assert.equal(body.code, 'PERSISTENCE_NOT_CONFIGURED');
    assert.equal(body.status, 'BLOQUEADO');
  } finally {
    await srv.close();
  }
});

test('watchlists full lifecycle: CRUD, idempotency, toggle, evaluation dedupe, cursor polling, ack, and RBAC', async () => {
  const store = createAuthedStore();
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  repo.createMetadata(
    {
      recordKey: 'PROC-LUA-001',
      entityType: 'processo',
      entityRef: 'ENT-PORTO-01',
      provenance: 'registo-sintetico',
      sourceRef: 'SRC-01',
      tags: ['porto', 'luanda'],
      attributes: { provincia: 'Luanda', prioridade: 'alta' },
    },
    'analyst.test',
  );
  repo.createMetadata(
    {
      recordKey: 'INFRA-BENG-002',
      entityType: 'infraestrutura',
      entityRef: 'ENT-CABO-02',
      provenance: 'registo-sintetico',
      sourceRef: 'SRC-02',
      tags: ['energia'],
      attributes: { provincia: 'Benguela' },
    },
    'analyst.test',
  );
  repo.createMetadata(
    {
      recordKey: 'DOC-LUA-003',
      entityType: 'documento',
      entityRef: 'ENT-DOC-03',
      provenance: 'registo-sintetico',
      sourceRef: 'SRC-03',
      tags: ['relatorio', 'luanda'],
      attributes: { provincia: 'Luanda', assunto: 'porto' },
    },
    'analyst.test',
  );

  const app = createApp(store, repo);
  const srv = await startServer(app);

  try {
    // Unauthenticated rejected
    const unauth = await fetch(`${srv.baseUrl}/api/preview/watchlists`);
    assert.equal(unauth.status, 401);

    const analystCookie = await login(srv.baseUrl, 'analyst.test', 'AnalystPass#2026');
    const auditorCookie = await login(srv.baseUrl, 'auditor.test', 'AuditorPass#2026');

    // PII rejected on creation
    const piiRes = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        name: 'Watchlist Inválida',
        keywords: ['luanda'],
        bi: '000000000LA000',
      }),
    });
    assert.equal(piiRes.status, 400);
    assert.equal(((await piiRes.json()) as { code: string }).code, 'WATCHLIST_PII_REJECTED');

    // Classification escalation above PUBLICO is blocked fail-closed (403 CLEARANCE_PROVIDER_UNCONFIGURED)
    const escCreateRank = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        name: 'Escalada Rank',
        keywords: ['luanda'],
        classificationRank: 3,
      }),
    });
    assert.equal(escCreateRank.status, 403);
    assert.equal(((await escCreateRank.json()) as { code: string }).code, 'CLEARANCE_PROVIDER_UNCONFIGURED');

    const escCreateLevel = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        name: 'Escalada Level',
        keywords: ['luanda'],
        classificationLevel: 'SECRETO',
      }),
    });
    assert.equal(escCreateLevel.status, 403);
    assert.equal(((await escCreateLevel.json()) as { code: string }).code, 'CLEARANCE_PROVIDER_UNCONFIGURED');

    // Manual status override on create is rejected (400)
    const manualStatusCreate = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        name: 'Status Manual',
        keywords: ['luanda'],
        status: 'PAUSADO',
      }),
    });
    assert.equal(manualStatusCreate.status, 400);
    assert.equal(((await manualStatusCreate.json()) as { code: string }).code, 'WATCHLIST_VALIDATION_ERROR');

    // Create watchlist with idempotency key
    const createPayload = {
      name: 'Corredor Luanda',
      keywords: ['luanda', 'porto'],
      entityType: 'processo',
      severity: 'HIGH',
      intervalSeconds: 30,
      clientRequestId: 'req-create-001',
    };
    const c1 = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify(createPayload),
    });
    assert.equal(c1.status, 201);
    const createdEnv = validateWatchlistEnvelope(await c1.json(), 'record') as unknown as {
      data: { id: string; status: string; version: number; classificationLevel: string; classificationRank: number };
      meta: { storageMode: string; isSynthetic: boolean; clearanceCeiling: string; clearanceLockedReason: string };
    };
    assert.equal(createdEnv.data.status, 'ACTIVO');
    assert.equal(createdEnv.data.version, 1);
    assert.equal(createdEnv.data.classificationLevel, 'PUBLICO');
    assert.equal(createdEnv.data.classificationRank, 1);
    assert.equal(createdEnv.meta.storageMode, 'in-memory-preview');
    assert.equal(createdEnv.meta.isSynthetic, true);
    assert.equal(createdEnv.meta.clearanceCeiling, 'PUBLICO');
    assert.equal(createdEnv.meta.clearanceLockedReason, 'CLEARANCE_PROVIDER_UNCONFIGURED');
    const wlId = createdEnv.data.id;

    // Duplicate create with same clientRequestId returns existing (no duplicate)
    const c2 = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify(createPayload),
    });
    assert.equal(c2.status, 200);
    const dupBody = (await c2.json()) as { data: { id: string }; meta: { deduplicated: boolean } };
    assert.equal(dupBody.data.id, wlId);
    assert.equal(dupBody.meta.deduplicated, true);

    // Auditor can read watchlists but cannot write/create/toggle/ack
    const audList = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(audList.status, 200);
    const validatedList = validateWatchlistListResponse(await audList.json());
    assert.equal(validatedList.data.length, 1);

    const audCreate = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: auditorCookie,
      },
      body: JSON.stringify({ name: 'Tentativa Auditor', keywords: ['energia'] }),
    });
    assert.equal(audCreate.status, 403);

    // Classification escalation and manual status override rejected on PATCH
    const escPatch = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ classificationLevel: 'SECRETO' }),
    });
    assert.equal(escPatch.status, 403);
    assert.equal(((await escPatch.json()) as { code: string }).code, 'CLEARANCE_PROVIDER_UNCONFIGURED');

    const manualStatusPatch = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ status: 'PAUSADO' }),
    });
    assert.equal(manualStatusPatch.status, 400);
    assert.equal(((await manualStatusPatch.json()) as { code: string }).code, 'WATCHLIST_VALIDATION_ERROR');

    // Update watchlist increments version
    const patchRes = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ name: 'Corredor Luanda Revisto' }),
    });
    assert.equal(patchRes.status, 200);
    const patched = validateWatchlistEnvelope(await patchRes.json(), 'record') as {
      data: { name: string; version: number };
    };
    assert.equal(patched.data.name, 'Corredor Luanda Revisto');
    assert.equal(patched.data.version, 2);

    // Evaluate twice -> 1 created alert, 1 deduplicated
    const ev1 = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}/evaluate`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'SINSE-Client', Cookie: analystCookie },
    });
    assert.equal(ev1.status, 200);
    const ev1Body = (await ev1.json()) as {
      data: { createdAlerts: Array<{ id: string; seq: number; status: string }>; deduplicatedCount: number };
    };
    assert.equal(ev1Body.data.createdAlerts.length, 1);
    assert.equal(ev1Body.data.createdAlerts[0].status, 'PROCESSAMENTO');
    assert.equal(ev1Body.data.deduplicatedCount, 0);
    const alertId = ev1Body.data.createdAlerts[0].id;

    const ev2 = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}/evaluate`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'SINSE-Client', Cookie: analystCookie },
    });
    assert.equal(ev2.status, 200);
    const ev2Body = (await ev2.json()) as {
      data: { createdAlerts: unknown[]; deduplicatedCount: number };
    };
    assert.equal(ev2Body.data.createdAlerts.length, 0);
    assert.equal(ev2Body.data.deduplicatedCount, 1);

    // Reject invalid cursor
    const badCursor = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts?since=abc`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(badCursor.status, 400);

    // Cursor polling delivers alert and transitions PROCESSAMENTO -> ENTREGUE
    const poll1 = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts?since=0&limit=25`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(poll1.status, 200);
    const feed1 = validateWatchlistAlertFeedResponse(await poll1.json());
    assert.equal(feed1.data.length, 1);
    assert.equal(feed1.data[0].id, alertId);
    assert.equal(feed1.data[0].status, 'ENTREGUE');
    assert.ok(feed1.data[0].deliveredAt);
    assert.equal(feed1.meta.nextCursor, 1);

    // Subsequent poll using nextCursor returns no duplicates
    const poll2 = await fetch(
      `${srv.baseUrl}/api/preview/watchlists/alerts?since=${feed1.meta.nextCursor}&limit=25`,
      { headers: { Cookie: analystCookie } },
    );
    assert.equal(poll2.status, 200);
    const feed2 = validateWatchlistAlertFeedResponse(await poll2.json());
    assert.equal(feed2.data.length, 0);
    assert.equal(feed2.meta.nextCursor, 1);

    // Ack rejects non-string note and PII keys (400)
    const ackNonString = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts/${alertId}/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ note: 12345 }),
    });
    assert.equal(ackNonString.status, 400);

    const ackPii = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts/${alertId}/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ note: 'ok', telefone: '+244900000000' }),
    });
    assert.equal(ackPii.status, 400);
    assert.equal(((await ackPii.json()) as { code: string }).code, 'WATCHLIST_PII_REJECTED');

    // Acknowledge is idempotent
    const ack1 = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts/${alertId}/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ note: 'Verificado pelo analista.' }),
    });
    assert.equal(ack1.status, 200);
    const ack1Body = (await ack1.json()) as {
      data: { acknowledgedBy: string; acknowledgedAt: string };
      meta: { alreadyAcknowledged: boolean };
    };
    assert.equal(ack1Body.data.acknowledgedBy, 'analyst.test');
    assert.equal(ack1Body.meta.alreadyAcknowledged, false);

    const ack2 = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts/${alertId}/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ note: 'Repetido' }),
    });
    assert.equal(ack2.status, 200);
    const ack2Body = (await ack2.json()) as {
      data: { acknowledgedAt: string };
      meta: { alreadyAcknowledged: boolean };
    };
    assert.equal(ack2Body.meta.alreadyAcknowledged, true);
    assert.equal(ack2Body.data.acknowledgedAt, ack1Body.data.acknowledgedAt);

    // Toggle ACTIVO -> PAUSADO blocks evaluation
    const toggle = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}/toggle`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({ active: false }),
    });
    assert.equal(toggle.status, 200);
    assert.equal(((await toggle.json()) as { data: { status: string } }).data.status, 'PAUSADO');

    const evalPaused = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}/evaluate`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'SINSE-Client', Cookie: analystCookie },
    });
    assert.equal(evalPaused.status, 409);

    // Live permission revocation blocks subsequent polling immediately
    const originalAnalystPerms = [...ROLES.analyst.permissions];
    try {
      ROLES.analyst.permissions = originalAnalystPerms.filter((p) => p !== 'metadata:read');
      const revokedPoll = await fetch(`${srv.baseUrl}/api/preview/watchlists/alerts?since=0`, {
        headers: { Cookie: analystCookie },
      });
      assert.equal(revokedPoll.status, 403);
    } finally {
      ROLES.analyst.permissions = originalAnalystPerms;
    }

    // Detail endpoint includes recentAlerts and append-only versionHistory
    const detailRes = await fetch(`${srv.baseUrl}/api/preview/watchlists/${wlId}`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(detailRes.status, 200);
    const detailEnv = validateWatchlistEnvelope(await detailRes.json(), 'detail') as unknown as {
      data: {
        recentAlerts: unknown[];
        versionHistory: Array<{
          version: number;
          changeType: 'created' | 'updated' | 'toggled';
          snapshot: { status: string };
        }>;
      };
    };
    assert.equal(detailEnv.data.recentAlerts.length, 1);
    assert.deepEqual(
      detailEnv.data.versionHistory.map((v) => ({
        version: v.version,
        changeType: v.changeType,
        status: v.snapshot.status,
      })),
      [
        { version: 1, changeType: 'created', status: 'ACTIVO' },
        { version: 2, changeType: 'updated', status: 'ACTIVO' },
        { version: 3, changeType: 'toggled', status: 'PAUSADO' },
      ],
    );

    // Scope filtering: scope='documents' matches only documento records
    const docWlRes = await fetch(`${srv.baseUrl}/api/preview/watchlists`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        name: 'Apenas Documentos',
        scope: 'documents',
        keywords: ['luanda'],
      }),
    });
    assert.equal(docWlRes.status, 201);
    const docWl = validateWatchlistEnvelope(await docWlRes.json(), 'record') as {
      data: { id: string; scope: string };
    };
    assert.equal(docWl.data.scope, 'documents');

    const docEvalRes = await fetch(`${srv.baseUrl}/api/preview/watchlists/${docWl.data.id}/evaluate`, {
      method: 'POST',
      headers: { 'X-Requested-With': 'SINSE-Client', Cookie: analystCookie },
    });
    assert.equal(docEvalRes.status, 200);
    const docEvalEnv = validateWatchlistEnvelope(await docEvalRes.json(), 'evaluation') as unknown as {
      data: {
        createdAlerts: Array<{ sourceRecordKey: string }>;
      };
    };
    assert.equal(docEvalEnv.data.createdAlerts.length, 1);
    assert.equal(docEvalEnv.data.createdAlerts[0].sourceRecordKey, 'DOC-LUA-003');

    // Audit trail verification: DELIVERED emitted once (not on empty poll), REJECTED emitted for failures
    const auditRes = await fetch(`${srv.baseUrl}/api/audit?scope=admin&limit=100`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(auditRes.status, 200);
    const auditBody = (await auditRes.json()) as {
      events: Array<{ event: string }>;
    };
    const deliveredEvents = auditBody.events.filter((e) => e.event === 'WATCHLIST_ALERTS_DELIVERED');
    const rejectedEvents = auditBody.events.filter((e) => e.event === 'WATCHLIST_REJECTED');
    assert.equal(deliveredEvents.length, 1);
    assert.ok(rejectedEvents.length >= 5);
  } finally {
    await srv.close();
  }
});

test('client watchlist validators fail closed on missing or contradictory provenance', () => {
  const validMeta = {
    storageMode: 'in-memory-preview',
    isSynthetic: true,
    clearanceCeiling: 'PUBLICO',
    clearanceLockedReason: 'CLEARANCE_PROVIDER_UNCONFIGURED',
    deliveryMode: 'cursor-polling',
    serverTime: '2026-12-29T08:00:00.000Z',
  };
  const validWatchlist = {
    id: 'wl-1',
    name: 'Teste',
    keywords: ['luanda'],
    status: 'ACTIVO',
    classificationLevel: 'PUBLICO',
    classificationRank: 1,
    isSynthetic: true,
  };
  const validAlert = {
    id: 'al-1',
    seq: 1,
    dedupeKey: 'k1',
    status: 'ENTREGUE',
    classificationLevel: 'PUBLICO',
    classificationRank: 1,
    isSynthetic: true,
  };

  // Missing clearanceCeiling / storageMode
  assert.throws(
    () =>
      validateWatchlistListResponse({
        contractVersion: '1.0.0',
        data: [validWatchlist],
        meta: { ...validMeta, clearanceCeiling: '' },
      }),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_PROVENANCE',
  );

  // Contradiction: in-memory-preview with isSynthetic: false
  assert.throws(
    () =>
      validateWatchlistAlertFeedResponse({
        contractVersion: '1.0.0',
        data: [validAlert],
        meta: { ...validMeta, isSynthetic: false, nextCursor: 1, highWaterSeq: 1, hasMore: false },
      }),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_PROVENANCE',
  );

  // Contradiction: item isSynthetic disagrees with meta isSynthetic
  assert.throws(
    () =>
      validateWatchlistEnvelope(
        {
          contractVersion: '1.0.0',
          data: { ...validWatchlist, isSynthetic: false },
          meta: validMeta,
        },
        'record',
      ),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_PROVENANCE',
  );

  // Missing classificationLevel / classificationRank
  assert.throws(
    () =>
      validateWatchlistEnvelope(
        {
          contractVersion: '1.0.0',
          data: { ...validWatchlist, classificationLevel: undefined },
          meta: validMeta,
        },
        'record',
      ),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_ENVELOPE',
  );

  // Detail missing versionHistory
  assert.throws(
    () =>
      validateWatchlistEnvelope(
        {
          contractVersion: '1.0.0',
          data: { ...validWatchlist, recentAlerts: [] },
          meta: validMeta,
        },
        'detail',
      ),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_ENVELOPE',
  );
});

test('resolveWatchlistsBasePath and provenance validator enforce runtime isolation', () => {
  assert.equal(resolveWatchlistsBasePath('fastapi-postgresql'), '/api/watchlists');
  assert.equal(resolveWatchlistsBasePath('node-preview'), '/api/preview/watchlists');
  assert.throws(
    () => resolveWatchlistsBasePath('unknown'),
    (err: unknown) => (err as { code?: string; status?: number }).code === 'RUNTIME_UNKNOWN' && (err as { status?: number }).status === 503,
  );

  const pgMeta = {
    storageMode: 'postgresql',
    isSynthetic: false,
    clearanceCeiling: 'DYNAMIC',
    clearanceLockedReason: null,
    deliveryMode: 'outbox-cursor-polling',
    serverTime: new Date().toISOString(),
  };
  const pgRecord = {
    id: 'wl-pg-1',
    name: 'Regra Real',
    keywords: ['luanda'],
    entityType: '',
    scope: 'all',
    severity: 'HIGH',
    status: 'ACTIVO',
    classificationRank: 1,
    classificationLevel: 'PUBLICO',
    isSynthetic: false,
    storageMode: 'postgresql',
  };
  const okPg = validateWatchlistEnvelope(
    { contractVersion: '1.0.0', data: pgRecord, meta: pgMeta },
    'record',
  );
  assert.equal(okPg.meta.storageMode, 'postgresql');
  assert.equal(okPg.meta.clearanceLockedReason, null);

  // PostgreSQL cannot claim isSynthetic=true
  assert.throws(
    () =>
      validateWatchlistEnvelope(
        {
          contractVersion: '1.0.0',
          data: { ...pgRecord, isSynthetic: true },
          meta: { ...pgMeta, isSynthetic: true },
        },
        'record',
      ),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_PROVENANCE',
  );

  // in-memory-preview must carry a non-empty clearanceLockedReason
  assert.throws(
    () =>
      validateWatchlistEnvelope(
        {
          contractVersion: '1.0.0',
          data: { ...pgRecord, isSynthetic: true, storageMode: 'in-memory-preview' },
          meta: { ...pgMeta, storageMode: 'in-memory-preview', isSynthetic: true, clearanceLockedReason: null },
        },
        'record',
      ),
    (err: unknown) => (err as { code?: string }).code === 'INVALID_PROVENANCE',
  );
});
