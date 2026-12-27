import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SecurityStore } from '../server/core.ts';

async function withServer(
  store: SecurityStore,
  fn: (baseUrl: string) => Promise<void>,
) {
  const app = createApp(store);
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

test('missing env disables bootstrap (403) without crashing', async () => {
  const store = new SecurityStore({
    adminIdentifier: '',
    adminPassword: '',
    enableBootstrap: false,
    bootstrapToken: '',
  });
  await withServer(store, async (baseUrl) => {
    const sessRes = await fetch(`${baseUrl}/api/auth/session`);
    assert.equal(sessRes.status, 200);
    const sess = (await sessRes.json()) as { authenticated: boolean; bootstrapRequired: boolean };
    assert.equal(sess.authenticated, false);
    assert.equal(sess.bootstrapRequired, false);

    const bootRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SINSE-Client' },
      body: JSON.stringify({ identifier: 'operador.sinse', password: 'Credencial-Forte-2026' }),
    });
    assert.equal(bootRes.status, 403);
  });
});

test('bootstrap requires explicit flag + valid token, locks after claim (409), and sets env-aware cookies', async () => {
  const token = 'boot-token-seguro-0123456789';
  const store = new SecurityStore({ enableBootstrap: true, bootstrapToken: token });
  await withServer(store, async (baseUrl) => {
    // Wrong token -> 403
    const badTokenRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        'X-Bootstrap-Token': 'token-errado-000000000000',
      },
      body: JSON.stringify({ identifier: 'admin.sinse', password: 'Credencial-Forte-2026' }),
    });
    assert.equal(badTokenRes.status, 403);

    // Valid token over plain HTTP dev -> 201, HttpOnly + SameSite=Lax (no Secure)
    const okDevRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        'X-Bootstrap-Token': token,
      },
      body: JSON.stringify({ identifier: 'admin.sinse', password: 'Credencial-Forte-2026' }),
    });
    assert.equal(okDevRes.status, 201);
    const devCookie = okDevRes.headers.get('set-cookie') ?? '';
    assert(devCookie.includes('HttpOnly'));
    assert(devCookie.includes('SameSite=Lax'));
    assert(!devCookie.includes('Secure'));

    // Second claim -> 409
    const secondRes = await fetch(`${baseUrl}/api/auth/bootstrap`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        'X-Bootstrap-Token': token,
      },
      body: JSON.stringify({ identifier: 'outro.admin', password: 'Credencial-Forte-2026' }),
    });
    assert.equal(secondRes.status, 409);

    // Login over HTTPS proxy -> Secure + SameSite=None + Partitioned
    const httpsLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        'X-Forwarded-Proto': 'https',
      },
      body: JSON.stringify({ identifier: 'admin.sinse', password: 'Credencial-Forte-2026' }),
    });
    assert.equal(httpsLogin.status, 200);
    const prodCookie = httpsLogin.headers.get('set-cookie') ?? '';
    assert(prodCookie.includes('HttpOnly'));
    assert(prodCookie.includes('Secure'));
    assert(prodCookie.includes('SameSite=None'));
    assert(prodCookie.includes('Partitioned'));
  });
});

test('strict Origin CSRF, 401/403 RBAC, revocation, and 429 rate limit', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  store.seedUser('analista.sinse', 'Analista-Forte-2026', 'analyst');

  await withServer(store, async (baseUrl) => {
    // Cross-origin rejected even WITH X-Requested-With header
    const crossOrigin = await fetch(`${baseUrl}/api/auth/identify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://evil.example',
        'X-Requested-With': 'SINSE-Client',
      },
      body: JSON.stringify({ identifier: 'analista.sinse' }),
    });
    assert.equal(crossOrigin.status, 403);

    // Missing Origin and custom header -> 403
    const noHeader = await fetch(`${baseUrl}/api/auth/identify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: 'analista.sinse' }),
    });
    assert.equal(noHeader.status, 403);

    // Unauthenticated protected endpoint -> 401
    const unauth = await fetch(`${baseUrl}/api/audit`);
    assert.equal(unauth.status, 401);

    // Matching Origin login succeeds
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
      },
      body: JSON.stringify({ identifier: 'analista.sinse', password: 'Analista-Forte-2026' }),
    });
    assert.equal(loginRes.status, 200);
    const cookiePair = (loginRes.headers.get('set-cookie') ?? '').split(';')[0];

    // Analyst lacks audit:read -> 403 RBAC
    const forbiddenAudit = await fetch(`${baseUrl}/api/audit`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(forbiddenAudit.status, 403);

    // Logout revokes session -> 401 afterwards
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookiePair, Origin: baseUrl },
    });
    assert.equal(logoutRes.status, 200);

    const revokedSearch = await fetch(`${baseUrl}/api/search?q=x`, {
      headers: { Cookie: cookiePair },
    });
    assert.equal(revokedSearch.status, 401);

    // 5 failed attempts -> 429 with Retry-After
    let lastRes: Response | null = null;
    for (let i = 0; i < 5; i += 1) {
      lastRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: baseUrl },
        body: JSON.stringify({ identifier: 'analista.sinse', password: 'errada-password-xyz' }),
      });
    }
    assert.equal(lastRes?.status, 429);
    assert(lastRes?.headers.get('retry-after'));
  });
});

test('Phase 3 vertical slice: fail-closed persistence, core.v1 contract, metadata CRUD/history, anti-PII, cross-link & TaskJob', async () => {
  const { MemoryCoreRepository, PersistenceConfigError, buildPreviewRepository } = await import(
    '../server/repositories.ts'
  );

  // Fail-closed checks
  assert.throws(
    () => buildPreviewRepository({ nodeEnv: 'production', databaseUrl: '', allowMemoryRepo: true }),
    PersistenceConfigError,
  );
  assert.throws(
    () => buildPreviewRepository({ nodeEnv: 'development', databaseUrl: '', allowMemoryRepo: false }),
    PersistenceConfigError,
  );

  // Missing repo on server returns explicit 503 PERSISTENCE_NOT_CONFIGURED
  const storeNoDb = new SecurityStore({ enableBootstrap: false });
  storeNoDb.seedUser('admin.nodb', 'Admin-Forte-2026', 'administrator');
  const appNoDb = createApp(storeNoDb, null);
  const srvNoDb = http.createServer(appNoDb);
  await new Promise<void>((resolve) => srvNoDb.listen(0, '127.0.0.1', resolve));
  try {
    const addr = srvNoDb.address();
    assert(addr && typeof addr === 'object');
    const url = `http://127.0.0.1:${addr.port}`;
    const login = await fetch(`${url}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: url },
      body: JSON.stringify({ identifier: 'admin.nodb', password: 'Admin-Forte-2026' }),
    });
    const cookie = (login.headers.get('set-cookie') ?? '').split(';')[0];
    const failClosedRes = await fetch(`${url}/api/metadata`, { headers: { Cookie: cookie } });
    assert.equal(failClosedRes.status, 503);
    const body = (await failClosedRes.json()) as { code: string };
    assert.equal(body.code, 'PERSISTENCE_NOT_CONFIGURED');
  } finally {
    await new Promise<void>((resolve, reject) => srvNoDb.close((err) => (err ? reject(err) : resolve())));
  }

  // Full vertical slice with explicit DEV/TEST MemoryCoreRepository
  const store = new SecurityStore({ enableBootstrap: false });
  store.seedUser('analista.v3', 'Analista-Forte-2026', 'analyst');
  store.seedUser('auditor.v3', 'Auditor-Forte-2026', 'auditor');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const app = createApp(store, repo);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Contract schema served from single source of truth
    const contractRes = await fetch(`${baseUrl}/api/contracts/core.v1`);
    assert.equal(contractRes.status, 200);
    const contract = (await contractRes.json()) as { 'x-sinse-meta': { contractVersion: string; defaultRuleVersion: string } };
    assert.equal(contract['x-sinse-meta'].contractVersion, '1.0.0');
    assert.equal(contract['x-sinse-meta'].defaultRuleVersion, 'crosslink.v1');

    // Login as analyst and auditor
    const loginAnalyst = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ identifier: 'analista.v3', password: 'Analista-Forte-2026' }),
    });
    const analystCookie = (loginAnalyst.headers.get('set-cookie') ?? '').split(';')[0];

    const loginAuditor = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ identifier: 'auditor.v3', password: 'Auditor-Forte-2026' }),
    });
    const auditorCookie = (loginAuditor.headers.get('set-cookie') ?? '').split(';')[0];

    // 2. PII attribute rejected (400)
    const piiRes = await fetch(`${baseUrl}/api/metadata`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        recordKey: 'REF-PII-01',
        entityType: 'processo',
        entityRef: 'PROC-9',
        provenance: 'Ofício 01',
        sourceRef: 'SRC-01',
        attributes: { bi: '000000000LA000' },
      }),
    });
    assert.equal(piiRes.status, 400);

    // 3. Auditor cannot write metadata (403 RBAC)
    const audWrite = await fetch(`${baseUrl}/api/metadata`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: auditorCookie },
      body: JSON.stringify({
        recordKey: 'REF-AUD-01',
        entityType: 'processo',
        entityRef: 'PROC-1',
        provenance: 'Origem',
        sourceRef: 'SRC-2',
      }),
    });
    assert.equal(audWrite.status, 403);

    // 4. Create two records + update v1 -> v2 + history
    const createA = await fetch(`${baseUrl}/api/metadata`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        recordKey: 'META-001',
        entityType: 'infraestrutura',
        entityRef: 'NO-LUANDA-01',
        provenance: 'Relatório Técnico',
        sourceRef: 'RT-2026-01',
        windowStart: '2026-12-20T08:00:00Z',
        windowEnd: '2026-12-20T12:00:00Z',
        tags: ['rede', 'energia'],
      }),
    });
    assert.equal(createA.status, 201);
    const recA = ((await createA.json()) as { data: { id: string; version: number } }).data;
    assert.equal(recA.version, 1);

    const createB = await fetch(`${baseUrl}/api/metadata`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({
        recordKey: 'META-002',
        entityType: 'infraestrutura',
        entityRef: 'NO-LUANDA-01',
        provenance: 'Registo Operacional',
        sourceRef: 'RO-2026-02',
        windowStart: '2026-12-20T10:00:00Z',
        windowEnd: '2026-12-20T14:00:00Z',
        tags: ['energia'],
      }),
    });
    assert.equal(createB.status, 201);

    const updA = await fetch(`${baseUrl}/api/metadata/${recA.id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ provenance: 'Relatório Técnico Revisto' }),
    });
    assert.equal(updA.status, 200);
    assert.equal(((await updA.json()) as { data: { version: number } }).data.version, 2);

    const histRes = await fetch(`${baseUrl}/api/metadata/${recA.id}/history`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(histRes.status, 200);
    const hist = (await histRes.json()) as { data: Array<{ version: number; changeType: string }> };
    assert.equal(hist.data.length, 2);
    assert.deepEqual(
      hist.data.map((h) => h.changeType),
      ['created', 'updated'],
    );

    const versionsRes = await fetch(`${baseUrl}/api/metadata/${recA.id}/versions`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(versionsRes.status, 200);
    const versionsBody = (await versionsRes.json()) as {
      data: Array<{ version: number; changeType: string }>;
      meta: { recordId: string; total: number };
    };
    assert.equal(versionsBody.meta.recordId, recA.id);
    assert.equal(versionsBody.meta.total, 2);
    assert.deepEqual(
      versionsBody.data.map((h) => h.changeType),
      ['created', 'updated'],
    );

    const patchA = await fetch(`${baseUrl}/api/metadata/${recA.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ provenance: 'Relatório Técnico Patch' }),
    });
    assert.equal(patchA.status, 200);
    assert.equal(((await patchA.json()) as { data: { version: number } }).data.version, 3);

    // 5. Deterministic cross-link correlation returns completed TaskJob with explainable reasons
    const corrRes = await fetch(`${baseUrl}/api/cross-link/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ ruleVersion: 'crosslink.v1', minScore: 0.35 }),
    });
    assert.equal(corrRes.status, 202);
    const job = ((await corrRes.json()) as {
      data: {
        id: string;
        status: string;
        progress: number;
        result: { matchCount: number; matches: Array<{ score: number; reasons: string[] }> };
      };
    }).data;
    assert.equal(job.status, 'completed');
    assert.equal(job.progress, 100);
    assert.equal(job.result.matchCount, 1);
    assert(job.result.matches[0].reasons.includes('shared_entity_ref'));
    assert(job.result.matches[0].reasons.includes('temporal_window_overlap'));

    // 6. TaskJob cancel lifecycle on queued job
    const queuedJob = repo.createJob('crosslink.correlate', 'analista.v3');
    const cancelRes = await fetch(`${baseUrl}/api/jobs/${queuedJob.id}/cancel`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: analystCookie },
    });
    assert.equal(cancelRes.status, 200);
    assert.equal(((await cancelRes.json()) as { data: { status: string } }).data.status, 'cancelled');

    // 7. Archive metadata logically preserves history
    const delRes = await fetch(`${baseUrl}/api/metadata/${recA.id}`, {
      method: 'DELETE',
      headers: { Origin: baseUrl, Cookie: analystCookie },
    });
    assert.equal(delRes.status, 200);
    assert.equal(((await delRes.json()) as { data: { archived: boolean; version: number } }).data.archived, true);
    const activeList = (await (await fetch(`${baseUrl}/api/metadata`, { headers: { Cookie: analystCookie } })).json()) as {
      data: unknown[];
    };
    assert.equal(activeList.data.length, 1);

    // 8. Archived record cannot be mutated (immutability parity with FastAPI backend)
    const mutateArchived = await fetch(`${baseUrl}/api/metadata/${recA.id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ provenance: 'Tentativa após arquivo' }),
    });
    assert.equal(mutateArchived.status, 400);
    const patchArchived = await fetch(`${baseUrl}/api/metadata/${recA.id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ provenance: 'Tentativa PATCH após arquivo' }),
    });
    assert.equal(patchArchived.status, 400);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});

test('Audit fail-closed: Express returns 503 AUDIT_LOG_FAILED with rollback, AuditService clears stale logs', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const uiSrc = fs.readFileSync(path.join(process.cwd(), 'src/components/AuditService.tsx'), 'utf8');
  assert.match(uiSrc, /catch\s*\(err\)\s*\{[\s\S]*?setEvents\(\[\]\)/);
  assert.match(uiSrc, /disabled=\{loading\}/);

  const store = new SecurityStore({ enableBootstrap: false });
  store.seedUser('audit.fc.admin', 'AuditFcAdminPass!2026', 'administrator');

  const app = createApp(store, null);
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // Seed valid session before inducing audit failure
    const okLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ identifier: 'audit.fc.admin', password: 'AuditFcAdminPass!2026' }),
    });
    assert.equal(okLogin.status, 200);
    const cookie = (okLogin.headers.get('set-cookie') ?? '').split(';')[0];

    const originalRecordAudit = store.recordAudit.bind(store);
    store.recordAudit = () => {
      throw new Error('simulated audit failure');
    };

    // 1. /api/auth/identify -> 503 AUDIT_LOG_FAILED
    const idFail = await fetch(`${baseUrl}/api/auth/identify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ identifier: 'audit.fc.admin' }),
    });
    assert.equal(idFail.status, 503);
    assert.equal(((await idFail.json()) as { code: string }).code, 'AUDIT_LOG_FAILED');

    // 2. /api/auth/login -> 503 AUDIT_LOG_FAILED and does NOT create a new session
    const preSessions = store.activeSessionCount();
    const loginFail = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({ identifier: 'audit.fc.admin', password: 'AuditFcAdminPass!2026' }),
    });
    assert.equal(loginFail.status, 503);
    assert.equal(((await loginFail.json()) as { code: string }).code, 'AUDIT_LOG_FAILED');
    assert.equal(store.activeSessionCount(), preSessions);

    // 3. /api/audit -> 503 AUDIT_LOG_FAILED (no log data leaked)
    const auditFail = await fetch(`${baseUrl}/api/audit`, { headers: { Cookie: cookie } });
    assert.equal(auditFail.status, 503);
    const auditBody = (await auditFail.json()) as { code: string; events?: unknown };
    assert.equal(auditBody.code, 'AUDIT_LOG_FAILED');
    assert.equal(auditBody.events, undefined);

    // 4. Logout audit failure rolls back session revocation
    const logoutFail = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: cookie },
    });
    assert.equal(logoutFail.status, 503);
    assert.equal(store.activeSessionCount(), preSessions);

    // Restore audit writer -> normal 200 resumes
    store.recordAudit = originalRecordAudit;
    const auditOk = await fetch(`${baseUrl}/api/audit`, { headers: { Cookie: cookie } });
    assert.equal(auditOk.status, 200);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});

