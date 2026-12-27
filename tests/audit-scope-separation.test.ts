import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../server.ts';
import { ROLES, SecurityStore, sanitizeAuditDetail } from '../server/core.ts';
import type { AuditEvent } from '../server/core.ts';

interface AuditApiResponse {
  events: AuditEvent[];
  total: number;
  hasMore: boolean;
  scope: string;
  limit: number;
  offset: number;
  code?: string;
  error?: string;
}

async function login(baseUrl: string, identifier: string, password: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl },
    body: JSON.stringify({ identifier, password }),
  });
  assert.equal(res.status, 200, `Expected 200 login for ${identifier}, got ${res.status}`);
  const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0];
  assert.ok(cookie, 'Expected session cookie');
  return cookie;
}

test('GET /api/audit enforces server-side actor scoping, explicit audit:read:global, pagination, sanitization, anti-recursion, and fail-closed errors', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  store.seedUser('admin.global', 'AdminGlobalPass!2026', 'administrator');
  store.seedUser('admin.limited', 'AdminLimitedPass!2026', 'administrator');
  store.seedUser('auditor.one', 'AuditorOnePass!2026', 'auditor');
  store.seedUser('auditor.two', 'AuditorTwoPass!2026', 'auditor');
  store.seedUser('analyst.one', 'AnalystOnePass!2026', 'analyst');

  const app = createApp(store, null);
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 3. Unauthenticated -> 401
    const unauth = await fetch(`${baseUrl}/api/audit?scope=operational`);
    assert.equal(unauth.status, 401);
    const unauthAdmin = await fetch(`${baseUrl}/api/audit?scope=admin`);
    assert.equal(unauthAdmin.status, 401);

    // Seed events for multiple actors (including nested JSON and embedded JSON secrets)
    const rawNested = JSON.stringify({
      auth: { password: 'MyJsonPassword!99', token: 'tok-json-999', api_key: 'key-json-888' },
      headers: { authorization: 'Basic dXNlcjpwYXNz', cookie: 'sinse_session=abc123def' },
      meta: { ok: true },
    });
    const rawEmbedded = 'Falha upstream: {"secret":"NestedSecretXYZ","refresh_token":"rt-777"}';
    const rawNestedEvent = store.recordAudit({
      event: 'SEARCH_EXECUTED',
      actor: 'auditor.one',
      outcome: 'ALLOWED',
      ip: '127.0.0.1',
      detail: rawNested,
    });
    store.recordAudit({
      event: 'SEARCH_EXECUTED',
      actor: 'auditor.one',
      outcome: 'ALLOWED',
      ip: '127.0.0.1',
      detail: rawEmbedded,
    });
    for (let i = 0; i < 2; i += 1) {
      store.recordAudit({
        event: 'SEARCH_EXECUTED',
        actor: 'auditor.one',
        outcome: 'ALLOWED',
        ip: '127.0.0.1',
        detail: `Pesquisa ${i} token=secretvalue123 Bearer abc.def.ghi sk-1234567890`,
      });
    }
    store.recordAudit({
      event: 'SEARCH_EXECUTED',
      actor: 'auditor.two',
      outcome: 'ALLOWED',
      ip: '127.0.0.1',
      detail: 'Evento privado auditor.two password=OtherActorPass!',
    });
    for (let i = 0; i < 6; i += 1) {
      store.recordAudit({
        event: 'SEARCH_EXECUTED',
        actor: 'admin.global',
        outcome: 'ALLOWED',
        ip: '127.0.0.1',
        detail: `Admin global evento ${i} password=TopSecretValue!`,
      });
    }

    const analystCookie = await login(baseUrl, 'analyst.one', 'AnalystOnePass!2026');
    const auditorCookie = await login(baseUrl, 'auditor.one', 'AuditorOnePass!2026');
    const auditorTwoCookie = await login(baseUrl, 'auditor.two', 'AuditorTwoPass!2026');
    const adminGlobalCookie = await login(baseUrl, 'admin.global', 'AdminGlobalPass!2026');
    const adminLimitedCookie = await login(baseUrl, 'admin.limited', 'AdminLimitedPass!2026');

    // Omit ONLY audit:read:global from admin.limited via live permission source (simulating admin role without global permission)
    store.setPermissionProvider((role, _userId, identifier) => {
      const base = ROLES[role].permissions;
      if (identifier === 'admin.limited') {
        return base.filter((p) => p !== 'audit:read:global');
      }
      return base;
    });

    // 3. Analyst without audit:read -> 403 on both scopes
    for (const qs of ['', '?scope=operational', '?scope=admin']) {
      const res = await fetch(`${baseUrl}/api/audit${qs}`, {
        headers: { Cookie: analystCookie },
      });
      assert.equal(res.status, 403);
    }

    // 1. Operational scope isolates two distinct operators (default omitted and explicit)
    const opDefaultRes = await fetch(`${baseUrl}/api/audit`, {
      headers: { Cookie: auditorCookie },
    });
    assert.equal(opDefaultRes.status, 200);
    const opDefault = (await opDefaultRes.json()) as AuditApiResponse;
    assert.equal(opDefault.scope, 'operational');
    assert.ok(opDefault.events.length > 0);
    assert.ok(opDefault.events.every((e) => e.actor === 'auditor.one'));

    const opTwoRes = await fetch(`${baseUrl}/api/audit?scope=operational`, {
      headers: { Cookie: auditorTwoCookie },
    });
    assert.equal(opTwoRes.status, 200);
    const opTwo = (await opTwoRes.json()) as AuditApiResponse;
    assert.ok(opTwo.events.every((e) => e.actor === 'auditor.two'));
    assert.equal(opTwo.events.some((e) => e.actor === 'auditor.one'), false);

    // Detail sanitization hides secrets in nested JSON, embedded JSON errors, Basic/Bearer, cookies & prefixes
    for (const ev of opDefault.events) {
      for (const secret of [
        'MyJsonPassword!99',
        'tok-json-999',
        'key-json-888',
        'dXNlcjpwYXNz',
        'abc123def',
        'NestedSecretXYZ',
        'rt-777',
        'secretvalue123',
        'abc.def.ghi',
        'sk-1234567890',
        'TopSecretValue',
        'OtherActorPass!',
      ]) {
        assert.equal(ev.detail.includes(secret), false, `Leaked secret fragment: ${secret}`);
      }
    }
    // Verify original persisted record in store was NOT mutated by read sanitization
    assert.equal(rawNestedEvent.detail, rawNested);
    assert.equal(
      sanitizeAuditDetail('ok senha=MinhaSenha! ghp_abcdef123456 AIza1234567890').includes('MinhaSenha'),
      false,
    );

    // 2. Actor override parameters (including mixed case) in operational scope -> 403 (zero events returned)
    for (const param of [
      'actor=admin.global',
      'ACTOR=admin.global',
      'actor_id=admin.global',
      'Actor_Id=admin.global',
      'actorId=admin.global',
      'user=admin.global',
      'user_id=admin.global',
      'userId=admin.global',
      'identifier=admin.global',
      'actor=auditor.one',
    ]) {
      const overrideRes = await fetch(`${baseUrl}/api/audit?scope=operational&${param}`, {
        headers: { Cookie: auditorCookie },
      });
      assert.equal(overrideRes.status, 403, `Expected 403 for ${param}`);
      const overrideBody = (await overrideRes.json()) as { code?: string; events?: unknown };
      assert.equal(overrideBody.code, 'AUDIT_SCOPE_FORBIDDEN');
      assert.equal(overrideBody.events, undefined);
    }

    // Invalid/duplicate scope, negative offset, and out-of-range/duplicate limit -> 400
    for (const badQs of [
      '?scope=invalid',
      '?scope=operational&scope=admin',
      '?scope=operational&offset=-1',
      '?scope=operational&limit=0',
      '?scope=operational&limit=-5',
      '?scope=operational&limit=201',
      '?scope=operational&limit=10&limit=20',
      '?scope=operational&limit=abc',
    ]) {
      const badRes = await fetch(`${baseUrl}/api/audit${badQs}`, {
        headers: { Cookie: adminGlobalCookie },
      });
      assert.equal(badRes.status, 400, `Expected 400 for ${badQs}`);
    }

    // 4. Administrator WITHOUT audit:read:global does NOT get global access automatically
    const adminNoGlobal = await fetch(`${baseUrl}/api/audit?scope=admin`, {
      headers: { Cookie: adminLimitedCookie },
    });
    assert.equal(adminNoGlobal.status, 403);
    const adminNoGlobalBody = (await adminNoGlobal.json()) as { code?: string; events?: unknown };
    assert.equal(adminNoGlobalBody.code, 'AUDIT_GLOBAL_SCOPE_FORBIDDEN');
    assert.equal(adminNoGlobalBody.events, undefined);

    // Same limited admin still sees ONLY own events on operational scope
    const adminLimitedOp = (await (
      await fetch(`${baseUrl}/api/audit?scope=operational`, {
        headers: { Cookie: adminLimitedCookie },
      })
    ).json()) as AuditApiResponse;
    assert.equal(adminLimitedOp.scope, 'operational');
    assert.ok(adminLimitedOp.events.length > 0);
    assert.ok(adminLimitedOp.events.every((e) => e.actor === 'admin.limited'));

    // 5. Authorized admin (with explicit audit:read:global) reads global scope and optional actor filter
    const adminAllRes = await fetch(`${baseUrl}/api/audit?scope=admin&limit=50`, {
      headers: { Cookie: adminGlobalCookie },
    });
    assert.equal(adminAllRes.status, 200);
    const adminAll = (await adminAllRes.json()) as AuditApiResponse;
    assert.equal(adminAll.scope, 'admin');
    assert.ok(new Set(adminAll.events.map((e) => e.actor)).size >= 3);
    assert.ok(adminAll.events.every((e) => !e.detail.includes('TopSecretValue!')));

    const adminFilteredRes = await fetch(`${baseUrl}/api/audit?scope=admin&actor=auditor.one&limit=20`, {
      headers: { Cookie: adminGlobalCookie },
    });
    assert.equal(adminFilteredRes.status, 200);
    const adminFiltered = (await adminFilteredRes.json()) as AuditApiResponse;
    assert.ok(adminFiltered.events.length > 0);
    assert.ok(adminFiltered.events.every((e) => e.actor === 'auditor.one'));

    // 6. Pagination, total & hasMore strictly respect operational scope BEFORE slicing (zero global count leakage)
    const opPage1 = (await (
      await fetch(`${baseUrl}/api/audit?scope=operational&limit=2&offset=0`, {
        headers: { Cookie: auditorCookie },
      })
    ).json()) as AuditApiResponse;
    const opLast = (await (
      await fetch(`${baseUrl}/api/audit?scope=operational&limit=200&offset=0`, {
        headers: { Cookie: auditorCookie },
      })
    ).json()) as AuditApiResponse;
    assert.equal(opPage1.events.length, 2);
    assert.equal(opPage1.limit, 2);
    assert.equal(opPage1.offset, 0);
    assert.equal(opPage1.hasMore, true);
    assert.equal(opLast.hasMore, false);
    assert.ok(opPage1.total < adminAll.total, 'Operational total must never leak global event count');
    assert.ok(opLast.events.every((e) => e.actor === 'auditor.one'));

    // Anti-recursion: a single GET /api/audit adds strictly ONE AUDIT_VIEWED event
    const beforeAuditViewed = store.queryAuditEvents({ actor: 'admin.global', limit: 200 }).events.filter(
      (e) => e.event === 'AUDIT_VIEWED',
    ).length;
    await fetch(`${baseUrl}/api/audit?scope=admin&limit=5`, {
      headers: { Cookie: adminGlobalCookie },
    });
    const afterAuditViewed = store.queryAuditEvents({ actor: 'admin.global', limit: 200 }).events.filter(
      (e) => e.event === 'AUDIT_VIEWED',
    ).length;
    assert.equal(afterAuditViewed - beforeAuditViewed, 1);

    // 7. Audit writer failure fails closed with 503 AUDIT_LOG_FAILED and leaks zero events
    const origRecord = store.recordAudit.bind(store);
    store.recordAudit = () => {
      throw new Error('forced failure');
    };
    const failRes = await fetch(`${baseUrl}/api/audit?scope=operational`, {
      headers: { Cookie: auditorCookie },
    });
    store.recordAudit = origRecord;
    assert.equal(failRes.status, 503);
    const failBody = (await failRes.json()) as { code?: string; events?: unknown };
    assert.equal(failBody.code, 'AUDIT_LOG_FAILED');
    assert.equal(failBody.events, undefined);
  } finally {
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});
