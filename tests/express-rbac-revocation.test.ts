import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../server.ts';
import {
  RBAC_PROVIDER_UNAVAILABLE_CODE,
  ROLES,
  SecurityStore,
  type Permission,
} from '../server/core.ts';

async function login(baseUrl: string, identifier: string, password: string): Promise<Response> {
  return fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl },
    body: JSON.stringify({ identifier, password }),
  });
}

function cookieFromResponse(res: Response): string {
  const cookie = (res.headers.get('set-cookie') ?? '').split(';')[0];
  assert.ok(cookie, 'Expected session cookie');
  return cookie;
}

test('Express session RBAC revocation hardening enforces live permissions, coherent concurrent revocation, and fail-closed provider errors', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  const adminUser = store.seedUser('rbac.admin', 'RbacAdminPass!2026', 'administrator');
  store.seedUser('rbac.other', 'RbacOtherPass!2026', 'auditor');
  store.recordAudit({
    event: 'SEARCH_EXECUTED',
    actor: 'rbac.other',
    outcome: 'ALLOWED',
    ip: '127.0.0.1',
    detail: 'Evento restrito de outro actor.',
  });

  const app = createApp(store, null);
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  const originalAdminPerms = [...ROLES.administrator.permissions];

  try {
    // 1. Login with audit:read:global -> 200
    const loginRes1 = await login(baseUrl, 'rbac.admin', 'RbacAdminPass!2026');
    assert.equal(loginRes1.status, 200);
    const cookie1 = cookieFromResponse(loginRes1);

    const loginRes2 = await login(baseUrl, 'rbac.admin', 'RbacAdminPass!2026');
    assert.equal(loginRes2.status, 200);
    const cookie2 = cookieFromResponse(loginRes2);

    const beforeAdmin = await fetch(`${baseUrl}/api/audit?scope=admin`, {
      headers: { Cookie: cookie1 },
    });
    assert.equal(beforeAdmin.status, 200);

    // 2. Revoke audit:read:global via live ROLES mutation & reuse SAME session -> immediate 403
    ROLES.administrator.permissions = originalAdminPerms.filter((p) => p !== 'audit:read:global');

    const rawToken1 = decodeURIComponent(cookie1.split('=').slice(1).join('='));
    const liveSession1 = store.getSessionFromToken(rawToken1);
    assert.ok(liveSession1);
    // Attempt poisoning legacy snapshot property on session record -> must be ignored
    (liveSession1 as unknown as { permissions?: Permission[] }).permissions = [
      'audit:read',
      'audit:read:global',
    ];

    const afterRoleRevoke = await fetch(`${baseUrl}/api/audit?scope=admin`, {
      headers: { Cookie: cookie1 },
    });
    assert.equal(afterRoleRevoke.status, 403);
    const afterRoleRevokeBody = (await afterRoleRevoke.json()) as {
      code?: string;
      events?: unknown;
    };
    assert.equal(afterRoleRevokeBody.code, 'AUDIT_GLOBAL_SCOPE_FORBIDDEN');
    assert.equal(afterRoleRevokeBody.events, undefined);

    // Session introspection immediately stops advertising revoked permission
    const sessionCheck = (await (
      await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: cookie1 } })
    ).json()) as { authenticated: boolean; user: { permissions: string[] } };
    assert.equal(sessionCheck.authenticated, true);
    assert.equal(sessionCheck.user.permissions.includes('audit:read:global'), false);

    // 4. Two concurrent sessions of same user -> coherent revocation across both without escalation
    const [concurrent1, concurrent2] = await Promise.all([
      fetch(`${baseUrl}/api/audit?scope=admin`, { headers: { Cookie: cookie1 } }),
      fetch(`${baseUrl}/api/audit?scope=admin`, { headers: { Cookie: cookie2 } }),
    ]);
    assert.equal(concurrent1.status, 403);
    assert.equal(concurrent2.status, 403);

    // Revoking audit:read itself via permissionProvider blocks both sessions immediately (including commands catalog)
    const vBefore = store.getPermissionVersion();
    store.setPermissionProvider((role) =>
      ROLES[role].permissions.filter((p) => p !== 'audit:read' && p !== 'audit:read:global'),
    );
    assert.ok(store.getPermissionVersion() > vBefore);

    const [opRevoke1, opRevoke2] = await Promise.all([
      fetch(`${baseUrl}/api/audit?scope=operational`, { headers: { Cookie: cookie1 } }),
      fetch(`${baseUrl}/api/audit?scope=operational`, { headers: { Cookie: cookie2 } }),
    ]);
    assert.equal(opRevoke1.status, 403);
    assert.equal(opRevoke2.status, 403);

    const commandsBody = (await (
      await fetch(`${baseUrl}/api/commands`, { headers: { Cookie: cookie1 } })
    ).json()) as { commands: Array<{ id: string }> };
    assert.equal(
      commandsBody.commands.some((c) => c.id === 'open-audit'),
      false,
    );

    // 3. Restore permissions + reauthenticate -> 200
    ROLES.administrator.permissions = [...originalAdminPerms];
    store.setPermissionProvider(undefined);

    const reauthRes = await login(baseUrl, 'rbac.admin', 'RbacAdminPass!2026');
    assert.equal(reauthRes.status, 200);
    const reauthCookie = cookieFromResponse(reauthRes);
    const restoredAdmin = await fetch(`${baseUrl}/api/audit?scope=admin`, {
      headers: { Cookie: reauthCookie },
    });
    assert.equal(restoredAdmin.status, 200);

    // 5. Permission provider / reader failure cases -> fail-closed 503 RBAC_PROVIDER_UNAVAILABLE, zero fallback
    const badProviders: Array<{
      name: string;
      fn: () => readonly Permission[];
    }> = [
      {
        name: 'throws error',
        fn: () => {
          throw new Error('RBAC backend unreachable');
        },
      },
      {
        name: 'returns null',
        fn: () => null as unknown as readonly Permission[],
      },
      {
        name: 'returns string',
        fn: () => 'audit:read:global' as unknown as readonly Permission[],
      },
      {
        name: 'returns unknown wildcard permission',
        fn: () => ['audit:read', '*'] as unknown as readonly Permission[],
      },
      {
        name: 'returns non-string entry',
        fn: () => ['audit:read', 42] as unknown as readonly Permission[],
      },
    ];

    for (const bad of badProviders) {
      store.setPermissionProvider(bad.fn);
      const failAudit = await fetch(`${baseUrl}/api/audit?scope=admin`, {
        headers: { Cookie: reauthCookie },
      });
      assert.equal(failAudit.status, 503, `Expected 503 for provider case: ${bad.name}`);
      const failBody = (await failAudit.json()) as { code?: string; events?: unknown };
      assert.equal(failBody.code, RBAC_PROVIDER_UNAVAILABLE_CODE);
      assert.equal(failBody.events, undefined);

      const failSession = await fetch(`${baseUrl}/api/auth/session`, {
        headers: { Cookie: reauthCookie },
      });
      assert.equal(failSession.status, 503, `Expected 503 session check for: ${bad.name}`);

      const failCommands = await fetch(`${baseUrl}/api/commands`, {
        headers: { Cookie: reauthCookie },
      });
      assert.equal(failCommands.status, 503, `Expected 503 commands check for: ${bad.name}`);
    }

    // Login fails closed without creating orphan session when provider throws
    const sessionsBeforeBadLogin = store.activeSessionCount();
    store.setPermissionProvider(() => {
      throw new Error('provider down during login');
    });
    const badLogin = await login(baseUrl, 'rbac.admin', 'RbacAdminPass!2026');
    assert.equal(badLogin.status, 503);
    assert.equal(badLogin.headers.get('set-cookie'), null);
    assert.equal(store.activeSessionCount(), sessionsBeforeBadLogin);

    // Restore provider -> verify live role demotion and account deactivation also take effect immediately
    store.setPermissionProvider(undefined);
    store.setUserRole('rbac.admin', 'analyst');
    const afterDemote = await fetch(`${baseUrl}/api/audit?scope=admin`, {
      headers: { Cookie: reauthCookie },
    });
    assert.equal(afterDemote.status, 403);

    const statusDuringDemote = (await (
      await fetch(`${baseUrl}/api/system/status`, { headers: { Cookie: reauthCookie } })
    ).json()) as { activeSessions?: number };
    assert.equal(typeof statusDuringDemote.activeSessions, 'number');

    // Corrupt provider hides privileged fields on /api/system/status (fail closed)
    store.setPermissionProvider(() => {
      throw new Error('down');
    });
    const statusOnProviderFailure = (await (
      await fetch(`${baseUrl}/api/system/status`, { headers: { Cookie: reauthCookie } })
    ).json()) as { activeSessions?: number; registeredAccounts?: number };
    assert.equal(statusOnProviderFailure.activeSessions, undefined);
    assert.equal(statusOnProviderFailure.registeredAccounts, undefined);

    store.setPermissionProvider(undefined);
    store.setUserActive('rbac.admin', false);
    const afterDeactivate = await fetch(`${baseUrl}/api/audit?scope=operational`, {
      headers: { Cookie: reauthCookie },
    });
    assert.equal(afterDeactivate.status, 401);
    assert.equal(store.revokeUserSessions(adminUser.id), 0);
  } finally {
    ROLES.administrator.permissions = [...originalAdminPerms];
    store.setPermissionProvider(undefined);
    await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
  }
});
