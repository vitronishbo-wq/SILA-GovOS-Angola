import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { canAccessAdminConsole, resolveWorkspaceMode } from '../src/services/adminRouting';

const ROOT = process.cwd();

function read(rel: string): string {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

test('adminRouting enforces strict fail-closed role verification', () => {
  assert.equal(canAccessAdminConsole(true, 'administrator'), true);
  assert.equal(canAccessAdminConsole(false, 'administrator'), false);
  assert.equal(canAccessAdminConsole(true, 'analyst'), false);
  assert.equal(canAccessAdminConsole(true, 'auditor'), false);
  assert.equal(canAccessAdminConsole(true, undefined), false);
  assert.equal(canAccessAdminConsole(true, null), false);
  assert.equal(canAccessAdminConsole(true, 'superadmin' as never), false);

  // Checked preference routes ONLY verified administrator to admin console
  assert.equal(
    resolveWorkspaceMode({ authenticated: true, role: 'administrator', preferredAdmin: true }),
    'admin',
  );
  // Unchecked preference keeps administrator on normal operational shell
  assert.equal(
    resolveWorkspaceMode({ authenticated: true, role: 'administrator', preferredAdmin: false }),
    'operational',
  );
  // Non-admin or unauthenticated sessions ALWAYS stay operational even if preference is true
  assert.equal(
    resolveWorkspaceMode({ authenticated: true, role: 'analyst', preferredAdmin: true }),
    'operational',
  );
  assert.equal(
    resolveWorkspaceMode({ authenticated: true, role: 'auditor', preferredAdmin: true }),
    'operational',
  );
  assert.equal(
    resolveWorkspaceMode({ authenticated: false, role: 'administrator', preferredAdmin: true }),
    'operational',
  );
  assert.equal(
    resolveWorkspaceMode({ authenticated: false, role: null, preferredAdmin: true }),
    'operational',
  );
});

test('AuthOverlay checkbox is transient, never touches localStorage, and verifies via GET /api/auth/session', () => {
  const src = read('src/components/AuthOverlay.tsx');
  assert.doesNotMatch(src, /localStorage|sessionStorage/);
  assert.match(src, /id="sinse-admin-mode"/);
  assert.match(src, /type="checkbox"/);
  // Payload of POST /api/auth/login remains strictly identifier + password
  assert.match(src, /apiClient\.login\(confirmedIdentifier, password\)/);
  // Role must be re-verified from GET /api/auth/session before routing
  const getSessionCalls = src.match(/apiClient\.getSession\(\)/g) ?? [];
  assert.ok(getSessionCalls.length >= 2, 'Expected getSession verification on login and bootstrap');
  assert.match(src, /verifiedRole: verified\.user\.role/);
  assert.match(src, /setOpenAdminConsole\(false\)/);
});

test('AdminConsoleView strictly composes existing modules, marks unavailable CRUD, and has zero fake mutations', () => {
  const src = read('src/components/AdminConsoleView.tsx');
  assert.doesNotMatch(src, /localStorage|sessionStorage/);
  assert.match(src, /canAccessAdminConsole\(authenticated, user\?\.role\)/);
  assert.match(src, /<AccessControlView initialTab="session" \/>/);
  assert.match(src, /<AuditServiceView scope="admin" \/>/);
  assert.match(src, /<SystemStatusView \/>/);
  assert.match(src, /Operator Accounts/);
  assert.match(src, /Session Management/);
  assert.match(src, /UNAVAILABLE/);
  assert.match(src, /READ-ONLY/);
  // No audit delete or clearance mutation controls
  assert.doesNotMatch(src, /method:\s*'DELETE'|deleteAudit|grantClearance|setClearance/i);
});

test('AppShell gates workspaceMode strictly by verified administrator session and clears on logout', () => {
  const src = read('src/components/AppShell.tsx');
  assert.match(src, /resolveWorkspaceMode\(\{/);
  assert.match(src, /if \(!authenticated \|\| user\?\.role !== 'administrator'\) \{\s*setPreferAdmin\(false\);/);
  assert.match(src, /setPreferAdmin\(wantAdmin && verifiedRole === 'administrator'\)/);
  assert.match(src, /<AdminConsoleView onExitAdmin=\{\(\) => setPreferAdmin\(false\)\} \/>/);
});

test('Admin backend endpoints enforce 401 unauthenticated, 200 administrator, 403 non-admin, and revocation', async () => {
  const { createApp } = await import('../server');
  const { SecurityStore } = await import('../server/core');

  const store = new SecurityStore({ enableBootstrap: false });
  store.seedUser('admin.routing.test', 'AdminRoutingTestPassword!2026', 'administrator');
  store.seedUser('analyst.routing.test', 'AnalystRoutingTestPass!2026', 'analyst');

  const app = createApp(store, null);
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Unauthenticated -> 401 on protected admin endpoints
    const unauthAudit = await fetch(`${baseUrl}/api/audit`);
    assert.equal(unauthAudit.status, 401);
    const unauthRoles = await fetch(`${baseUrl}/api/access/roles`);
    assert.equal(unauthRoles.status, 401);

    // 2. Analyst login -> session confirms non-admin, admin endpoints return 403
    const analystLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: JSON.stringify({
        identifier: 'analyst.routing.test',
        password: 'AnalystRoutingTestPass!2026',
      }),
    });
    assert.equal(analystLogin.status, 200);
    const analystCookie = (analystLogin.headers.get('set-cookie') ?? '').split(';')[0];
    const analystSession = (await (
      await fetch(`${baseUrl}/api/auth/session`, { headers: { Cookie: analystCookie } })
    ).json()) as { authenticated: boolean; user?: { role: string } };
    assert.equal(analystSession.authenticated, true);
    assert.equal(analystSession.user?.role, 'analyst');
    assert.equal(
      (await fetch(`${baseUrl}/api/audit`, { headers: { Cookie: analystCookie } })).status,
      403,
    );
    assert.equal(
      (await fetch(`${baseUrl}/api/access/roles`, { headers: { Cookie: analystCookie } })).status,
      403,
    );

    // 3. Administrator login with unaltered { identifier, password } payload
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
      },
      body: JSON.stringify({
        identifier: 'admin.routing.test',
        password: 'AdminRoutingTestPassword!2026',
      }),
    });
    assert.equal(loginRes.status, 200);
    const setCookie = loginRes.headers.get('set-cookie');
    assert.ok(setCookie);
    const cookie = setCookie.split(';')[0];

    // 4. Trusted session endpoint confirms administrator
    const sessionRes = await fetch(`${baseUrl}/api/auth/session`, {
      headers: { Cookie: cookie },
    });
    assert.equal(sessionRes.status, 200);
    const sessionJson = (await sessionRes.json()) as {
      authenticated: boolean;
      user?: { role: string };
    };
    assert.equal(sessionJson.authenticated, true);
    assert.equal(sessionJson.user?.role, 'administrator');

    // 5. Admin can read audit & roles (read-only)
    const auditRes = await fetch(`${baseUrl}/api/audit`, {
      headers: { Cookie: cookie },
    });
    assert.equal(auditRes.status, 200);
    const rolesRes = await fetch(`${baseUrl}/api/access/roles`, {
      headers: { Cookie: cookie },
    });
    assert.equal(rolesRes.status, 200);

    // 6. Logout revokes session -> immediate 401 fail-closed
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: cookie },
    });
    assert.equal(logoutRes.status, 200);

    const postLogoutAudit = await fetch(`${baseUrl}/api/audit`, {
      headers: { Cookie: cookie },
    });
    assert.equal(postLogoutAudit.status, 401);
    const postLogoutSession = await fetch(`${baseUrl}/api/auth/session`, {
      headers: { Cookie: cookie },
    });
    const postLogoutJson = (await postLogoutSession.json()) as { authenticated: boolean };
    assert.equal(postLogoutJson.authenticated, false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
