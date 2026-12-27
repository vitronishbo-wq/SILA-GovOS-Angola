import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { pruneUnauthorizedWindows, WINDOW_DEFAULTS } from '../src/components/AppShell.tsx';
import { resolveAccessControlTab } from '../src/components/AccessControl.tsx';
import { scopeAuditEvents } from '../src/components/AuditService.tsx';
import {
  canExecuteDirectSearch,
  filterOperationalCommands,
} from '../src/components/CommandSearch.tsx';
import { getOperationalStatusEntries } from '../src/components/SystemStatus.tsx';
import type {
  AuditEvent,
  CommandItem,
  OperationalWindow,
  Permission,
  SystemStatusData,
  WindowType,
} from '../src/types/sinse.ts';

const ROOT = process.cwd();

function read(rel: string): string {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function makeWindow(id: string, type: WindowType, payload?: OperationalWindow['payload']): OperationalWindow {
  return {
    id,
    type,
    title: WINDOW_DEFAULTS[type].title,
    x: 0,
    y: 0,
    width: 400,
    height: 300,
    zIndex: 1,
    minimized: false,
    maximized: false,
    payload,
  };
}

test('GAP 2A: pruneUnauthorizedWindows removes stale privileged windows on logout and permission reduction', () => {
  const open = [
    makeWindow('w-status', 'status'),
    makeWindow('w-search', 'search'),
    makeWindow('w-doc', 'document'),
    makeWindow('w-audit', 'audit'),
    makeWindow('w-access', 'access'),
    makeWindow('w-conn', 'connectors'),
    makeWindow('w-ws', 'workspace'),
  ];

  // Unauthenticated (logout): only permissionless status window survives
  const afterLogout = pruneUnauthorizedWindows(open, false, () => true);
  assert.deepEqual(
    afterLogout.map((w) => w.type),
    ['status'],
  );

  // Auditor role (audit:read + access:read + system:read only)
  const auditorPerms = new Set<Permission>(['shell:access', 'audit:read', 'access:read', 'system:read']);
  const auditorWindows = pruneUnauthorizedWindows(open, true, (p) => auditorPerms.has(p));
  assert.deepEqual(
    auditorWindows.map((w) => w.type),
    ['status', 'audit', 'access'],
  );

  // Permission reduction on same session (audit:read revoked)
  const reducedPerms = new Set<Permission>(['shell:access', 'access:read']);
  const reducedWindows = pruneUnauthorizedWindows(auditorWindows, true, (p) => reducedPerms.has(p));
  assert.deepEqual(
    reducedWindows.map((w) => w.type),
    ['status', 'access'],
  );
});

test('GAP 2A & 4C: AppShell prunes on session/permission change, clears stale activeWindowId, starts empty, and strips tear-line payload', () => {
  const appShell = read('src/components/AppShell.tsx');
  assert.match(appShell, /useState<OperationalWindow\[\]>\(\[\]\)/);
  assert.match(appShell, /pruneUnauthorizedWindows\(prev,\s*authenticated,\s*hasPermission\)/);
  assert.match(appShell, /\[authenticated,\s*user\?\.id,\s*user\?\.role,\s*user\?\.permissions,\s*hasPermission\]/);
  assert.match(appShell, /if \(activeWindowId && !windows\.some\(\(w\) => w\.id === activeWindowId\)\)/);
  assert.match(appShell, /type === 'access' && payload\?\.initialTab === 'tear-line'/);
});

test('GAP 3: scopeAuditEvents separates operational actor presentation from global admin trail', () => {
  const sample: AuditEvent[] = [
    {
      id: '1',
      timestamp: '2026-12-26T10:00:00Z',
      event: 'LOGIN_OK',
      actor: 'auditor.alpha',
      outcome: 'ALLOWED',
      ip: '127.0.0.1',
      detail: 'a',
    },
    {
      id: '2',
      timestamp: '2026-12-26T10:01:00Z',
      event: 'AUDIT_VIEWED',
      actor: 'admin.root',
      outcome: 'ALLOWED',
      ip: '127.0.0.1',
      detail: 'b',
    },
  ];

  // Admin scope keeps full trail
  assert.equal(scopeAuditEvents(sample, 'admin', 'auditor.alpha').length, 2);

  // Operational scope filters strictly to matching actor identifier
  const scoped = scopeAuditEvents(sample, 'operational', 'auditor.alpha');
  assert.deepEqual(
    scoped.map((e) => e.id),
    ['1'],
  );

  // Missing/blank actor identifier fails closed to empty list
  assert.deepEqual(scopeAuditEvents(sample, 'operational', null), []);
  assert.deepEqual(scopeAuditEvents(sample, 'operational', '   '), []);

  // Source guards: fail-closed operational default, explicit global permission gate, server-enforced filtering, fail-closed clearing, disabled refresh
  const src = read('src/components/AuditService.tsx');
  assert.match(src, /scope\s*=\s*'operational'/);
  assert.match(src, /hasPermission\('audit:read:global'\)/);
  assert.match(src, /Escopo operacional · minha actividade/);
  assert.match(src, /Escopo administrativo · trilha global/);
  assert.match(src, /Filtragem por actor imposta no servidor/);
  assert.match(src, /requestSeqRef/);
  assert.match(src, /disabled=\{loading\}/);
  assert.match(src, /setEvents\(\[\]\)/);
  assert.match(src, /setTotal\(0\)/);

  const wm = read('src/components/WindowManager.tsx');
  assert.match(wm, /<AuditServiceView scope="operational" \/>/);
});

test('GAP 4A–4C: AccessControl operational scope rejects tear-line and skips global role matrix', () => {
  assert.equal(resolveAccessControlTab('operational', 'tear-line'), 'session');
  assert.equal(resolveAccessControlTab('operational', 'session'), 'session');
  assert.equal(resolveAccessControlTab('admin', 'tear-line'), 'tear-line');
  assert.equal(resolveAccessControlTab('admin', 'session'), 'session');

  const src = read('src/components/AccessControl.tsx');
  assert.match(src, /scope\s*=\s*'admin'/);
  assert.match(src, /scope === 'operational' \|\| !authenticated \|\| !hasPermission\('access:read'\)/);
  assert.match(src, /if \(!ok \|\| scope === 'operational'\)/);
  assert.match(src, /\{scope === 'admin' && \(\s*<section aria-label="Matriz de perfis do servidor"/);
  assert.match(src, /Sessão actual · permissões efectivas \(só leitura\)/);

  const wm = read('src/components/WindowManager.tsx');
  assert.match(wm, /<AccessControlView scope="operational" initialTab="session" \/>/);

  // Admin view stays intact with default admin scope
  const admin = read('src/components/AdminConsoleView.tsx');
  assert.match(admin, /<AccessControlView initialTab="session" \/>/);
});

test('GAP 2B & 5A: CommandSearch filters Tear-Line, gates direct search by permission, surfaces unavailable catalogue, and removes fake shortcut', () => {
  const cmds: CommandItem[] = [
    {
      id: 'open-search',
      label: 'Pesquisa',
      category: 'Operações',
      requiredPermission: 'search:execute',
      windowType: 'search',
      available: true,
      description: 'Abrir pesquisa',
    },
    {
      id: 'open-access-tearline',
      label: 'Tear-Line & ABAC',
      category: 'Segurança',
      requiredPermission: 'access:read',
      windowType: 'access',
      available: true,
      description: 'Abrir domínio isolado',
    },
  ];

  assert.deepEqual(
    filterOperationalCommands(cmds).map((c) => c.id),
    ['open-search'],
  );

  // Direct search requires authenticated && search:execute && non-empty trimmed query
  assert.equal(canExecuteDirectSearch(false, () => true, 'luanda'), false);
  assert.equal(canExecuteDirectSearch(true, () => false, 'luanda'), false);
  assert.equal(canExecuteDirectSearch(true, () => true, '   '), false);
  assert.equal(canExecuteDirectSearch(true, (p) => p === 'search:execute', 'luanda'), true);

  const src = read('src/components/CommandSearch.tsx');
  assert.match(src, /Catálogo de comandos indisponível no servidor\./);
  assert.match(src, /if \(cancelled\) return;/);
  assert.doesNotMatch(src, /initialTab:\s*'tear-line'/);
  assert.doesNotMatch(src, /shortcut:\s*'S'/);
});

test('GAP 5B & 5C: SystemStatus clears stale state on error, disables refresh while loading, and excludes admin diagnostics from operational scope', () => {
  const fullStatus: SystemStatusData = {
    status: 'ok',
    service: 'sinse-preview',
    legalDesignation: 'SINSE',
    legalReference: 'DP n.º 114/19',
    runtime: 'express-preview',
    apiContractVersion: '1.0',
    persistenceTarget: 'postgresql+postgis',
    activePersistence: 'memory-preview',
    dossiersStorageEnabled: false,
    identityMode: 'local-session',
    futureIdentityProvider: 'oidc-keycloak',
    uptimeSeconds: 120,
    serverTime: '2026-12-26T12:00:00Z',
    authenticated: true,
    bootstrapRequired: false,
    activeSessions: 4,
    registeredAccounts: 9,
  };

  const opEntries = getOperationalStatusEntries(fullStatus);
  const labels = opEntries.map((e) => e.label);
  assert.deepEqual(labels, [
    'Serviço',
    'Designação legal',
    'Referência jurídica',
    'Contrato de API',
    'Runtime activo',
    'Tempo activo (s)',
    'Relógio do servidor',
  ]);

  const valuesText = opEntries.map((e) => String(e.value)).join(' | ');
  for (const forbidden of [
    'memory-preview',
    'postgresql+postgis',
    'local-session',
    'oidc-keycloak',
    'DOSSIERS_STORAGE_ENABLED',
  ]) {
    assert.equal(valuesText.includes(forbidden), false, `Unexpected operational leakage: ${forbidden}`);
  }
  assert.equal(labels.includes('Sessões activas'), false);
  assert.equal(labels.includes('Contas registadas'), false);

  const src = read('src/components/SystemStatus.tsx');
  // Both SystemStatus footer and SystemStatusView clear stale status on error
  const clearCount = (src.match(/setStatus\(null\);/g) ?? []).length;
  assert.ok(clearCount >= 2, `Expected at least 2 setStatus(null) clears, found ${clearCount}`);
  assert.match(src, /Estado do sistema indisponível: não foi possível contactar a API\./);
  assert.match(src, /disabled=\{loading\}/);
  assert.match(src, /requestSeqRef/);

  const wm = read('src/components/WindowManager.tsx');
  assert.match(wm, /<SystemStatusView scope="operational" \/>/);
});

test('Rule 1: Workspace keeps decorative identity overlay strictly non-interactive and below windows', () => {
  const ws = read('src/components/Workspace.tsx');
  assert.match(ws, /id="workspace-identity-overlay"/);
  assert.match(ws, /aria-hidden="true"/);
  assert.match(ws, /pointer-events-none/);
  assert.match(ws, /select-none/);
  assert.match(ws, /\bz-0\b/);
  assert.match(ws, /draggable=\{false\}/);
});
