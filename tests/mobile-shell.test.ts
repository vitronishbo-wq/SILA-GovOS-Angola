import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

const ROOT = path.resolve(process.cwd());
const read = (rel: string) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

test('Single State Dual Shell: AppShell mounts strictly one shell with shared state', () => {
  const appShell = read('src/components/AppShell.tsx');

  // Must switch via matchMedia so desktop and mobile never double-mount.
  assert.match(appShell, /matchMedia\(MOBILE_MEDIA_QUERY\)/);
  assert.match(appShell, /isMobile \? \(/);
  assert.match(appShell, /<MobileShell/);
  assert.match(appShell, /<CollapsibleSidebar/);
  assert.match(appShell, /<Workspace/);
  assert.match(appShell, /<SystemStatus/);

  // Shared overlays stay outside the branch so state persists on viewport change.
  assert.match(appShell, /<CommandSearch/);
  assert.match(appShell, /<AuthOverlay/);

  // Single state hooks reused by both shells (no parallel mobile window state).
  assert.equal((appShell.match(/useState<OperationalWindow\[\]>/g) ?? []).length, 1);
  assert.equal((appShell.match(/useState<string \| null>\(null\)/g) ?? []).length, 1);

  // Mobile reuses existing window array without spawning duplicate types.
  assert.match(appShell, /const existing = windows\.find\(\(w\) => w\.type === type\)/);
});

test('MobileShell reuses existing operational views with no floating windows or desktop sidebar', () => {
  const mobile = read('src/components/MobileShell.tsx');

  // Reuses existing panels directly.
  for (const comp of [
    'SearchWindowBody',
    'DocumentWindowBody',
    'DossiersWorkspacePanel',
    'ConnectorsPanel',
    'AuditServiceView',
    'AccessControlView',
    'SystemStatusView',
  ]) {
    assert.match(mobile, new RegExp(`<${comp}\\b`), `MobileShell must reuse ${comp}`);
  }

  // Must NOT mount desktop sidebar or floating window manager.
  assert.doesNotMatch(mobile, /CollapsibleSidebar/);
  assert.doesNotMatch(mobile, /<WindowManager\b/);
  assert.doesNotMatch(mobile, /resize/);

  // Bottom nav must expose exactly the 4 authorized tabs.
  for (const label of ['Início', 'Pesquisa', 'Dossiers', 'Mais']) {
    assert.match(mobile, new RegExp(`<span>${label}</span>`));
  }

  // Safe area insets & dynamic viewport height for virtual keyboard.
  assert.match(mobile, /h-\[100dvh\]/);
  assert.match(mobile, /safe-area-inset-bottom/);
  assert.match(mobile, /safe-area-inset-top/);
  assert.match(mobile, /overscroll-contain/);
  assert.match(mobile, /min-h-\[58px\]/);
  assert.match(mobile, /min-h-\[44px\]/);

  const html = read('index.html');
  assert.match(html, /viewport-fit=cover/);
});

test('MobileShell metrics are strictly real and fail-closed (no fake mockup counts)', () => {
  const mobile = read('src/components/MobileShell.tsx');

  // Runtime gating & single status fetch.
  assert.match(mobile, /classifyBackendRuntime\(data\.runtime\)/);
  assert.match(mobile, /resolveRouteSupport\(runtime\)/);
  assert.match(mobile, /support\.fastapiDossiers/);
  assert.match(mobile, /support\.expressPreviewDossiers/);
  assert.match(mobile, /support\.fastapiOsintAndTriage/);
  assert.match(mobile, /support\.expressPreviewOsint/);

  // Explicit HTTP error surfacing without masking.
  for (const code of ['401', '403', '404', '503']) {
    assert.match(mobile, new RegExp(`err\\.status === ${code}`), `Must surface HTTP ${code}`);
  }

  // Never hardcode mockup numbers 12 / 04 as KPI values.
  assert.doesNotMatch(mobile, />\s*12\s*</);
  assert.doesNotMatch(mobile, />\s*04\s*</);
  assert.doesNotMatch(mobile, /value:\s*(12|4)\b/);

  // RBAC lock enforcement inside Mais sheet.
  assert.match(mobile, /hasPermission\(item\.permission\)/);
  assert.match(mobile, /Requer autorização/);
});

test('MobileShell Início is minimalist with zero KPI, Quick Access, or dashboard cards', () => {
  const mobile = read('src/components/MobileShell.tsx');

  // No card grids, dashboard boxes, or Quick Access card section.
  assert.doesNotMatch(mobile, /grid-cols-2/);
  assert.doesNotMatch(mobile, /rounded-2xl/);
  assert.doesNotMatch(mobile, /rounded-xl/);
  assert.doesNotMatch(mobile, /bg-\[#15181e\]/);
  assert.doesNotMatch(mobile, /bg-\[#181b21\]/);
  assert.doesNotMatch(mobile, /Acesso rápido/);

  // Plain text indicators remain real and fail-closed.
  assert.match(mobile, /aria-label="Indicadores operacionais"/);
  assert.match(mobile, /aria-label="Navegação operacional"/);
  assert.match(mobile, /divide-y divide-\[#1c1f24\]/);
});
