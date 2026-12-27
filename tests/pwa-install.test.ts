import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { resolvePWAInstallState } from '../src/hooks/usePWAInstall.ts';

const ROOT = process.cwd();

function readPngDimensions(filePath: string): { width: number; height: number } {
  const buf = fs.readFileSync(filePath);
  assert.equal(buf.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', `${filePath} must be a valid PNG`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

test('PWA manifest config enforces canonical SINSE identity, no self-referencing related_applications, and valid icons', () => {
  const viteCfg = fs.readFileSync(path.join(ROOT, 'vite.config.ts'), 'utf8');
  assert.match(viteCfg, /VitePWA\(/);
  assert.match(viteCfg, /id:\s*'\/'/);
  assert.match(viteCfg, /start_url:\s*'\/'/);
  assert.match(viteCfg, /scope:\s*'\/'/);
  assert.match(viteCfg, /display:\s*'standalone'/);
  assert.match(viteCfg, /short_name:\s*'SINSE'/);
  assert.match(viteCfg, /purpose:\s*'any'/);
  assert.match(viteCfg, /purpose:\s*'maskable'/);
  assert.doesNotMatch(viteCfg, /related_applications/);
  assert.match(viteCfg, /sinseVersionManifestPlugin/);

  assert.deepEqual(readPngDimensions(path.join(ROOT, 'public/pwa-192x192.png')), { width: 192, height: 192 });
  assert.deepEqual(readPngDimensions(path.join(ROOT, 'public/pwa-512x512.png')), { width: 512, height: 512 });
  assert.deepEqual(readPngDimensions(path.join(ROOT, 'public/pwa-maskable-512x512.png')), { width: 512, height: 512 });
  assert.deepEqual(readPngDimensions(path.join(ROOT, 'public/apple-touch-icon.png')), { width: 180, height: 180 });
  assert.ok(fs.existsSync(path.join(ROOT, 'public/favicon.svg')));
});

test('Service Worker is fail-closed: excludes /api/* and /version.json from caching and has zero competing reload', () => {
  const viteCfg = fs.readFileSync(path.join(ROOT, 'vite.config.ts'), 'utf8');
  assert.match(viteCfg, /registerType:\s*'prompt'/);
  assert.match(viteCfg, /injectRegister:\s*false/);
  assert.match(viteCfg, /skipWaiting:\s*false/);
  assert.match(viteCfg, /clientsClaim:\s*false/);
  assert.match(viteCfg, /navigateFallback:\s*null/);
  assert.match(viteCfg, /enabled:\s*false/);
  assert.match(viteCfg, /'\*\*\/version\.json'/);
  assert.match(viteCfg, /handler:\s*'NetworkOnly'/);
  assert.match(viteCfg, /startsWith\('\/api\/'\)/);

  const mainSrc = fs.readFileSync(path.join(ROOT, 'src/main.tsx'), 'utf8');
  assert.match(mainSrc, /startAutoUpdate\(\)/);
  assert.match(mainSrc, /import\.meta\.env\.PROD/);
  assert.match(mainSrc, /registerSW\(\{\s*immediate:\s*false\s*\}\)/);
  assert.doesNotMatch(mainSrc, /onNeedRefresh/);
  assert.doesNotMatch(mainSrc, /window\.location\.reload/);
});

test('firebase.json enforces no-cache headers for /manifest.webmanifest and /sw.js', () => {
  const parsed = JSON.parse(fs.readFileSync(path.join(ROOT, 'firebase.json'), 'utf8')) as {
    hosting?: { headers?: Array<{ source: string; headers: Array<{ key: string; value: string }> }> };
  };
  const rules = parsed.hosting?.headers ?? [];
  const cacheControl = (source: string) =>
    rules.find((r) => r.source === source)?.headers.find((h) => h.key === 'Cache-Control')?.value;

  for (const src of ['/', '**/*.html', '/version.json', '/sw.js', '/manifest.webmanifest']) {
    assert.equal(cacheControl(src), 'no-cache, no-store, must-revalidate', `Missing no-cache on ${src}`);
  }
});

test('index.html includes iOS Safari PNG touch icon, theme-color, and SVG favicon', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.match(html, /name="theme-color" content="#0c0d0f"/);
  assert.match(html, /name="apple-mobile-web-app-capable" content="yes"/);
  assert.match(html, /name="mobile-web-app-capable" content="yes"/);
  assert.match(html, /rel="apple-touch-icon"[^>]*href="\/apple-touch-icon\.png"/);
  assert.match(html, /rel="icon" type="image\/svg\+xml" href="\/favicon\.svg"/);
});

test('usePWAInstall uses zero localStorage persistence and resolves states deterministically', () => {
  const hookSrc = fs.readFileSync(path.join(ROOT, 'src/hooks/usePWAInstall.ts'), 'utf8');
  const codeOnly = hookSrc.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  assert.doesNotMatch(codeOnly, /localStorage/);
  assert.doesNotMatch(codeOnly, /sessionStorage/);
  assert.match(codeOnly, /beforeinstallprompt/);
  assert.match(codeOnly, /appinstalled/);
  assert.match(codeOnly, /promptInFlightRef/);

  assert.equal(
    resolvePWAInstallState({
      isStandalone: true,
      hasRelatedInstalledApp: false,
      hasDeferredPrompt: true,
      isIOS: false,
    }),
    'standalone',
  );
  assert.equal(
    resolvePWAInstallState({
      isStandalone: false,
      hasRelatedInstalledApp: true,
      hasDeferredPrompt: false,
      isIOS: false,
    }),
    'installed',
  );
  assert.equal(
    resolvePWAInstallState({
      isStandalone: false,
      hasRelatedInstalledApp: false,
      hasDeferredPrompt: true,
      isIOS: false,
    }),
    'prompt',
  );
  assert.equal(
    resolvePWAInstallState({
      isStandalone: false,
      hasRelatedInstalledApp: false,
      hasDeferredPrompt: false,
      isIOS: true,
    }),
    'ios',
  );
  assert.equal(
    resolvePWAInstallState({
      isStandalone: false,
      hasRelatedInstalledApp: false,
      hasDeferredPrompt: false,
      isIOS: false,
    }),
    'manual',
  );
});

test('desktop InstitutionalHeader and MobileShell "Mais" sheet both integrate usePWAInstall discreetly', () => {
  const headerSrc = fs.readFileSync(path.join(ROOT, 'src/components/InstitutionalHeader.tsx'), 'utf8');
  const mobileSrc = fs.readFileSync(path.join(ROOT, 'src/components/MobileShell.tsx'), 'utf8');
  assert.match(headerSrc, /usePWAInstall/);
  assert.match(headerSrc, /!isInstalled/);
  assert.match(mobileSrc, /usePWAInstall/);
  assert.match(mobileSrc, /!isInstalled/);
});

test('active repository lockfile is valid (package-lock.json or bun.lock)', () => {
  const npmLockPath = path.join(ROOT, 'package-lock.json');
  const bunLockPath = path.join(ROOT, 'bun.lock');
  const hasNpmLock = fs.existsSync(npmLockPath);
  const hasBunLock = fs.existsSync(bunLockPath);

  assert.equal(
    hasNpmLock || hasBunLock,
    true,
    'Um lockfile canónico válido (package-lock.json ou bun.lock) deve existir.',
  );

  if (hasNpmLock) {
    const lock = JSON.parse(fs.readFileSync(npmLockPath, 'utf8')) as {
      lockfileVersion?: number;
      packages?: Record<string, unknown>;
    };
    assert.ok(
      typeof lock.lockfileVersion === 'number' && lock.lockfileVersion >= 2,
      'package-lock.json deve ter lockfileVersion >= 2 para npm ci.',
    );
    assert.ok(
      lock.packages && typeof lock.packages === 'object' && Object.keys(lock.packages).length > 0,
      'package-lock.json deve conter o mapa de pacotes válido.',
    );
    const gitignoreLines = fs
      .readFileSync(path.join(ROOT, '.gitignore'), 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim());
    assert.equal(gitignoreLines.includes('bun.lock'), true, '.gitignore deve ignorar bun.lock.');
    return;
  }

  const bunLockRaw = fs.readFileSync(bunLockPath, 'utf8');
  assert.match(bunLockRaw, /"lockfileVersion"\s*:\s*\d+/, 'bun.lock deve conter lockfileVersion.');
  assert.match(bunLockRaw, /"packages"\s*:\s*\{/, 'bun.lock deve conter o mapa de pacotes.');
});
