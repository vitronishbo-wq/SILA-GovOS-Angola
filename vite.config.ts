import crypto from 'node:crypto';
import fs from 'node:fs';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import {defineConfig, type Plugin} from 'vite';
import {VitePWA} from 'vite-plugin-pwa';

const IGNORED_DIRS = new Set(['node_modules', 'dist', '.git', '__pycache__']);

function collectFilesSorted(targetDir: string, rootDir: string, acc: string[] = []): string[] {
  if (!fs.existsSync(targetDir)) return acc;
  const entries = fs.readdirSync(targetDir, {withFileTypes: true});
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const fullPath = path.join(targetDir, entry.name);
    if (entry.isDirectory()) {
      collectFilesSorted(fullPath, rootDir, acc);
    } else if (entry.isFile()) {
      acc.push(path.relative(rootDir, fullPath));
    }
  }
  return acc;
}

function computeDeterministicBuildId(rootDir: string, isBuild: boolean): string {
  if (!isBuild) return 'dev';
  const hash = crypto.createHash('sha256');
  const commit =
    (process.env.GITHUB_SHA ?? process.env.RENDER_GIT_COMMIT ?? '').trim().slice(0, 12);
  if (commit) hash.update(`commit:${commit}\n`);
  hash.update(`api:${(process.env.VITE_API_URL ?? '').trim()}\n`);

  const files: string[] = [];
  for (const rel of ['index.html', 'package.json', 'firebase.json']) {
    if (fs.existsSync(path.join(rootDir, rel))) files.push(rel);
  }
  collectFilesSorted(path.join(rootDir, 'src'), rootDir, files);
  collectFilesSorted(path.join(rootDir, 'public'), rootDir, files);
  files.sort();

  for (const rel of files) {
    const abs = path.join(rootDir, rel);
    hash.update(`file:${rel}\n`);
    hash.update(fs.readFileSync(abs));
    hash.update('\n');
  }

  const digest = hash.digest('hex').slice(0, 16);
  return commit ? `${commit}-${digest.slice(0, 8)}` : digest;
}

function sinseVersionManifestPlugin(buildId: string): Plugin {
  const manifestJson = JSON.stringify(
    {
      app: 'sinse',
      buildId,
      builtAt: new Date().toISOString(),
    },
    null,
    2,
  );

  return {
    name: 'sinse-version-manifest',
    configureServer(server) {
      server.middlewares.use('/version.json', (_req, res) => {
        res.statusCode = 200;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        res.setHeader('Pragma', 'no-cache');
        res.setHeader('Expires', '0');
        res.end(
          JSON.stringify({
            app: 'sinse',
            buildId: 'dev',
            builtAt: new Date().toISOString(),
          }),
        );
      });
    },
    transformIndexHtml(html) {
      const metaTag = `    <meta name="sinse-build-id" content="${buildId}" />\n`;
      if (html.includes('name="sinse-build-id"')) return html;
      return html.replace('</head>', `${metaTag}  </head>`);
    },
    generateBundle() {
      this.emitFile({
        type: 'asset',
        fileName: 'version.json',
        source: manifestJson,
      });
    },
  };
}

export default defineConfig(({command}) => {
  const buildId = computeDeterministicBuildId(__dirname, command === 'build');

  return {
    define: {
      __SINSE_BUILD_ID__: JSON.stringify(buildId),
    },
    plugins: [
      react(),
      tailwindcss(),
      sinseVersionManifestPlugin(buildId),
      VitePWA({
        // Single update authority: autoUpdate.ts controls version checks, cache cleanup & reloads.
        // SW uses 'prompt' with skipWaiting/clientsClaim disabled so it never triggers competing reloads.
        registerType: 'prompt',
        injectRegister: false,
        manifestFilename: 'manifest.webmanifest',
        includeAssets: [
          'favicon.svg',
          'apple-touch-icon.png',
          'pwa-192x192.png',
          'pwa-512x512.png',
          'pwa-maskable-512x512.png',
        ],
        manifest: {
          id: '/',
          start_url: '/',
          scope: '/',
          name: 'SINSE — Serviço de Informações e Segurança do Estado',
          short_name: 'SINSE',
          description:
            'Ambiente operacional institucional do Serviço de Informações e Segurança do Estado (República de Angola — Decreto Presidencial n.º 114/19).',
          lang: 'pt-AO',
          theme_color: '#0c0d0f',
          background_color: '#0c0d0f',
          display: 'standalone',
          display_override: ['window-controls-overlay', 'standalone'],
          launch_handler: {
            client_mode: ['focus-existing', 'auto'],
          },
          icons: [
            {
              src: '/pwa-192x192.png',
              sizes: '192x192',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: '/pwa-512x512.png',
              sizes: '512x512',
              type: 'image/png',
              purpose: 'any',
            },
            {
              src: '/pwa-maskable-512x512.png',
              sizes: '512x512',
              type: 'image/png',
              purpose: 'maskable',
            },
          ],
        },
        workbox: {
          skipWaiting: false,
          clientsClaim: false,
          cleanupOutdatedCaches: true,
          globPatterns: ['**/*.{js,css,html,ico,png,svg,woff,woff2}'],
          globIgnores: ['**/version.json', '**/server.cjs*', '**/assets/aistudio/**'],
          navigateFallback: null,
          navigateFallbackDenylist: [
            /^\/api\//,
            /^\/version\.json/,
            /^\/sw\.js/,
            /^\/manifest\.webmanifest/,
          ],
          runtimeCaching: [
            {
              urlPattern: ({url}) => url.pathname.startsWith('/api/'),
              handler: 'NetworkOnly',
            },
            {
              urlPattern: ({url}) =>
                url.pathname === '/version.json' ||
                url.pathname === '/manifest.webmanifest' ||
                url.pathname === '/sw.js',
              handler: 'NetworkOnly',
            },
            {
              urlPattern: ({sameOrigin}) => !sameOrigin,
              handler: 'NetworkOnly',
            },
          ],
        },
        devOptions: {
          // Strictly isolated from production to avoid polluting local dev/preview caches.
          enabled: false,
          suppressWarnings: true,
        },
      }),
    ],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    build: {
      rollupOptions: {
        output: {
          manualChunks(id) {
            const normalized = id.replaceAll('\\', '/');
            if (normalized.includes('/node_modules/')) {
              if (
                normalized.includes('/react/') ||
                normalized.includes('/react-dom/') ||
                normalized.includes('/scheduler/')
              ) {
                return 'vendor-react';
              }
              if (normalized.includes('/lucide-react/')) {
                return 'vendor-icons';
              }
              return undefined;
            }
            if (
              normalized.includes('/src/geo/') ||
              normalized.includes('/src/components/GeoSituationalPanel')
            ) {
              return 'module-geo';
            }
            if (normalized.includes('/src/components/ConnectorsPanel')) {
              return 'panel-connectors';
            }
            if (normalized.includes('/src/components/DossiersWorkspacePanel')) {
              return 'panel-dossiers';
            }
            if (normalized.includes('/src/components/WatchlistsPanel')) {
              return 'panel-watchlists';
            }
            if (
              normalized.includes('/src/components/AdminConsoleView') ||
              normalized.includes('/src/components/MetadataRegistryPanel') ||
              normalized.includes('/src/components/CorrelationPanel') ||
              normalized.includes('/src/components/AccessControl') ||
              normalized.includes('/src/components/AuditService') ||
              normalized.includes('/src/components/SystemStatus')
            ) {
              return 'panel-admin';
            }
            return undefined;
          },
        },
      },
    },
    server: {
      host: '0.0.0.0',
      port: 3000,
      allowedHosts: true as const,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify — file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
  };
});
