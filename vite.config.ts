import crypto from 'node:crypto';
import fs from 'node:fs';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import {defineConfig, type Plugin} from 'vite';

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
    plugins: [react(), tailwindcss(), sinseVersionManifestPlugin(buildId)],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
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
