import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.js';
import { SecurityStore } from '../server/core.js';

async function withTestServer(
  envOverrides: Record<string, string | undefined>,
  fn: (baseUrl: string, store: SecurityStore) => Promise<void>,
) {
  const prevEnv = new Map<string, string | undefined>();
  for (const [k, v] of Object.entries(envOverrides)) {
    prevEnv.set(k, process.env[k]);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }

  const store = new SecurityStore({
    adminIdentifier: 'admin.cors',
    adminPassword: 'Str0ngCorsPassword!',
  });
  const app = createApp(store, null);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  assert(addr && typeof addr !== 'string');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    await fn(baseUrl, store);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const [k, v] of prevEnv.entries()) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

test('CORS preflight, credentials:include cookie round-trip, Vary:Origin, and untrusted Origin rejection', async () => {
  const allowedOrigin = 'https://sila-govos-angola.web.app';
  const evilOrigin = 'https://untrusted.invalid.example';

  await withTestServer(
    {
      NODE_ENV: 'development',
      ALLOWED_ORIGINS: `${allowedOrigin}/, https://secondary.example.ao`,
    },
    async (baseUrl) => {
      // 1. Authorized OPTIONS preflight matching apiClient headers
      const preflight = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'OPTIONS',
        headers: {
          Origin: allowedOrigin,
          'Access-Control-Request-Method': 'POST',
          'Access-Control-Request-Headers': 'content-type,x-requested-with',
        },
      });
      assert.equal(preflight.status, 204);
      assert.equal(preflight.headers.get('access-control-allow-origin'), allowedOrigin);
      assert.equal(preflight.headers.get('access-control-allow-credentials'), 'true');
      assert.match(preflight.headers.get('vary') ?? '', /\borigin\b/i);
      const acah = (preflight.headers.get('access-control-allow-headers') ?? '').toLowerCase();
      assert.match(acah, /content-type/);
      assert.match(acah, /x-requested-with/);

      // 2. Disallowed OPTIONS preflight -> 403, no ACAO, Vary: Origin
      const badPreflight = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'OPTIONS',
        headers: {
          Origin: evilOrigin,
          'Access-Control-Request-Method': 'POST',
        },
      });
      assert.equal(badPreflight.status, 403);
      assert.equal(badPreflight.headers.get('access-control-allow-origin'), null);
      assert.match(badPreflight.headers.get('vary') ?? '', /\borigin\b/i);

      // 3. Disallowed POST -> 403, no ACAO, Vary: Origin
      const badPost = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          Origin: evilOrigin,
          'Content-Type': 'application/json',
          'X-Requested-With': 'SINSE-Client',
        },
        body: JSON.stringify({ identifier: 'admin.cors', password: 'Str0ngCorsPassword!' }),
      });
      assert.equal(badPost.status, 403);
      assert.equal(badPost.headers.get('access-control-allow-origin'), null);
      assert.match(badPost.headers.get('vary') ?? '', /\borigin\b/i);

      // 4. Allowed cross-origin HTTPS-proxied login -> Set-Cookie with SameSite=None; Secure; HttpOnly + ACAO/ACAC
      const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          Origin: allowedOrigin,
          'Content-Type': 'application/json',
          'X-Requested-With': 'SINSE-Client',
          'X-Forwarded-Proto': 'https',
        },
        body: JSON.stringify({ identifier: 'admin.cors', password: 'Str0ngCorsPassword!' }),
      });
      assert.equal(loginRes.status, 200);
      assert.equal(loginRes.headers.get('access-control-allow-origin'), allowedOrigin);
      assert.equal(loginRes.headers.get('access-control-allow-credentials'), 'true');
      assert.match(loginRes.headers.get('vary') ?? '', /\borigin\b/i);
      const setCookie = loginRes.headers.get('set-cookie') ?? '';
      assert.match(setCookie, /HttpOnly/i);
      assert.match(setCookie, /Secure/i);
      assert.match(setCookie, /SameSite=None/i);
      assert.match(setCookie, /Path=\//i);
      const cookiePair = setCookie.split(';')[0];

      // 5. Authenticated cross-origin GET with Cookie + Origin preserves session and CORS headers
      const sessionRes = await fetch(`${baseUrl}/api/auth/session`, {
        method: 'GET',
        headers: {
          Origin: allowedOrigin,
          Cookie: cookiePair,
          'X-Requested-With': 'SINSE-Client',
        },
      });
      assert.equal(sessionRes.status, 200);
      assert.equal(sessionRes.headers.get('access-control-allow-origin'), allowedOrigin);
      assert.equal(sessionRes.headers.get('access-control-allow-credentials'), 'true');
      const sessionJson = (await sessionRes.json()) as { authenticated: boolean };
      assert.equal(sessionJson.authenticated, true);

      // 6. node-preview explicitly retains /api/connectors/* (404, no shim) while reporting node-preview runtime
      const statusRes = await fetch(`${baseUrl}/api/system/status`, {
        headers: { Origin: allowedOrigin },
      });
      const statusJson = (await statusRes.json()) as { runtime: string };
      assert.equal(statusJson.runtime, 'node-preview');

      const connRes = await fetch(`${baseUrl}/api/connectors/consulta_entidade/query`, {
        method: 'POST',
        headers: {
          Origin: allowedOrigin,
          Cookie: cookiePair,
          'Content-Type': 'application/json',
          'X-Requested-With': 'SINSE-Client',
        },
        body: JSON.stringify({ query: 'REF-CORS', limit: 5 }),
      });
      assert.equal(connRes.status, 404);
      assert.equal(connRes.headers.get('access-control-allow-origin'), allowedOrigin);
      assert.equal(connRes.headers.get('access-control-allow-credentials'), 'true');
    },
  );
});

test('multi-hop X-Forwarded-Host preserves strict same-origin reverse-proxy checks in node-preview', async () => {
  await withTestServer(
    {
      NODE_ENV: 'development',
      ALLOWED_ORIGINS: '',
    },
    async (baseUrl) => {
      const res = await fetch(`${baseUrl}/api/auth/identify`, {
        method: 'POST',
        headers: {
          Origin: 'https://proxy.sinse.gov.ao',
          'X-Forwarded-Host': 'proxy.sinse.gov.ao, internal-lb.local',
          'X-Forwarded-Proto': 'https',
          'Content-Type': 'application/json',
          'X-Requested-With': 'SINSE-Client',
        },
        body: JSON.stringify({ identifier: 'operador.proxy' }),
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('access-control-allow-origin'), 'https://proxy.sinse.gov.ao');
      assert.equal(res.headers.get('access-control-allow-credentials'), 'true');
    },
  );
});
