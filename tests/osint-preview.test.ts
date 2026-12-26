import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import { createApp } from '../server.ts';
import { SecurityStore } from '../server/core.ts';
import { MemoryCoreRepository } from '../server/repositories.ts';
import {
  buildOsintProviderStatus,
  parseOsintPreviewConfig,
  registerOsintPreviewRoutes,
  validateSafePublicHttpsUrl,
  type OsintPreviewConfig,
} from '../server/connectorsPreview.ts';
import {
  ApiError,
  validateOsintPreviewQueryResponse,
  validateOsintPreviewStatusResponse,
  validateOsintPreviewTriageResponse,
} from '../src/api/client.ts';
import express from 'express';

async function startTestServer(
  store: SecurityStore,
  repo: MemoryCoreRepository | null,
  customConfig?: OsintPreviewConfig,
) {
  let app: express.Express;
  if (customConfig) {
    app = express();
    app.use(express.json({ limit: '64kb' }));
    const { attachSession, isRequestCsrfSafe } = await import('../server/core.ts');
    app.use(attachSession(store));
    app.use('/api', (req, res, next) => {
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !isRequestCsrfSafe(req)) {
        res.status(403).json({ error: 'CSRF blocked' });
        return;
      }
      next();
    });
    registerOsintPreviewRoutes(app, {
      store,
      repo,
      getConfig: () => customConfig,
      now: () => '2026-12-25T17:00:00.000Z',
    });
  } else {
    app = createApp(store, repo);
  }

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  return {
    baseUrl,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

function createAuthCookie(store: SecurityStore, identifier: string, role: 'administrator' | 'analyst' | 'auditor'): string {
  store.seedUser(identifier, 'Credencial-Forte-2026', role);
  const auth = store.authenticate(identifier, 'Credencial-Forte-2026', '127.0.0.1');
  assert.equal(auth.ok, true);
  assert.ok(auth.user);
  const { rawToken } = store.createSession(auth.user, '127.0.0.1');
  return `sinse_session=${encodeURIComponent(rawToken)}`;
}

test('OSINT_LIVE_ENABLED defaults to false and never yields LIVE/LIGADO even when set true without probe', () => {
  const defaultCfg = parseOsintPreviewConfig({});
  assert.equal(defaultCfg.liveEnabled, false);

  const disabledNominatim = buildOsintProviderStatus(
    'osm_nominatim',
    defaultCfg,
    null,
    '2026-12-25T17:00:00.000Z',
  );
  assert.equal(disabledNominatim.mode, 'disabled');
  assert.equal(disabledNominatim.health, 'INDISPONIVEL');
  assert.equal(disabledNominatim.error_code, 'OSINT_LIVE_DISABLED');
  assert.equal(disabledNominatim.live_probe_verified, false);
  assert.equal(disabledNominatim.is_synthetic, true);
  assert.equal(disabledNominatim.storage_mode, 'unavailable');

  // Even with OSINT_LIVE_ENABLED=true and missing UA -> OSINT_USER_AGENT_REQUIRED (never LIGADO)
  const liveNoUa = parseOsintPreviewConfig({ OSINT_LIVE_ENABLED: 'true' });
  const nominatimNoUa = buildOsintProviderStatus(
    'osm_nominatim',
    liveNoUa,
    null,
    '2026-12-25T17:00:00.000Z',
  );
  assert.equal(nominatimNoUa.mode, 'disabled');
  assert.equal(nominatimNoUa.health, 'INDISPONIVEL');
  assert.equal(nominatimNoUa.error_code, 'OSINT_USER_AGENT_REQUIRED');

  // Even with OSINT_LIVE_ENABLED=true and UA configured -> PREVIEW_NO_LIVE_PROBE (never LIGADO)
  const liveWithUa = parseOsintPreviewConfig({
    OSINT_LIVE_ENABLED: 'true',
    OSINT_USER_AGENT: 'SINSE-Preview/1.0',
  });
  const rdapLive = buildOsintProviderStatus(
    'rdap_network',
    liveWithUa,
    null,
    '2026-12-25T17:00:00.000Z',
  );
  assert.equal(rdapLive.mode, 'disabled');
  assert.equal(rdapLive.health, 'INDISPONIVEL');
  assert.equal(rdapLive.error_code, 'PREVIEW_NO_LIVE_PROBE');
  assert.equal(rdapLive.circuit_breaker_state, null);
  assert.equal(rdapLive.cache_entries, null);
  assert.equal(rdapLive.last_probe_at_utc, null);
});

test('validateSafePublicHttpsUrl blocks SSRF, private IPs, insecure schemes, credentials, and non-allowlisted hosts', () => {
  const allow = new Set(['rdap.org']);
  assert.equal(validateSafePublicHttpsUrl('https://rdap.org', allow).valid, true);
  assert.equal(validateSafePublicHttpsUrl('https://rdap.org/domain/example.com', allow).valid, true);

  for (const badUrl of [
    '',
    'http://rdap.org',
    'javascript:alert(1)',
    'file:///etc/passwd',
    'https://user:pass@rdap.org',
    'https://rdap.org#fragment',
    'https://localhost',
    'https://127.0.0.1',
    'https://[::1]',
    'https://169.254.169.254/latest/meta-data',
    'https://10.0.0.1',
    'https://172.16.0.1',
    'https://192.168.1.1',
    'https://[::ffff:127.0.0.1]',
    'https://[fc00::1]',
    'https://evil.example.com',
    'https://rdap.org\r\nX-Injected: 1',
  ]) {
    const res = validateSafePublicHttpsUrl(badUrl, allow);
    assert.equal(res.valid, false, `Expected URL to be rejected: ${badUrl}`);
    assert.equal(res.errorCode, 'INVALID_ENDPOINT_URL');
  }
});

test('preview endpoints enforce auth, server-side provenance, spoofing immunity, validation, and blocked triage mutations', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  const analystCookie = createAuthCookie(store, 'analista.osint', 'analyst');
  const auditorCookie = createAuthCookie(store, 'auditor.osint', 'auditor');
  const repo = new MemoryCoreRepository({ nodeEnv: 'test', allowMemoryRepo: true });
  const { baseUrl, close } = await startTestServer(store, repo);

  try {
    // 1. Unauthenticated -> 401
    const unauth = await fetch(`${baseUrl}/api/preview/osint/status`);
    assert.equal(unauth.status, 401);

    // 2. Status returns 4 providers, separated mode/health, in-memory-preview + is_synthetic=true
    const statusRes = await fetch(`${baseUrl}/api/preview/osint/status`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = validateOsintPreviewStatusResponse(await statusRes.json());
    assert.equal(statusJson.storageMode, 'in-memory-preview');
    assert.equal(statusJson.is_synthetic, true);
    assert.equal(statusJson.liveEnabled, false);
    assert.equal(statusJson.liveProbeSupported, false);
    assert.deepEqual(
      statusJson.providers.map((p) => p.provider_id),
      ['osm_nominatim', 'rdap_network', 'gdelt_events', 'gleif_entities'],
    );
    for (const p of statusJson.providers) {
      assert.equal(p.mode, 'disabled');
      assert.equal(p.health, 'INDISPONIVEL');
      assert.equal(p.error_code, 'OSINT_LIVE_DISABLED');
      assert.equal(p.is_synthetic, true);
      assert.equal(p.live_probe_verified, false);
    }

    // 3. Client spoofing of is_synthetic/storageMode/mode/health is completely ignored
    const spoofRes = await fetch(`${baseUrl}/api/preview/osint/gleif_entities/query`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: analystCookie,
      },
      body: JSON.stringify({
        query: 'entidade teste',
        limit: 3,
        correlation_id: 'corr-spoof-1',
        is_synthetic: false,
        storageMode: 'postgresql',
        mode: 'live',
        health: 'LIGADO',
      }),
    });
    assert.equal(spoofRes.status, 200);
    const spoofJson = validateOsintPreviewQueryResponse(await spoofRes.json());
    assert.equal(spoofJson.mode, 'disabled');
    assert.equal(spoofJson.health, 'INDISPONIVEL');
    assert.equal(spoofJson.is_synthetic, true);
    assert.equal(spoofJson.storageMode, 'in-memory-preview');
    assert.equal(spoofJson.payload, null);
    assert.equal(spoofJson.error_code, 'OSINT_LIVE_DISABLED');

    // 4. Invalid provider, invalid query, invalid limit, PII key rejected -> 400
    const badProvider = await fetch(`${baseUrl}/api/preview/osint/unknown_src/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ query: 'abc' }),
    });
    assert.equal(badProvider.status, 400);
    assert.equal(((await badProvider.json()) as { code: string }).code, 'INVALID_OSINT_PROVIDER');

    const badLimit = await fetch(`${baseUrl}/api/preview/osint/rdap_network/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ query: 'example.com', limit: 99 }),
    });
    assert.equal(badLimit.status, 400);

    const piiPayload = await fetch(`${baseUrl}/api/preview/osint/rdap_network/query`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl, Cookie: analystCookie },
      body: JSON.stringify({ query: 'example.com', email: 'pessoa@example.com' }),
    });
    assert.equal(piiPayload.status, 400);

    // 5. Triage GET returns empty in-memory-preview with actionsEnabled=false
    const triageRes = await fetch(`${baseUrl}/api/preview/triage`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(triageRes.status, 200);
    const triageJson = validateOsintPreviewTriageResponse(await triageRes.json());
    assert.equal(triageJson.storageMode, 'in-memory-preview');
    assert.equal(triageJson.is_synthetic, true);
    assert.equal(triageJson.total, 0);
    assert.equal(triageJson.items.length, 0);
    assert.equal(triageJson.actionsEnabled, false);

    // 6. Auditor lacks metadata:write -> 403 on promote/discard
    const audPromote = await fetch(`${baseUrl}/api/preview/triage/item-1/promote`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: auditorCookie },
    });
    assert.equal(audPromote.status, 403);

    // 7. Analyst promote/discard strictly blocked (503 TRIAGE_MUTATION_DISABLED)
    const promoteRes = await fetch(`${baseUrl}/api/preview/triage/item-1/promote`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: analystCookie },
    });
    assert.equal(promoteRes.status, 503);
    assert.equal(((await promoteRes.json()) as { code: string }).code, 'TRIAGE_MUTATION_DISABLED');

    const discardRes = await fetch(`${baseUrl}/api/preview/triage/item-1/discard`, {
      method: 'POST',
      headers: { Origin: baseUrl, Cookie: analystCookie },
    });
    assert.equal(discardRes.status, 503);
    assert.equal(((await discardRes.json()) as { code: string }).code, 'TRIAGE_MUTATION_DISABLED');

    // 8. v1 Express route namespace remains uncollided (no fake /api/connectors/status override)
    const v1Res = await fetch(`${baseUrl}/api/connectors/status`, {
      headers: { Cookie: analystCookie },
    });
    assert.equal(v1Res.status, 404);

    // 9. Audit log contains no raw email/token leaks from rejected query
    const events = store.listAuditEvents(50);
    assert.equal(
      events.some((ev) => ev.detail.includes('pessoa@example.com')),
      false,
    );
  } finally {
    await close();
  }
});

test('without authorized repo triage returns 503 PERSISTENCE_NOT_CONFIGURED and invalid env endpoint fails closed', async () => {
  const store = new SecurityStore({ enableBootstrap: false });
  const adminCookie = createAuthCookie(store, 'admin.norepo', 'administrator');
  const badOverrideCfg: OsintPreviewConfig = {
    liveEnabled: true,
    userAgentConfigured: true,
    timeoutMs: 3000,
    endpointOverrides: {
      rdap_network: 'http://127.0.0.1:8080/internal',
    },
  };
  const { baseUrl, close } = await startTestServer(store, null, badOverrideCfg);

  try {
    const statusRes = await fetch(`${baseUrl}/api/preview/osint/status`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(statusRes.status, 200);
    const statusJson = validateOsintPreviewStatusResponse(await statusRes.json());
    assert.equal(statusJson.storageMode, 'unavailable');
    assert.equal(statusJson.repositoryAvailable, false);
    const rdap = statusJson.providers.find((p) => p.provider_id === 'rdap_network');
    assert.ok(rdap);
    assert.equal(rdap.endpoint_valid, false);
    assert.equal(rdap.endpoint_url, null);
    assert.equal(rdap.health, 'INDISPONIVEL');
    assert.equal(rdap.error_code, 'INVALID_ENDPOINT_URL');

    const triageRes = await fetch(`${baseUrl}/api/preview/triage`, {
      headers: { Cookie: adminCookie },
    });
    assert.equal(triageRes.status, 503);
    const triageBody = (await triageRes.json()) as {
      code: string;
      storageMode: string;
      actionsEnabled: boolean;
      items: unknown[];
    };
    assert.equal(triageBody.code, 'PERSISTENCE_NOT_CONFIGURED');
    assert.equal(triageBody.storageMode, 'unavailable');
    assert.equal(triageBody.actionsEnabled, false);
    assert.equal(triageBody.items.length, 0);
  } finally {
    await close();
  }
});

test('client validators reject LIGADO when disabled, synthetic, or unprobed', () => {
  assert.throws(
    () =>
      validateOsintPreviewStatusResponse({
        contractVersion: '1.0.0',
        requestId: 'r-1',
        storageMode: 'in-memory-preview',
        repositoryAvailable: true,
        is_synthetic: true,
        liveEnabled: false,
        liveProbeSupported: false,
        checkedAt: '2026-12-25T17:00:00Z',
        providers: [
          {
            provider_id: 'rdap_network',
            label: 'RDAP',
            source_id: 'osint:rdap_network:v1',
            mode: 'live',
            health: 'LIGADO',
            error_code: null,
            is_synthetic: true,
            storage_mode: 'in-memory-preview',
            live_enabled: false,
            live_probe_verified: false,
            requires_user_agent: false,
            user_agent_configured: false,
            timeout_ms: 3000,
            rate_limit_min_interval_ms: 0,
            endpoint_valid: true,
            provenance: {
              provider_id: 'rdap_network',
              source_id: 'osint:rdap_network:v1',
              storage_mode: 'in-memory-preview',
              endpoint_url: 'https://rdap.org',
              endpoint_valid: true,
              endpoint_hash: 'abcd1234',
              checked_at_utc: '2026-12-25T17:00:00Z',
              last_probe_at_utc: null,
              live_probe_verified: false,
              is_synthetic: true,
            },
          },
        ],
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );
});
