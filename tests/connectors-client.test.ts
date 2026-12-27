import assert from 'node:assert/strict';
import test from 'node:test';
import {
  ApiError,
  validateConnectorEnvelope,
  validateConnectorStatusResponse,
} from '../src/api/client.ts';
import {
  CONNECTOR_ERROR_MESSAGES,
  CONNECTOR_STATUS_VALUES,
  getConnectorErrorMessage,
  normalizeConnectorErrorCode,
  sanitizeValidationMessage,
} from '../src/api/connectorErrors.ts';

test('validateConnectorStatusResponse accepts valid 4-domain payload and strips unknown fields', () => {
  const valid = validateConnectorStatusResponse({
    connectors: [
      {
        domain: 'consulta_entidade',
        mode: 'simulated',
        status: 'SIMULADO',
        source_id: 'sim:consulta_entidade:v1',
        has_secret_ref: false,
        secret_leak: 'should-not-pass',
      },
      {
        domain: 'registo_fiscal',
        mode: 'live',
        status: 'INDISPONIVEL',
        source_id: 'live:registo_fiscal:v1',
        has_secret_ref: true,
        error_code: 'ADAPTER_NOT_CONFIGURED',
      },
    ],
  });

  assert.equal(valid.connectors.length, 2);
  assert.equal(valid.connectors[0].domain, 'consulta_entidade');
  assert.equal('secret_leak' in valid.connectors[0], false);
  assert.equal(valid.connectors[1].has_secret_ref, true);
  assert.equal(valid.connectors[1].error_code, 'ADAPTER_NOT_CONFIGURED');
});

test('validateConnectorStatusResponse rejects invalid domain, mode, or status', () => {
  assert.throws(
    () =>
      validateConnectorStatusResponse({
        connectors: [
          {
            domain: 'fornecedor_desconhecido',
            mode: 'simulated',
            status: 'SIMULADO',
            source_id: 'x',
            has_secret_ref: false,
          },
        ],
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  assert.throws(
    () => validateConnectorStatusResponse({}),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );
});

test('validateConnectorEnvelope validates canonical fields and drops extra keys', () => {
  const env = validateConnectorEnvelope({
    status: 'SIMULADO',
    source_id: 'sim:consulta_entidade:v1',
    contract_version: 'v1',
    fetched_at_utc: '2026-12-25T12:00:00+00:00',
    correlation_id: 'corr-123',
    is_synthetic: true,
    payload: { referencia_interna: 'ENT-ABC' },
    error_code: null,
    latency_ms: 0.4,
    unexpected_extra: 'ignored',
  });

  assert.equal(env.status, 'SIMULADO');
  assert.equal(env.is_synthetic, true);
  assert.equal(env.correlation_id, 'corr-123');
  assert.equal('unexpected_extra' in env, false);
});

const CANONICAL_KEYS = [
  'contract_version',
  'correlation_id',
  'error_code',
  'fetched_at_utc',
  'is_synthetic',
  'latency_ms',
  'payload',
  'source_id',
  'status',
];

test('validateConnectorEnvelope rejects incomplete, malformed, or provenance-inconsistent envelopes', () => {
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'SIMULADO',
        source_id: 'sim:consulta_entidade:v1',
        // missing contract_version, fetched_at_utc, etc.
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'LIGADO',
        source_id: 'live:x:v1',
        contract_version: 'v1',
        fetched_at_utc: '2026-12-25T12:00:00+00:00',
        correlation_id: 'corr-1',
        is_synthetic: false,
        payload: 'raw-string-not-object',
        error_code: null,
        latency_ms: 1.2,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // Non-UTC timestamp rejected
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'LIGADO',
        source_id: 'live:x:v1',
        contract_version: 'v1',
        fetched_at_utc: '2026-12-25T12:00:00+01:00',
        correlation_id: 'corr-1',
        is_synthetic: false,
        payload: null,
        error_code: null,
        latency_ms: 1.0,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // Incompatible contract version rejected
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'LIGADO',
        source_id: 'live:x:v1',
        contract_version: 'v2',
        fetched_at_utc: '2026-12-25T12:00:00Z',
        correlation_id: 'corr-1',
        is_synthetic: false,
        payload: null,
        error_code: null,
        latency_ms: 1.0,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // SIMULADO without is_synthetic=true rejected
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'SIMULADO',
        source_id: 'sim:consulta_entidade:v1',
        contract_version: 'v1',
        fetched_at_utc: '2026-12-25T12:00:00Z',
        correlation_id: 'corr-1',
        is_synthetic: false,
        payload: { a: 1 },
        error_code: null,
        latency_ms: 0,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // LIGADO with is_synthetic=true rejected
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'LIGADO',
        source_id: 'live:consulta_entidade:v1',
        contract_version: 'v1',
        fetched_at_utc: '2026-12-25T12:00:00Z',
        correlation_id: 'corr-1',
        is_synthetic: true,
        payload: { a: 1 },
        error_code: null,
        latency_ms: 1,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // Status literal used as error_code rejected
  assert.throws(
    () =>
      validateConnectorEnvelope({
        status: 'ERRO',
        source_id: 'live:consulta_entidade:v1',
        contract_version: 'v1',
        fetched_at_utc: '2026-12-25T12:00:00Z',
        correlation_id: 'corr-1',
        is_synthetic: false,
        payload: null,
        error_code: 'INDISPONIVEL',
        latency_ms: 1,
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
  );

  // Valid envelope strictly preserves exact 9 canonical keys
  const valid = validateConnectorEnvelope({
    status: 'INDISPONIVEL',
    source_id: 'live:registo_fiscal:v1',
    contract_version: 'v1',
    fetched_at_utc: '2026-12-25T12:00:00Z',
    correlation_id: 'corr-keep-9',
    is_synthetic: false,
    payload: null,
    error_code: 'connectivity_probe_expired',
    latency_ms: 0,
    extra_field: 'stripped',
  });
  assert.deepEqual(Object.keys(valid).sort(), CANONICAL_KEYS);
  assert.equal(valid.error_code, 'CONNECTIVITY_PROBE_EXPIRED');
});

test('error taxonomy strictly separates status vs error codes and redacts traces/secrets', () => {
  for (const status of CONNECTOR_STATUS_VALUES) {
    assert.equal(status in CONNECTOR_ERROR_MESSAGES, false);
    assert.equal(normalizeConnectorErrorCode(status), 'UNKNOWN_ERROR');
  }

  for (const code of [
    'MOCK_REJECTED_IN_LIVE_MODE',
    'CONNECTIVITY_PROBE_EXPIRED',
    'INVALID_UPSTREAM_PAYLOAD',
    'SECRET_NOT_RESOLVED',
    'ADAPTER_NOT_CONFIGURED',
    'CONNECTOR_DISABLED',
    'AUDIT_LOG_FAILED',
    'TIMEOUT',
  ]) {
    assert.equal(code in CONNECTOR_ERROR_MESSAGES, true);
    assert.ok(getConnectorErrorMessage(code).length > 10);
  }

  assert.match(getConnectorErrorMessage('HTTP_429'), /429/);
  assert.match(getConnectorErrorMessage('HTTP_503'), /503/);
  assert.match(getConnectorErrorMessage('HTTP_404'), /404/);

  // Traces and Bearer tokens are never echoed back
  assert.equal(
    getConnectorErrorMessage('CUSTOM_FAIL', 'Traceback: Authorization: Bearer SECRET_TOKEN_123'),
    CONNECTOR_ERROR_MESSAGES.UNKNOWN_ERROR,
  );
  assert.equal(
    sanitizeValidationMessage('Error at handler (/app/secret.ts:12)', 'Pedido inválido.'),
    'Pedido inválido.',
  );
  assert.equal(sanitizeValidationMessage('Limite entre 1 e 20.', 'Fallback'), 'Limite entre 1 e 20.');
});

test('validateConnectorStatusResponse rejects contradictory mode/status combinations', () => {
  for (const bad of [
    { domain: 'consulta_entidade', mode: 'disabled', status: 'LIGADO', source_id: 'x', has_secret_ref: false },
    { domain: 'consulta_entidade', mode: 'disabled', status: 'SIMULADO', source_id: 'x', has_secret_ref: false },
    { domain: 'registo_fiscal', mode: 'simulated', status: 'LIGADO', source_id: 'x', has_secret_ref: false },
    { domain: 'fontes_abertas', mode: 'live', status: 'SIMULADO', source_id: 'x', has_secret_ref: true },
  ]) {
    assert.throws(
      () => validateConnectorStatusResponse({ connectors: [bad] }),
      (err: unknown) => err instanceof ApiError && err.code === 'INVALID_ENVELOPE',
      `Expected INVALID_ENVELOPE for ${bad.mode}/${bad.status}`,
    );
  }
});

test('apiClient connector calls preserve HTTP 401, 403, and 503 AUDIT_LOG_FAILED without masking', async () => {
  const { apiClient } = await import('../src/api/client.ts');
  const origFetch = globalThis.fetch;
  try {
    for (const [status, code] of [
      [401, 'UNAUTHORIZED'],
      [403, 'FORBIDDEN'],
      [503, 'AUDIT_LOG_FAILED'],
    ] as const) {
      globalThis.fetch = (async () =>
        new Response(JSON.stringify({ error: `erro ${status}`, code }), {
          status,
          headers: { 'Content-Type': 'application/json' },
        })) as typeof fetch;

      await assert.rejects(
        () => apiClient.getConnectorsStatus(),
        (err: unknown) => err instanceof ApiError && err.status === status && err.code === code,
      );
      await assert.rejects(
        () => apiClient.queryConnector('consulta_entidade', { query: 'ENT-01', limit: 5 }),
        (err: unknown) => err instanceof ApiError && err.status === status && err.code === code,
      );
    }
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('ConnectorsPanel enforces stale-response guards, fail-closed clearing, honest 0/4 counter, and isolated OSINT Preview', async () => {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const src = fs.readFileSync(path.join(process.cwd(), 'src', 'components', 'ConnectorsPanel.tsx'), 'utf8');

  assert.match(src, /statusSeqRef/);
  assert.match(src, /querySeqRef/);
  assert.match(src, /clearDomainEnvelopes\(\);/);
  assert.match(src, /setConnectors\(\[\]\);\s*setStatusError\(normalizeConnectorError\(err\)\);/);
  assert.match(src, /Conectores agnósticos \(\{connectors\.length\}\/\{ALL_DOMAINS\.length\}\)/);
  assert.match(src, /const \[osintExpanded, setOsintExpanded\] = useState\(false\);/);
  assert.match(src, /Provedores OSINT &amp; Triagem \(Preview\)/);
  assert.match(src, /if \(!canExecute\)/);
  assert.match(src, /RUNTIME_ROUTE_UNAVAILABLE/);
  assert.match(src, /RUNTIME_UNKNOWN/);
});
