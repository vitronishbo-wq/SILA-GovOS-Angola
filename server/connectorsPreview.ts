import crypto from 'node:crypto';
import net from 'node:net';
import type express from 'express';
import {
  getClientIp,
  requirePermission,
  type AuthedRequest,
  type SecurityStore,
} from './core.js';
import { CORE_CONTRACT, type CoreRepository } from './repositories.js';

export const OSINT_PREVIEW_PROVIDERS = [
  'osm_nominatim',
  'rdap_network',
  'gdelt_events',
  'gleif_entities',
] as const;

export type OsintProviderId = (typeof OSINT_PREVIEW_PROVIDERS)[number];
export type OsintProviderMode = 'disabled' | 'simulated' | 'live';
export type OsintProviderHealth = 'INDISPONIVEL' | 'OK' | 'ERRO' | 'LIGADO';

export const OSINT_DEFAULT_ENDPOINTS: Record<OsintProviderId, string> = {
  osm_nominatim: 'https://nominatim.openstreetmap.org',
  rdap_network: 'https://rdap.org',
  gdelt_events: 'https://api.gdeltproject.org',
  gleif_entities: 'https://api.gleif.org',
};

const OSINT_ALLOWED_HOSTS: Record<OsintProviderId, ReadonlySet<string>> = {
  osm_nominatim: new Set(['nominatim.openstreetmap.org']),
  rdap_network: new Set(['rdap.org']),
  gdelt_events: new Set(['api.gdeltproject.org']),
  gleif_entities: new Set(['api.gleif.org']),
};

const OSINT_PROVIDER_LABELS: Record<OsintProviderId, string> = {
  osm_nominatim: 'OpenStreetMap Nominatim',
  rdap_network: 'RDAP Network Registry',
  gdelt_events: 'GDELT Events API',
  gleif_entities: 'GLEIF Legal Entities',
};

const OSINT_REQUIRES_USER_AGENT: Record<OsintProviderId, boolean> = {
  osm_nominatim: true,
  rdap_network: false,
  gdelt_events: false,
  gleif_entities: false,
};

const OSINT_RATE_LIMIT_MIN_MS: Record<OsintProviderId, number> = {
  osm_nominatim: 1000,
  rdap_network: 0,
  gdelt_events: 0,
  gleif_entities: 0,
};

const OSINT_ENV_URL_OVERRIDES: Record<OsintProviderId, string> = {
  osm_nominatim: 'OSINT_NOMINATIM_BASE_URL',
  rdap_network: 'OSINT_RDAP_BASE_URL',
  gdelt_events: 'OSINT_GDELT_BASE_URL',
  gleif_entities: 'OSINT_GLEIF_BASE_URL',
};

const MAX_QUERY_LEN = 120;
const MAX_CORRELATION_ID_LEN = 128;
const MAX_ITEM_ID_LEN = 80;
const MAX_LIMIT = 20;
const MIN_LIMIT = 1;
const DEFAULT_TIMEOUT_MS = 3000;
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 30_000;

const SAFE_ID_PATTERN = /^[A-Za-z0-9._:-]+$/;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const PHONE_RE = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}(?!\d)/g;
const TOKEN_RE = /\b(?:bearer\s+\S+|sk-[A-Za-z0-9_-]+|AIza[A-Za-z0-9_-]+|ghp_[A-Za-z0-9]+)\b/gi;
const PII_DENIED_NORMALIZED = new Set(
  CORE_CONTRACT.meta.piiDeniedKeys.map((k) => k.toLowerCase().replace(/[_\-\s]+/g, '')),
);

export interface OsintPreviewConfig {
  liveEnabled: boolean;
  userAgentConfigured: boolean;
  timeoutMs: number;
  endpointOverrides: Partial<Record<OsintProviderId, string>>;
}

export interface SafeUrlValidationResult {
  valid: boolean;
  normalizedUrl: string | null;
  errorCode: string | null;
}

export interface OsintPreviewProvenance {
  provider_id: OsintProviderId;
  source_id: string;
  storage_mode: 'in-memory-preview' | 'unavailable';
  endpoint_url: string | null;
  endpoint_valid: boolean;
  endpoint_hash: string | null;
  checked_at_utc: string;
  last_probe_at_utc: string | null;
  live_probe_verified: false;
  is_synthetic: boolean;
}

export interface OsintProviderStatusItem {
  provider_id: OsintProviderId;
  label: string;
  source_id: string;
  mode: OsintProviderMode;
  health: OsintProviderHealth;
  error_code: string | null;
  is_synthetic: boolean;
  storage_mode: 'in-memory-preview' | 'unavailable';
  live_enabled: boolean;
  live_probe_verified: false;
  requires_user_agent: boolean;
  user_agent_configured: boolean;
  timeout_ms: number;
  rate_limit_min_interval_ms: number;
  circuit_breaker_state: null;
  cache_entries: null;
  last_probe_at_utc: null;
  endpoint_url: string | null;
  endpoint_valid: boolean;
  provenance: OsintPreviewProvenance;
}

function parseBoolEnv(raw: string | undefined, fallback = false): boolean {
  if (typeof raw !== 'string') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase());
}

function parseBoundedIntEnv(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) return fallback;
  return parsed;
}

function normalizeHost(hostname: string): string {
  const lowered = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (lowered.startsWith('[') && lowered.endsWith(']')) {
    return lowered.slice(1, -1);
  }
  return lowered;
}

function isPrivateOrDisallowedIpv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 127) return true; // Loopback 127.0.0.0/8
  if (a === 169 && b === 254) return true; // Link-local / metadata 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && parts[2] === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && parts[2] === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && parts[2] === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateOrDisallowedIp(host: string): boolean {
  const ipVersion = net.isIP(host);
  if (ipVersion === 4) {
    return isPrivateOrDisallowedIpv4(host);
  }
  if (ipVersion === 6) {
    const normalized = host.toLowerCase();
    if (normalized === '::' || normalized === '::1') return true;
    // IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 or ::ffff:7f00:1)
    if (normalized.startsWith('::ffff:')) {
      const tail = normalized.slice(7);
      if (net.isIP(tail) === 4) {
        return isPrivateOrDisallowedIpv4(tail);
      }
      const hexGroups = tail.split(':');
      if (hexGroups.length === 2 && hexGroups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) {
        const hi = Number.parseInt(hexGroups[0], 16);
        const lo = Number.parseInt(hexGroups[1], 16);
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrDisallowedIpv4(ipv4);
      }
      return true;
    }
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    const first = Number.parseInt(normalized.split(':')[0] || '0', 16);
    if (!Number.isFinite(first)) return true;
    if ((first & 0xfe00) === 0xfc00) return true;
    if ((first & 0xffc0) === 0xfe80) return true;
    if ((first & 0xff00) === 0xff00) return true;
    return false;
  }
  return false;
}

export function validateSafePublicHttpsUrl(
  rawUrl: string | undefined | null,
  allowedHosts?: ReadonlySet<string>,
): SafeUrlValidationResult {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }
  const trimmed = rawUrl.trim();
  if (trimmed.length > 500 || /[\r\n\0]/.test(trimmed)) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }

  if (parsed.protocol !== 'https:') {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }
  if (parsed.username || parsed.password) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }
  if (parsed.hash) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }

  const host = normalizeHost(parsed.hostname);
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }

  if (net.isIP(host) !== 0) {
    // Reject all raw IPs when private/reserved, and never allow raw IPs for allowlisted public hosts
    if (isPrivateOrDisallowedIp(host) || (allowedHosts && allowedHosts.size > 0)) {
      return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
    }
  }

  if (allowedHosts && allowedHosts.size > 0 && !allowedHosts.has(host)) {
    return { valid: false, normalizedUrl: null, errorCode: 'INVALID_ENDPOINT_URL' };
  }

  const normalized = parsed.toString().replace(/\/+$/, '');
  return { valid: true, normalizedUrl: normalized, errorCode: null };
}

export function sanitizeAuditText(raw: string, maxLen = 180): string {
  return raw
    .replace(/[\r\n]+/g, ' ')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(PHONE_RE, '[REDACTED_PHONE]')
    .replace(TOKEN_RE, '[REDACTED_TOKEN]')
    .trim()
    .slice(0, maxLen);
}

function hashValue(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex').slice(0, 16);
}

function isOsintProviderId(value: string): value is OsintProviderId {
  return (OSINT_PREVIEW_PROVIDERS as readonly string[]).includes(value);
}

function containsPiiDeniedKey(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    const normalized = key.toLowerCase().replace(/[_\-\s]+/g, '');
    if (PII_DENIED_NORMALIZED.has(normalized)) return true;
  }
  return false;
}

export function parseOsintPreviewConfig(
  env: NodeJS.ProcessEnv = process.env,
): OsintPreviewConfig {
  const endpointOverrides: Partial<Record<OsintProviderId, string>> = {};
  for (const providerId of OSINT_PREVIEW_PROVIDERS) {
    const envName = OSINT_ENV_URL_OVERRIDES[providerId];
    const override = env[envName];
    if (typeof override === 'string' && override.trim()) {
      endpointOverrides[providerId] = override.trim();
    }
  }
  return {
    liveEnabled: parseBoolEnv(env.OSINT_LIVE_ENABLED, false),
    userAgentConfigured: Boolean(env.OSINT_USER_AGENT && env.OSINT_USER_AGENT.trim().length >= 3),
    timeoutMs: parseBoundedIntEnv(env.OSINT_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
    endpointOverrides,
  };
}

function resolveStorageState(repo: CoreRepository | null): {
  storageMode: 'in-memory-preview' | 'unavailable';
  repositoryAvailable: boolean;
  isSynthetic: boolean;
} {
  if (!repo) {
    return {
      storageMode: 'unavailable',
      repositoryAvailable: false,
      isSynthetic: true,
    };
  }
  return {
    storageMode: 'in-memory-preview',
    repositoryAvailable: true,
    isSynthetic: true,
  };
}

export function buildOsintProviderStatus(
  providerId: OsintProviderId,
  config: OsintPreviewConfig,
  repo: CoreRepository | null,
  checkedAtUtc: string,
): OsintProviderStatusItem {
  const sourceId = `osint:${providerId}:v1`;
  const candidateUrl = config.endpointOverrides[providerId] ?? OSINT_DEFAULT_ENDPOINTS[providerId];
  const urlValidation = validateSafePublicHttpsUrl(candidateUrl, OSINT_ALLOWED_HOSTS[providerId]);
  const storage = resolveStorageState(repo);
  const requiresUa = OSINT_REQUIRES_USER_AGENT[providerId];

  // Express preview has ZERO real outbound adapters or connectivity probes.
  // Even when OSINT_LIVE_ENABLED=true, status MUST fail closed and never claim LIGADO/LIVE.
  let errorCode: string;
  if (!urlValidation.valid) {
    errorCode = 'INVALID_ENDPOINT_URL';
  } else if (!config.liveEnabled) {
    errorCode = 'OSINT_LIVE_DISABLED';
  } else if (requiresUa && !config.userAgentConfigured) {
    errorCode = 'OSINT_USER_AGENT_REQUIRED';
  } else {
    errorCode = 'PREVIEW_NO_LIVE_PROBE';
  }

  const provenance: OsintPreviewProvenance = {
    provider_id: providerId,
    source_id: sourceId,
    storage_mode: storage.storageMode,
    endpoint_url: urlValidation.valid ? urlValidation.normalizedUrl : null,
    endpoint_valid: urlValidation.valid,
    endpoint_hash: urlValidation.valid && urlValidation.normalizedUrl ? hashValue(urlValidation.normalizedUrl) : null,
    checked_at_utc: checkedAtUtc,
    last_probe_at_utc: null,
    live_probe_verified: false,
    is_synthetic: storage.isSynthetic,
  };

  return {
    provider_id: providerId,
    label: OSINT_PROVIDER_LABELS[providerId],
    source_id: sourceId,
    mode: 'disabled',
    health: 'INDISPONIVEL',
    error_code: errorCode,
    is_synthetic: storage.isSynthetic,
    storage_mode: storage.storageMode,
    live_enabled: config.liveEnabled,
    live_probe_verified: false,
    requires_user_agent: requiresUa,
    user_agent_configured: config.userAgentConfigured,
    timeout_ms: config.timeoutMs,
    rate_limit_min_interval_ms: OSINT_RATE_LIMIT_MIN_MS[providerId],
    circuit_breaker_state: null,
    cache_entries: null,
    last_probe_at_utc: null,
    endpoint_url: provenance.endpoint_url,
    endpoint_valid: provenance.endpoint_valid,
    provenance,
  };
}

export interface OsintPreviewRouteDeps {
  store: SecurityStore;
  repo: CoreRepository | null;
  getConfig?: () => OsintPreviewConfig;
  now?: () => string;
}

export function registerOsintPreviewRoutes(
  app: express.Express,
  deps: OsintPreviewRouteDeps,
): void {
  const { store, repo } = deps;
  const getConfig = deps.getConfig ?? (() => parseOsintPreviewConfig(process.env));
  const now = deps.now ?? (() => new Date().toISOString());

  // 1. OSINT preview provider inventory (strictly fail-closed, separated from v1 /api/connectors/status)
  app.get(
    '/api/preview/osint/status',
    requirePermission(store, 'search:execute'),
    (req: AuthedRequest, res) => {
      const config = getConfig();
      const checkedAt = now();
      const storage = resolveStorageState(repo);
      const providers = OSINT_PREVIEW_PROVIDERS.map((id) =>
        buildOsintProviderStatus(id, config, repo, checkedAt),
      );

      store.recordAudit({
        event: 'OSINT_PREVIEW_STATUS_VIEWED',
        actor: req.sinseSession!.identifier,
        outcome: 'ALLOWED',
        ip: getClientIp(req),
        detail: sanitizeAuditText(
          `Estado preview OSINT consultado (${providers.length} provedores, storage: ${storage.storageMode}, liveEnabled: ${config.liveEnabled}).`,
        ),
      });

      res.json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        storageMode: storage.storageMode,
        repositoryAvailable: storage.repositoryAvailable,
        is_synthetic: storage.isSynthetic,
        liveEnabled: config.liveEnabled,
        liveProbeSupported: false,
        checkedAt,
        providers,
      });
    },
  );

  // 2. OSINT preview query (never calls external network, never trusts client mode/health/storageMode/is_synthetic)
  app.post(
    '/api/preview/osint/:providerId/query',
    requirePermission(store, 'search:execute'),
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const rawProviderId = String(req.params.providerId ?? '').trim();

      if (!isOsintProviderId(rawProviderId)) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_OSINT_PROVIDER',
          error: 'Provedor OSINT inválido ou não suportado.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body)
        ? (req.body as Record<string, unknown>)
        : null;
      if (!body) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: 'Corpo do pedido inválido.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      if (containsPiiDeniedKey(body)) {
        store.recordAudit({
          event: 'OSINT_PREVIEW_QUERY_REJECTED',
          actor,
          outcome: 'DENIED',
          ip,
          detail: sanitizeAuditText(`Consulta preview OSINT ${rawProviderId} rejeitada (chave PII).`),
        });
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: 'O pedido contém campos pessoais proibidos neste domínio.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const rawQuery = typeof body.query === 'string' ? body.query.trim() : '';
      if (!rawQuery || rawQuery.length > MAX_QUERY_LEN) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: `Introduza um termo de consulta entre 1 e ${MAX_QUERY_LEN} caracteres.`,
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const rawLimit = body.limit === undefined ? 5 : Number(body.limit);
      if (!Number.isInteger(rawLimit) || rawLimit < MIN_LIMIT || rawLimit > MAX_LIMIT) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: `O limite deve ser um número inteiro entre ${MIN_LIMIT} e ${MAX_LIMIT}.`,
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const rawCorrId =
        typeof body.correlation_id === 'string' && body.correlation_id.trim()
          ? body.correlation_id.trim()
          : crypto.randomUUID();
      if (rawCorrId.length > MAX_CORRELATION_ID_LEN || !SAFE_ID_PATTERN.test(rawCorrId)) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: 'correlation_id inválido (máx. 128 caracteres seguros).',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const config = getConfig();
      const checkedAt = now();
      const statusItem = buildOsintProviderStatus(rawProviderId, config, repo, checkedAt);
      const queryHash = hashValue(`${rawProviderId}:${rawQuery.toUpperCase()}`);

      store.recordAudit({
        event: 'OSINT_PREVIEW_QUERY_BLOCKED',
        actor,
        outcome: 'ALLOWED',
        ip,
        detail: sanitizeAuditText(
          `Consulta preview OSINT ${rawProviderId} contida (corr: ${rawCorrId}, qHash: ${queryHash}, error: ${statusItem.error_code ?? 'NONE'}, storage: ${statusItem.storage_mode}).`,
        ),
      });

      res.json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        provider_id: statusItem.provider_id,
        source_id: statusItem.source_id,
        correlation_id: rawCorrId,
        mode: statusItem.mode,
        health: statusItem.health,
        error_code: statusItem.error_code,
        is_synthetic: statusItem.is_synthetic,
        storageMode: statusItem.storage_mode,
        payload: null,
        query_hash: queryHash,
        limit: rawLimit,
        timeout_ms: statusItem.timeout_ms,
        checkedAt,
        provenance: statusItem.provenance,
      });
    },
  );

  // 3. Triage queue status (strictly honest: empty in-memory preview or 503 when repo unavailable)
  app.get(
    '/api/preview/triage',
    requirePermission(store, 'search:execute'),
    (req: AuthedRequest, res) => {
      const storage = resolveStorageState(repo);
      const checkedAt = now();

      store.recordAudit({
        event: 'TRIAGE_PREVIEW_VIEWED',
        actor: req.sinseSession!.identifier,
        outcome: storage.repositoryAvailable ? 'ALLOWED' : 'DENIED',
        ip: getClientIp(req),
        detail: sanitizeAuditText(
          `Consulta de triagem preview (storage: ${storage.storageMode}, itens: 0).`,
        ),
      });

      if (!storage.repositoryAvailable) {
        res.status(503).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          requestId: crypto.randomUUID(),
          code: 'PERSISTENCE_NOT_CONFIGURED',
          error:
            'Persistência não configurada: defina SINSE_ALLOW_MEMORY_REPO=true (apenas DEV/TEST) ou utilize FastAPI + PostgreSQL homologado.',
          storageMode: 'unavailable',
          repositoryAvailable: false,
          is_synthetic: true,
          error_code: 'PERSISTENCE_NOT_CONFIGURED',
          items: [],
          total: 0,
          actionsEnabled: false,
          actionsDisabledReason:
            'Promoção e descarte indisponíveis: sem repositório autorizado neste ambiente.',
          checkedAt,
        });
        return;
      }

      res.json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        storageMode: storage.storageMode,
        repositoryAvailable: true,
        is_synthetic: true,
        error_code: null,
        items: [],
        total: 0,
        actionsEnabled: false,
        actionsDisabledReason:
          'Promoção e descarte persistentes desactivados neste preview (aguarda migração homologada de triagem e validação ABAC).',
        checkedAt,
      });
    },
  );

  // 4. Triage promote/discard mutations strictly blocked (fail-closed)
  const handleBlockedTriageMutation = (action: 'promote' | 'discard') =>
    (req: AuthedRequest, res: express.Response) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const rawItemId = String(req.params.itemId ?? '').trim();

      if (!rawItemId || rawItemId.length > MAX_ITEM_ID_LEN || !SAFE_ID_PATTERN.test(rawItemId)) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'VALIDATION_ERROR',
          error: 'Identificador de item de triagem inválido.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const storage = resolveStorageState(repo);
      const code = storage.repositoryAvailable
        ? 'TRIAGE_MUTATION_DISABLED'
        : 'PERSISTENCE_NOT_CONFIGURED';

      store.recordAudit({
        event: action === 'promote' ? 'TRIAGE_PROMOTE_BLOCKED' : 'TRIAGE_DISCARD_BLOCKED',
        actor,
        outcome: 'DENIED',
        ip,
        detail: sanitizeAuditText(
          `Acção ${action} bloqueada para item ${rawItemId} (code: ${code}, storage: ${storage.storageMode}).`,
        ),
      });

      res.status(503).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        code,
        error: storage.repositoryAvailable
          ? 'Promoção e descarte persistentes desactivados neste preview (sem tabela de triagem homologada nem validação ABAC).'
          : 'Persistência não configurada para operações de triagem.',
        storageMode: storage.storageMode,
        is_synthetic: true,
        actionsEnabled: false,
      });
    };

  app.post(
    '/api/preview/triage/:itemId/promote',
    requirePermission(store, 'metadata:write'),
    handleBlockedTriageMutation('promote'),
  );

  app.post(
    '/api/preview/triage/:itemId/discard',
    requirePermission(store, 'metadata:write'),
    handleBlockedTriageMutation('discard'),
  );
}
