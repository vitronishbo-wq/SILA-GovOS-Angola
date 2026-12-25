import type {
  ApiEnvelope,
  AuditEvent,
  CommandItem,
  ConnectorDomain,
  ConnectorEnvelope,
  ConnectorMode,
  ConnectorQueryRequest,
  ConnectorStatus,
  ConnectorStatusItem,
  ConnectorStatusResponse,
  CrossLinkQuery,
  IdentifyResponse,
  MetadataPayload,
  MetadataRecord,
  MetadataVersionEntry,
  RoleDefinition,
  SearchResponse,
  SessionResponse,
  SystemStatusData,
  TaskJob,
} from '../types/sinse';
import { CONNECTOR_STATUS_VALUES } from './connectorErrors';

export class ApiError extends Error {
  public readonly status: number;
  public readonly code?: string;
  public readonly retryAfterSeconds?: number;
  public readonly bootstrapRequired?: boolean;
  public readonly isTimeout?: boolean;
  public readonly isNetworkError?: boolean;

  constructor(
    message: string,
    status: number,
    extra?: {
      code?: string;
      retryAfterSeconds?: number;
      bootstrapRequired?: boolean;
      isTimeout?: boolean;
      isNetworkError?: boolean;
    },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = extra?.code;
    this.retryAfterSeconds = extra?.retryAfterSeconds;
    this.bootstrapRequired = extra?.bootstrapRequired;
    this.isTimeout = extra?.isTimeout;
    this.isNetworkError = extra?.isNetworkError;
  }
}

function resolveApiBaseUrl(): string {
  const raw = (import.meta.env?.VITE_API_URL ?? '').trim();
  if (!raw) return '';
  return raw.replace(/\/+$/, '');
}

const API_BASE_URL = resolveApiBaseUrl();

export function buildApiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return API_BASE_URL ? `${API_BASE_URL}${normalizedPath}` : normalizedPath;
}

const CONNECTOR_DOMAINS_SET = new Set<string>([
  'consulta_entidade',
  'registo_fiscal',
  'registo_automovel',
  'fontes_abertas',
]);
const CONNECTOR_MODES_SET = new Set<string>(['simulated', 'live', 'disabled']);
const UTC_ISO_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]00:00)$/;

function isValidUtcIso(value: string): boolean {
  const cleaned = value.trim();
  if (!UTC_ISO_PATTERN.test(cleaned)) return false;
  return Number.isFinite(Date.parse(cleaned));
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function validateConnectorStatusResponse(raw: unknown): ConnectorStatusResponse {
  if (!isPlainRecord(raw) || !Array.isArray(raw.connectors)) {
    throw new ApiError('Resposta de estado dos conectores fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const connectors: ConnectorStatusItem[] = raw.connectors.map((entry) => {
    if (!isPlainRecord(entry)) {
      throw new ApiError('Item de conector inválido.', 502, { code: 'INVALID_ENVELOPE' });
    }
    if (
      typeof entry.domain !== 'string' ||
      !CONNECTOR_DOMAINS_SET.has(entry.domain) ||
      typeof entry.mode !== 'string' ||
      !CONNECTOR_MODES_SET.has(entry.mode) ||
      typeof entry.status !== 'string' ||
      !CONNECTOR_STATUS_VALUES.has(entry.status) ||
      typeof entry.source_id !== 'string' ||
      !entry.source_id.trim() ||
      typeof entry.has_secret_ref !== 'boolean'
    ) {
      throw new ApiError('Campos obrigatórios inválidos no estado do conector.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }
    const item: ConnectorStatusItem = {
      domain: entry.domain as ConnectorDomain,
      mode: entry.mode as ConnectorMode,
      status: entry.status as ConnectorStatus,
      source_id: entry.source_id,
      has_secret_ref: entry.has_secret_ref,
    };
    if (entry.error_code !== undefined) {
      if (entry.error_code === null) {
        item.error_code = null;
      } else if (
        typeof entry.error_code === 'string' &&
        !CONNECTOR_STATUS_VALUES.has(entry.error_code.trim().toUpperCase())
      ) {
        item.error_code = entry.error_code.trim().toUpperCase() || null;
      } else {
        throw new ApiError('Campo error_code inválido no estado do conector.', 502, {
          code: 'INVALID_ENVELOPE',
        });
      }
    }
    return item;
  });
  return { connectors };
}

export function validateConnectorEnvelope(raw: unknown): ConnectorEnvelope {
  if (!isPlainRecord(raw)) {
    throw new ApiError('Envelope de conector inválido.', 502, { code: 'INVALID_ENVELOPE' });
  }
  if (
    typeof raw.status !== 'string' ||
    !CONNECTOR_STATUS_VALUES.has(raw.status) ||
    typeof raw.source_id !== 'string' ||
    !raw.source_id.trim() ||
    typeof raw.contract_version !== 'string' ||
    raw.contract_version.trim() !== 'v1' ||
    typeof raw.fetched_at_utc !== 'string' ||
    !isValidUtcIso(raw.fetched_at_utc) ||
    typeof raw.correlation_id !== 'string' ||
    !raw.correlation_id.trim() ||
    typeof raw.is_synthetic !== 'boolean' ||
    typeof raw.latency_ms !== 'number' ||
    !Number.isFinite(raw.latency_ms) ||
    raw.latency_ms < 0
  ) {
    throw new ApiError('Envelope de conector incompleto ou fora do contrato v1.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  // Enforce strict SIMULADO vs LIVE synthetic provenance consistency
  if (raw.status === 'SIMULADO' && !raw.is_synthetic) {
    throw new ApiError('Envelope SIMULADO sem marcação is_synthetic=true.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (raw.status === 'LIGADO' && raw.is_synthetic) {
    throw new ApiError('Envelope LIGADO marcado indevidamente como sintético.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  const errorCode =
    raw.error_code === null || raw.error_code === undefined
      ? null
      : typeof raw.error_code === 'string' &&
          !CONNECTOR_STATUS_VALUES.has(raw.error_code.trim().toUpperCase())
        ? raw.error_code.trim().toUpperCase() || null
        : (() => {
            throw new ApiError('Campo error_code inválido no envelope.', 502, {
              code: 'INVALID_ENVELOPE',
            });
          })();

  let payload: ConnectorEnvelope['payload'] = null;
  if (raw.payload !== null && raw.payload !== undefined) {
    if (isPlainRecord(raw.payload)) {
      payload = raw.payload;
    } else if (Array.isArray(raw.payload) && raw.payload.every(isPlainRecord)) {
      payload = raw.payload;
    } else {
      throw new ApiError('Campo payload inválido no envelope.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }
  }

  return {
    status: raw.status as ConnectorStatus,
    source_id: raw.source_id,
    contract_version: raw.contract_version,
    fetched_at_utc: raw.fetched_at_utc,
    correlation_id: raw.correlation_id,
    is_synthetic: raw.is_synthetic,
    payload,
    error_code: errorCode,
    latency_ms: raw.latency_ms,
  };
}

async function requestJson<T>(
  path: string,
  init?: RequestInit & { timeoutMs?: number },
): Promise<T> {
  const { timeoutMs, ...fetchInit } = init ?? {};
  const controller = timeoutMs && timeoutMs > 0 ? new AbortController() : null;
  const timeoutId =
    controller && timeoutMs
      ? globalThis.setTimeout(() => controller.abort(), timeoutMs)
      : undefined;

  let response: Response;
  try {
    response = await fetch(buildApiUrl(path), {
      credentials: 'include',
      ...fetchInit,
      signal: controller?.signal ?? fetchInit.signal,
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'SINSE-Client',
        ...(fetchInit.headers ?? {}),
      },
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError('Tempo limite excedido ao contactar a API.', 408, {
        code: 'TIMEOUT',
        isTimeout: true,
      });
    }
    throw new ApiError('Falha de rede ao contactar a API.', 0, {
      code: 'NETWORK_ERROR',
      isNetworkError: true,
    });
  } finally {
    if (timeoutId !== undefined) {
      globalThis.clearTimeout(timeoutId);
    }
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const message =
      typeof data?.error === 'string'
        ? data.error
        : typeof data?.detail === 'string'
          ? data.detail
          : Array.isArray(data?.detail)
            ? data.detail
                .map((item: unknown) =>
                  isPlainRecord(item) && typeof item.msg === 'string' ? item.msg : null,
                )
                .filter((msg): msg is string => Boolean(msg))
                .join('; ') || `Erro de validação HTTP ${response.status}`
            : `Erro HTTP ${response.status}`;
    throw new ApiError(message, response.status, {
      code: typeof data?.code === 'string' ? data.code : undefined,
      retryAfterSeconds: typeof data?.retryAfterSeconds === 'number' ? data.retryAfterSeconds : undefined,
      bootstrapRequired: Boolean(data?.bootstrapRequired),
    });
  }

  return data as T;
}

export const apiClient = {
  getSession: () => requestJson<SessionResponse>('/api/auth/session'),

  identify: (identifier: string) =>
    requestJson<IdentifyResponse>('/api/auth/identify', {
      method: 'POST',
      body: JSON.stringify({ identifier }),
    }),

  bootstrapAdmin: (identifier: string, password: string, bootstrapToken?: string) =>
    requestJson<SessionResponse>('/api/auth/bootstrap', {
      method: 'POST',
      headers: bootstrapToken ? { 'X-Bootstrap-Token': bootstrapToken } : undefined,
      body: JSON.stringify({ identifier, password }),
    }),

  login: (identifier: string, password: string) =>
    requestJson<SessionResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier, password }),
    }),

  logout: () =>
    requestJson<{ authenticated: boolean }>('/api/auth/logout', {
      method: 'POST',
    }),

  getSystemStatus: () => requestJson<SystemStatusData>('/api/system/status'),

  getCommands: () => requestJson<{ commands: CommandItem[] }>('/api/commands'),

  search: (query: string, scope: string) => {
    const params = new URLSearchParams({ q: query, scope });
    return requestJson<SearchResponse>(`/api/search?${params.toString()}`);
  },

  getAuditEvents: (limit = 100) => {
    const params = new URLSearchParams({ limit: String(limit) });
    return requestJson<{ events: AuditEvent[]; total: number }>(`/api/audit?${params.toString()}`);
  },

  getRoles: () => requestJson<{ roles: RoleDefinition[] }>('/api/access/roles'),

  getCoreContract: () => requestJson<Record<string, unknown>>('/api/contracts/core.v1'),

  listMetadata: (entityType?: string, includeArchived = false) => {
    const params = new URLSearchParams();
    if (entityType) params.set('entityType', entityType);
    if (includeArchived) params.set('includeArchived', 'true');
    const qs = params.toString();
    return requestJson<ApiEnvelope<MetadataRecord[]>>(`/api/metadata${qs ? `?${qs}` : ''}`);
  },

  createMetadata: (payload: MetadataPayload) =>
    requestJson<ApiEnvelope<MetadataRecord>>('/api/metadata', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateMetadata: (id: string, payload: Partial<MetadataPayload>) =>
    requestJson<ApiEnvelope<MetadataRecord>>(`/api/metadata/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),

  archiveMetadata: (id: string) =>
    requestJson<ApiEnvelope<MetadataRecord>>(`/api/metadata/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getMetadataHistory: (id: string) =>
    requestJson<ApiEnvelope<MetadataVersionEntry[]>>(`/api/metadata/${encodeURIComponent(id)}/history`),

  executeCrossLink: (query: CrossLinkQuery) =>
    requestJson<ApiEnvelope<TaskJob>>('/api/cross-link/query', {
      method: 'POST',
      body: JSON.stringify(query),
    }),

  correlateMetadata: (criteria: CorrelationCriteria) =>
    requestJson<ApiEnvelope<CorrelationResponse>>('/api/metadata/correlate', {
      method: 'POST',
      body: JSON.stringify(criteria),
    }),

  listJobs: (limit = 50) =>
    requestJson<ApiEnvelope<TaskJob[]>>(`/api/jobs?limit=${encodeURIComponent(String(limit))}`),

  getJob: (id: string) =>
    requestJson<ApiEnvelope<TaskJob>>(`/api/jobs/${encodeURIComponent(id)}`),

  cancelJob: (id: string) =>
    requestJson<ApiEnvelope<TaskJob>>(`/api/jobs/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
    }),

  getConnectorsStatus: async (timeoutMs = 8000): Promise<ConnectorStatusResponse> => {
    const raw = await requestJson<unknown>('/api/connectors/status', { timeoutMs });
    return validateConnectorStatusResponse(raw);
  },

  queryConnector: async (
    domain: ConnectorDomain,
    payload: ConnectorQueryRequest,
    timeoutMs = 10000,
  ): Promise<ConnectorEnvelope> => {
    const raw = await requestJson<unknown>(
      `/api/connectors/${encodeURIComponent(domain)}/query`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    );
    return validateConnectorEnvelope(raw);
  },
};

export interface CorrelationCriteria {
  keys?: string[];
  entityType?: 'processo' | 'infraestrutura' | 'documento' | 'evento' | null;
  entityRef?: string | null;
  windowStart?: string | null;
  windowEnd?: string | null;
  ruleVersion: 'correlate.v1';
  maxResults?: number;
}

export interface CorrelationMatchEntry {
  rule_id: string;
  rule_version: string;
  source_ids: string[];
  provenance: string[];
  reason: string;
  score: number;
}

export interface CorrelationResponse {
  rule_version: string;
  evaluated_records: number;
  total_matches: number;
  truncated: boolean;
  matches: CorrelationMatchEntry[];
}

