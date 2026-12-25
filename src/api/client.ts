import type {
  ApiEnvelope,
  AuditEvent,
  CommandItem,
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

export class ApiError extends Error {
  public readonly status: number;
  public readonly retryAfterSeconds?: number;
  public readonly bootstrapRequired?: boolean;

  constructor(message: string, status: number, extra?: { retryAfterSeconds?: number; bootstrapRequired?: boolean }) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.retryAfterSeconds = extra?.retryAfterSeconds;
    this.bootstrapRequired = extra?.bootstrapRequired;
  }
}

function resolveApiBaseUrl(): string {
  const raw = (import.meta.env.VITE_API_URL ?? '').trim();
  if (!raw) return '';
  return raw.replace(/\/+$/, '');
}

const API_BASE_URL = resolveApiBaseUrl();

export function buildApiUrl(path: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return API_BASE_URL ? `${API_BASE_URL}${normalizedPath}` : normalizedPath;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(buildApiUrl(path), {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      'X-Requested-With': 'SINSE-Client',
      ...(init?.headers ?? {}),
    },
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const message = typeof data?.error === 'string' ? data.error : `Erro HTTP ${response.status}`;
    throw new ApiError(message, response.status, {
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

