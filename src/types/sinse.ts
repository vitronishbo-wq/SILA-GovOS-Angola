export type Permission =
  | 'shell:access'
  | 'search:execute'
  | 'documents:read'
  | 'audit:read'
  | 'access:read'
  | 'system:read'
  | 'metadata:read'
  | 'metadata:write'
  | 'crosslink:execute'
  | 'jobs:read'
  | 'jobs:cancel';

export type RoleId = 'administrator' | 'analyst' | 'auditor';

export interface AuthUser {
  id: string;
  identifier: string;
  role: RoleId;
  roleLabel: string;
  permissions: Permission[];
}

export interface SessionMeta {
  id: string;
  createdAt: string;
  expiresAt: string;
}

export interface SessionResponse {
  authenticated: boolean;
  bootstrapRequired: boolean;
  user?: AuthUser;
  session?: SessionMeta;
}

export interface RoleDefinition {
  id: RoleId;
  label: string;
  permissions: Permission[];
}

export interface IdentifyResponse {
  accepted: boolean;
  identifier: string;
  bootstrapRequired: boolean;
}

export interface CommandItem {
  id: string;
  label: string;
  category: 'Navegação' | 'Operações' | 'Segurança' | 'Sistema';
  shortcut?: string;
  requiredPermission: Permission;
  windowType: WindowType;
  available: boolean;
  description: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  event: string;
  actor: string;
  outcome: 'ALLOWED' | 'DENIED' | 'INFO';
  ip: string;
  detail: string;
}

export interface SystemStatusData {
  status: string;
  service: string;
  legalDesignation: string;
  legalReference: string;
  runtime: string;
  apiContractVersion: string;
  persistenceTarget: string;
  activePersistence: string;
  identityMode: string;
  futureIdentityProvider: string;
  uptimeSeconds: number;
  serverTime: string;
  authenticated: boolean;
  bootstrapRequired: boolean;
  activeSessions?: number;
  registeredAccounts?: number;
}

export interface SearchResultItem {
  id: string;
  title: string;
  scope: string;
  updatedAt: string;
  excerpt: string;
}

export interface SearchResponse {
  query: string;
  scope: string;
  items: SearchResultItem[];
  total: number;
  sourceConnected: boolean;
  message: string;
  executedAt: string;
}

export type WindowType = 'search' | 'document' | 'audit' | 'access' | 'status';

export interface OperationalWindow {
  id: string;
  type: WindowType;
  title: string;
  x: number;
  y: number;
  width: number;
  height: number;
  zIndex: number;
  minimized: boolean;
  maximized: boolean;
  payload?: {
    initialQuery?: string;
    documentName?: string;
    documentContent?: string;
    documentMetadata?: Record<string, string>;
  };
}

export interface ApiEnvelope<T> {
  contractVersion: string;
  requestId: string;
  data: T;
  meta?: Record<string, unknown>;
}

export interface MetadataRecord {
  id: string;
  recordKey: string;
  version: number;
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  windowStart: string | null;
  windowEnd: string | null;
  tags: string[];
  attributes: Record<string, string | number | boolean | null>;
  archived: boolean;
  createdBy: string;
  createdAt: string;
  updatedBy: string;
  updatedAt: string;
}

export interface MetadataVersionEntry {
  id: string;
  recordId: string;
  version: number;
  changeType: 'created' | 'updated' | 'archived';
  snapshot: MetadataRecord;
  changedBy: string;
  changedAt: string;
}

export interface MetadataPayload {
  recordKey: string;
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  windowStart?: string | null;
  windowEnd?: string | null;
  tags?: string[];
  attributes?: Record<string, string | number | boolean | null>;
}

export interface CrossLinkQuery {
  keys?: string[];
  entityType?: string | null;
  entityRef?: string | null;
  windowStart?: string | null;
  windowEnd?: string | null;
  ruleVersion: string;
  minScore?: number;
}

export interface CrossLinkMatch {
  sourceId: string;
  targetId: string;
  sourceKey: string;
  targetKey: string;
  score: number;
  ruleVersion: string;
  reasons: string[];
}

export interface CrossLinkResult {
  ruleVersion: string;
  evaluatedRecords: number;
  matchCount: number;
  matches: CrossLinkMatch[];
}

export type TaskJobStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface TaskJob {
  id: string;
  type: string;
  status: TaskJobStatus;
  progress: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  result: CrossLinkResult | null;
}

export type ConnectorDomain =
  | 'consulta_entidade'
  | 'registo_fiscal'
  | 'registo_automovel'
  | 'fontes_abertas';

export type ConnectorMode = 'simulated' | 'live' | 'disabled';

export type ConnectorStatus = 'SIMULADO' | 'LIGADO' | 'INDISPONIVEL' | 'ERRO';

export interface ConnectorStatusItem {
  domain: ConnectorDomain;
  mode: ConnectorMode;
  status: ConnectorStatus;
  source_id: string;
  has_secret_ref: boolean;
  error_code?: string | null;
}

export interface ConnectorStatusResponse {
  connectors: ConnectorStatusItem[];
}

export interface ConnectorEnvelope {
  status: ConnectorStatus;
  source_id: string;
  contract_version: string;
  fetched_at_utc: string;
  correlation_id: string;
  is_synthetic: boolean;
  payload: Record<string, unknown> | Array<Record<string, unknown>> | null;
  error_code: string | null;
  latency_ms: number;
}

export interface ConnectorQueryRequest {
  query: string;
  limit?: number;
  correlation_id?: string;
}

