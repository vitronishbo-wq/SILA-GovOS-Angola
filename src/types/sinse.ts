export type Permission =
  | 'shell:access'
  | 'search:execute'
  | 'documents:read'
  | 'media:ingest'
  | 'audit:read'
  | 'audit:read:global'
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
  dossiersStorageEnabled?: boolean;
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
  entityType?: string;
  sourceRef?: string;
  isSynthetic?: boolean;
  sourceBadge?: string | null;
}

export type DocumentResourceOrigin = 'metadata-persisted' | 'demo-synthetic' | 'unavailable';

export interface SearchResponse {
  query: string;
  scope: string;
  items: SearchResultItem[];
  total: number;
  hasMore?: boolean;
  nextCursor?: string | null;
  limit?: number;
  engine?: string;
  sourceConnected: boolean;
  isSynthetic?: boolean;
  sourceBadge?: string | null;
  origin?: DocumentResourceOrigin;
  objectStorageStatus?: string;
  message: string;
  executedAt: string;
}

export interface DocumentRecord {
  id: string;
  title: string;
  scope: 'documents' | 'events';
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  updatedAt: string;
  tags: string[];
  excerpt: string;
  content: string;
  isSynthetic: boolean;
  sourceBadge: string | null;
  classification: string;
}

export interface DocumentListResponse {
  items: DocumentRecord[];
  total: number;
  sourceConnected: boolean;
  isSynthetic: boolean;
  sourceBadge: string | null;
  origin?: DocumentResourceOrigin;
  objectStorageStatus?: string;
}

export interface DocumentDetailResponse {
  document: DocumentRecord;
  sourceConnected: boolean;
  isSynthetic: boolean;
  origin: Exclude<DocumentResourceOrigin, 'unavailable'>;
  objectStorageStatus: string;
}

export type WindowType =
  | 'search'
  | 'document'
  | 'audit'
  | 'access'
  | 'status'
  | 'connectors'
  | 'workspace'
  | 'geo'
  | 'watchlists';

export interface CorrelationHandoffMatch {
  rule_id: string;
  rule_version: string;
  source_ids: string[];
  provenance: string[];
  reason: string;
  score: number;
}

export interface CorrelationHandoffContext {
  ruleVersion: string;
  keys: string[];
  entityType: 'processo' | 'infraestrutura' | 'documento' | 'evento' | '';
  entityRef: string;
  evaluatedRecords: number;
  totalMatches: number;
  matches: CorrelationHandoffMatch[];
  sourceIds: string[];
  provenance: string[];
  persisted: false;
  handoffAtUtc: string;
}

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
    initialTab?: 'session' | 'tear-line';
    initialSearchTab?: 'search' | 'metadata' | 'crosslink';
    initialCorrelationKeys?: string[];
    initialEntityType?: 'processo' | 'infraestrutura' | 'documento' | 'evento' | '';
    initialEntityRef?: string;
    initialDossierId?: string;
    correlationContext?: CorrelationHandoffContext;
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

export type TaskJobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'partial'
  | 'unavailable';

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

export type OsintProviderId =
  | 'osm_nominatim'
  | 'rdap_network'
  | 'gdelt_events'
  | 'gleif_entities';

export type OsintProviderMode = 'disabled' | 'simulated' | 'live';

export type OsintProviderHealth = 'INDISPONIVEL' | 'OK' | 'ERRO' | 'LIGADO';

export type OsintPreviewStorageMode = 'in-memory-preview' | 'unavailable';

export interface OsintPreviewProvenance {
  provider_id: OsintProviderId;
  source_id: string;
  storage_mode: OsintPreviewStorageMode;
  endpoint_url: string | null;
  endpoint_valid: boolean;
  endpoint_hash: string | null;
  checked_at_utc: string;
  last_probe_at_utc: string | null;
  live_probe_verified: boolean;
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
  storage_mode: OsintPreviewStorageMode;
  live_enabled: boolean;
  live_probe_verified: boolean;
  requires_user_agent: boolean;
  user_agent_configured: boolean;
  timeout_ms: number;
  rate_limit_min_interval_ms: number;
  circuit_breaker_state: string | null;
  cache_entries: number | null;
  last_probe_at_utc: string | null;
  endpoint_url: string | null;
  endpoint_valid: boolean;
  provenance: OsintPreviewProvenance;
}

export interface OsintPreviewStatusResponse {
  contractVersion: string;
  requestId: string;
  storageMode: OsintPreviewStorageMode;
  repositoryAvailable: boolean;
  is_synthetic: boolean;
  liveEnabled: boolean;
  liveProbeSupported: boolean;
  checkedAt: string;
  providers: OsintProviderStatusItem[];
}

export interface OsintPreviewQueryRequest {
  query: string;
  limit?: number;
  correlation_id?: string;
}

export interface OsintPreviewQueryResponse {
  contractVersion: string;
  requestId: string;
  provider_id: OsintProviderId;
  source_id: string;
  correlation_id: string;
  mode: OsintProviderMode;
  health: OsintProviderHealth;
  error_code: string | null;
  is_synthetic: boolean;
  storageMode: OsintPreviewStorageMode;
  payload: Record<string, unknown> | Array<Record<string, unknown>> | null;
  query_hash: string;
  limit: number;
  timeout_ms: number;
  checkedAt: string;
  provenance: OsintPreviewProvenance;
}

export interface OsintPreviewTriageResponse {
  contractVersion: string;
  requestId: string;
  storageMode: OsintPreviewStorageMode;
  repositoryAvailable: boolean;
  is_synthetic: boolean;
  error_code: string | null;
  items: Array<Record<string, unknown>>;
  total: number;
  actionsEnabled: boolean;
  actionsDisabledReason: string;
  checkedAt: string;
}

export type DossierEvidenceBucket =
  | 'FACT_CONFIRMED'
  | 'METADATA'
  | 'UNVERIFIED_CONTENT'
  | 'SOURCE_UNAVAILABLE';

export type DossierValidationState = 'VERIFIED' | 'UNVERIFIED' | 'UNAVAILABLE' | 'DISPUTED';

export interface DossierArtifactItem {
  artifact_id: string;
  source: string;
  type: string;
  bucket: DossierEvidenceBucket;
  classification_level: string;
  provenance_date: string | null;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  summary: string;
}

export interface DossierGraphNodeItem {
  node_id: string;
  label: string;
  node_type: string;
  source: string;
  classification_level: string;
  provenance_date: string | null;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  artifact_ids: string[];
}

export interface DossierGraphEdgeItem {
  edge_id: string;
  source_node_id: string;
  target_node_id: string;
  relation_type: string;
  explicit_basis: string;
  evidence_artifact_id: string;
  source: string;
  classification_level: string;
  validation_state: DossierValidationState;
  is_synthetic: boolean;
}

export interface DossierTimelineEventItem {
  event_id: string;
  node_id: string | null;
  artifact_id: string;
  occurred_at_utc: string | null;
  label: string;
  source: string;
  bucket: DossierEvidenceBucket;
  classification_level: string;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
}

export interface DossierWorkspaceRecord {
  dossier_id: string;
  title: string;
  classification_level: string;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  clearance_ceiling: string;
  clearance_locked_reason: string | null;
  withheld_classified_items: number;
  buckets: Record<DossierEvidenceBucket, DossierArtifactItem[]>;
  artifacts: DossierArtifactItem[];
  graph: {
    nodes: DossierGraphNodeItem[];
    edges: DossierGraphEdgeItem[];
  };
  timeline: DossierTimelineEventItem[];
}

export interface DossierPreviewListResponse {
  contractVersion: string;
  requestId: string;
  storageMode: OsintPreviewStorageMode;
  repositoryAvailable: boolean;
  is_synthetic: boolean;
  error_code: string | null;
  clearanceCeiling: string;
  clearanceLockedReason: string | null;
  actionsEnabled: boolean;
  actionsDisabledReason: string;
  items: DossierWorkspaceRecord[];
  total: number;
  checkedAt: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  legalDesignation: string;
  apiContractVersion: string;
  timestamp: string;
}

export interface FastApiOsintStatusResponse {
  providers: Array<Record<string, unknown>>;
  live_enabled: boolean;
}

export interface FastApiTriageResponse {
  code?: string;
  error?: string;
  mode?: string;
  health?: string;
  error_code?: string | null;
  storage_mode?: string;
  repository_available?: boolean;
  is_synthetic?: boolean;
  items: Array<Record<string, unknown>>;
  total: number;
  limit?: number;
  offset?: number;
  actionsEnabled: boolean;
  actionsDisabledReason: string;
  provenance?: Record<string, unknown>;
}

export interface FastApiDossierSummary {
  dossier_id: string;
  title: string;
  classification_rank: number;
  classification_level: string;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  created_by_user_id: string;
  created_at_utc: string | null;
  updated_at_utc: string | null;
  archived_at_utc: string | null;
}

export interface FastApiDossierListResponse {
  contractVersion: string;
  requestId: string;
  storageMode: 'postgresql' | 'unavailable';
  repositoryAvailable: boolean;
  is_synthetic: boolean;
  clearanceCeiling: string;
  clearanceLockedReason: string | null;
  actionsEnabled: boolean;
  actionsDisabledReason: string;
  items: FastApiDossierSummary[];
  total: number;
  limit: number;
  offset: number;
  checkedAt: string;
}

export interface FailClosed503Response {
  contractVersion?: string;
  requestId?: string;
  code: string;
  error: string;
  storageMode?: string;
  storage_mode?: string;
  is_synthetic?: boolean;
  actionsEnabled: boolean;
}

export type MediaKind = 'PDF' | 'IMAGE' | 'VIDEO' | 'audio';
export type MediaImageFormat = 'JPEG' | 'PNG' | 'WEBP' | 'TIFF';
export type MediaAudioFormat = 'WAV' | 'MP3' | 'OGG' | 'FLAC' | 'M4A';
export type MediaVideoFormat = 'MP4' | 'WEBM' | 'MKV' | 'MOV';
export type MediaAssetOrigin = 'ORIGINAL' | 'SYNTHETIC';
export type MediaStorageStatus = 'PERSISTED' | 'EPHEMERAL' | 'FAILED';
export type MediaExtractorMode = 'REAL' | 'DEMO' | 'NONE';
export type MediaExtractionStatus =
  | 'COMPLETED'
  | 'PARTIAL'
  | 'UNAVAILABLE'
  | 'NOT_CONFIGURED'
  | 'FAILED';

export interface MediaImageMetadata {
  format: MediaImageFormat;
  mimeType: string;
  width: number;
  height: number;
  colorMode: string | null;
  pageCount: number;
  exif: Record<string, string | number | boolean | null>;
}

export interface MediaAudioMetadata {
  format: MediaAudioFormat;
  mimeType: string;
  durationSeconds: number | null;
  sampleRateHz: number | null;
  channels: number | null;
  codec: string | null;
  bitrateKbps: number | null;
}

export interface MediaVideoMetadata {
  format: MediaVideoFormat;
  mimeType: string;
  durationSeconds: number | null;
  width: number | null;
  height: number | null;
  frameRate: number | null;
  videoCodec: string | null;
  audioCodec: string | null;
  streamCount: number | null;
}

export interface MediaTranscriptionSegment {
  startSeconds: number | null;
  endSeconds: number | null;
  speakerLabel: string | null;
  text: string;
  confidence: number | null;
}

export interface MediaExtractedPage {
  pageNumber: number;
  text: string;
  charCount: number;
  hasText: boolean;
}

export interface MediaProvenance {
  sourceAssetId: string;
  sha256: string;
  extractorName: string;
  extractorVersion: string;
  processedAt: string | null;
  byteSize: number;
  mimeVerified: string | null;
  notes: string | null;
}

export type PromotionGateId =
  | 'clearance_match'
  | 'integrity_verified'
  | 'storage_persisted'
  | 'four_eyes_attestation';

export interface PromotionGateResult {
  id: PromotionGateId;
  label: string;
  ok: boolean;
  code: string | null;
  detail: string;
}

export interface PromotionReadiness {
  promotionAllowed: false;
  primaryBlocker: string;
  httpStatus: 400 | 403 | 409;
  gates: PromotionGateResult[];
}

export interface MediaAssetRecord {
  assetId: string;
  filename: string;
  mediaKind?: MediaKind;
  assetOrigin: MediaAssetOrigin;
  storageStatus: MediaStorageStatus;
  storageBackend: string;
  storageBadge: string;
  isEphemeral: boolean;
  isSynthetic: boolean;
  objectKey: string | null;
  sha256: string;
  byteSize: number;
  mimeVerified: string | null;
  classificationRank: number;
  receivedAt: string;
  createdBy: string;
  extractorMode: MediaExtractorMode;
  extractionStatus: MediaExtractionStatus;
  ocrStatus?: MediaExtractionStatus | null;
  transcriptionStatus?: MediaExtractionStatus | null;
  extractorName: string;
  extractorVersion: string;
  pageCount: number;
  extractedCharCount: number;
  errorCode: string | null;
  errorDetail: string | null;
  imageMetadata?: MediaImageMetadata | null;
  audioMetadata?: MediaAudioMetadata | null;
  videoMetadata?: MediaVideoMetadata | null;
  segments?: MediaTranscriptionSegment[];
  pages: MediaExtractedPage[];
  assetBadges: string[];
  extractionBadges: string[];
  badges: string[];
  eligibleForOperationalSearch: boolean;
  promotionAllowed: boolean;
  promotionBlockedReason: string | null;
  promotionReadiness?: PromotionReadiness;
  jobId: string | null;
  jobStatus: string | null;
  jobError: string | null;
  finishedAt: string | null;
  deduplicated: boolean;
  provenance: MediaProvenance;
}

export interface MediaIngestPayload {
  filename: string;
  contentBase64: string;
  assetOrigin?: MediaAssetOrigin;
  classificationRank?: number;
}

export interface GeoCatalogProvinceSummary {
  id: string;
  code: string;
  officialCode: string | null;
  name: string;
  legacyName: string;
  capital: string;
  region: string;
  diplomaRef: string;
  status: string;
  municipalityCount: number;
  communeCount: number;
}

export interface GeoCatalogMunicipalitySummary {
  id: string;
  provinceId: string;
  officialCode: string | null;
  name: string;
  isProvincialSeat: boolean;
  diplomaRef: string;
  status: string;
  communeCount: number;
}

export interface GeoCatalogCommuneSummary {
  id: string;
  municipalityId: string;
  provinceId: string;
  officialCode: string | null;
  name: string;
  diplomaRef: string;
  status: string;
}

export interface GeoCatalogResponse {
  contractVersion: string;
  requestId: string;
  data: {
    seedOrigin: string;
    datasetVersion: string;
    srid: string;
    geometryStatus: string;
    sourceStatus: string;
    authoritativeJurisdictionAllowed: boolean;
    jurisdictionAvailable: boolean;
    jurisdictionStatus: 'BLOCKED';
    postgisStatus: 'UNAVAILABLE_NOT_PROMOTED';
    counts: {
      provinces: number;
      municipalities: number;
      communes: number;
    };
    knownLimitations: string[];
    provinces: GeoCatalogProvinceSummary[];
    selectedProvince?: {
      province: GeoCatalogProvinceSummary;
      municipalities: GeoCatalogMunicipalitySummary[];
      communes: GeoCatalogCommuneSummary[];
    };
  };
}

export type WatchlistStatus = 'ACTIVO' | 'PAUSADO' | 'BLOQUEADO' | 'ERRO';
export type AlertStatus = 'PROCESSAMENTO' | 'ENTREGUE' | 'BLOQUEADO' | 'ERRO';
export type WatchlistSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type WatchlistEntityType = '' | 'processo' | 'infraestrutura' | 'documento' | 'evento';
export type WatchlistScope = 'all' | 'documents' | 'events' | 'metadata';

export interface WatchlistRecord {
  id: string;
  name: string;
  keywords: string[];
  entityType: WatchlistEntityType;
  scope: WatchlistScope;
  severity: WatchlistSeverity;
  intervalSeconds: number;
  status: WatchlistStatus;
  statusReason: string | null;
  version: number;
  clientRequestId: string | null;
  classificationRank: number;
  classificationLevel: string;
  isSynthetic: boolean;
  storageMode: 'in-memory-preview' | 'postgresql';
  matchCount: number;
  lastEvaluatedAt: string | null;
  createdBy: string;
  createdAt: string;
  updatedBy: string;
  updatedAt: string;
}

export interface WatchlistVersionEntry {
  version: number;
  changeType: 'created' | 'updated' | 'toggled' | 'blocked' | 'recovered';
  changedBy: string;
  changedAt: string;
  snapshot: WatchlistRecord;
}

export interface WatchlistAlertRecord {
  id: string;
  seq: number;
  dedupeKey: string;
  watchlistId: string;
  watchlistName: string;
  severity: WatchlistSeverity;
  status: AlertStatus;
  statusReason: string | null;
  sourceRecordId: string;
  sourceRecordKey: string;
  sourceRecordVersion: number;
  matchedTerms: string[];
  summary: string;
  classificationRank: number;
  classificationLevel: string;
  isSynthetic: boolean;
  storageMode: 'in-memory-preview' | 'postgresql';
  createdAt: string;
  deliveredAt: string | null;
  deliveryCount: number;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
  ackNote: string | null;
}

export interface WatchlistDetailRecord extends WatchlistRecord {
  recentAlerts: WatchlistAlertRecord[];
  versionHistory: WatchlistVersionEntry[];
}

export interface WatchlistCreatePayload {
  name: string;
  keywords: string[];
  entityType?: WatchlistEntityType;
  scope?: WatchlistScope;
  severity?: WatchlistSeverity;
  intervalSeconds?: number;
  clientRequestId?: string;
  classificationRank?: number;
  classificationLevel?: string;
}

export interface WatchlistUpdatePayload {
  name?: string;
  keywords?: string[];
  entityType?: WatchlistEntityType;
  scope?: WatchlistScope;
  severity?: WatchlistSeverity;
  intervalSeconds?: number;
  classificationRank?: number;
  classificationLevel?: string;
}

export interface WatchlistListMeta {
  total: number;
  limit: number;
  offset: number;
  storageMode: string;
  isSynthetic: boolean;
  clearanceCeiling: string;
  clearanceLockedReason: string | null;
  deliveryMode: string;
  serverTime: string;
}

export interface WatchlistAlertFeedMeta {
  nextCursor: number;
  highWaterSeq: number;
  hasMore: boolean;
  total: number;
  storageMode: string;
  isSynthetic: boolean;
  clearanceCeiling: string;
  clearanceLockedReason: string | null;
  deliveryMode: string;
  serverTime: string;
}

export interface WatchlistEvaluationResult {
  watchlist: WatchlistRecord;
  createdAlerts: WatchlistAlertRecord[];
  deduplicatedCount: number;
  evaluatedRecords: number;
}
