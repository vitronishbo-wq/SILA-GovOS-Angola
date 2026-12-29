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
  DocumentDetailResponse,
  DocumentListResponse,
  DocumentRecord,
  DossierPreviewListResponse,
  DossierWorkspaceRecord,
  FailClosed503Response,
  FastApiDossierListResponse,
  FastApiDossierSummary,
  FastApiOsintStatusResponse,
  FastApiTriageResponse,
  HealthResponse,
  IdentifyResponse,
  MediaAssetRecord,
  MediaIngestPayload,
  MetadataPayload,
  MetadataRecord,
  MetadataVersionEntry,
  OsintPreviewProvenance,
  OsintPreviewQueryRequest,
  OsintPreviewQueryResponse,
  OsintPreviewStatusResponse,
  OsintPreviewStorageMode,
  OsintPreviewTriageResponse,
  OsintProviderHealth,
  OsintProviderId,
  OsintProviderMode,
  OsintProviderStatusItem,
  RoleDefinition,
  SearchResponse,
  SessionResponse,
  SystemStatusData,
  TaskJob,
  WatchlistAlertFeedMeta,
  WatchlistAlertRecord,
  WatchlistCreatePayload,
  WatchlistDetailRecord,
  WatchlistEvaluationResult,
  WatchlistListMeta,
  WatchlistRecord,
  WatchlistStatus,
  WatchlistUpdatePayload,
  AlertStatus,
} from '../types/sinse';
import { CONNECTOR_STATUS_VALUES } from './connectorErrors';
import { buildApiUrl, getCachedBackendRuntime, type BackendRuntime } from './runtime';

export { buildApiUrl };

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

const DOCUMENT_DETAIL_ORIGINS_SET = new Set<string>(['metadata-persisted', 'demo-synthetic']);

export function validateDocumentDetailResponse(raw: unknown): DocumentDetailResponse {
  if (!isPlainRecord(raw) || !isPlainRecord(raw.document)) {
    throw new ApiError('Resposta documental fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const doc = raw.document;
  if (
    typeof doc.id !== 'string' ||
    !doc.id.trim() ||
    typeof doc.title !== 'string' ||
    typeof doc.content !== 'string' ||
    typeof doc.isSynthetic !== 'boolean'
  ) {
    throw new ApiError('Documento recebido fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (
    typeof raw.sourceConnected !== 'boolean' ||
    typeof raw.isSynthetic !== 'boolean' ||
    typeof raw.origin !== 'string' ||
    !DOCUMENT_DETAIL_ORIGINS_SET.has(raw.origin) ||
    typeof raw.objectStorageStatus !== 'string' ||
    !raw.objectStorageStatus.trim()
  ) {
    throw new ApiError('Metadados de proveniência ausentes ou inválidos no documento.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  // Fail-closed consistency checks: reject contradictory provenance envelopes
  if (
    raw.sourceConnected && raw.isSynthetic ||
    raw.origin === 'metadata-persisted' && (raw.isSynthetic || !raw.sourceConnected) ||
    raw.origin === 'demo-synthetic' && (!raw.isSynthetic || raw.sourceConnected) ||
    doc.isSynthetic !== raw.isSynthetic
  ) {
    throw new ApiError('Metadados de proveniência contraditórios na resposta documental.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  return {
    document: doc as unknown as DocumentRecord,
    sourceConnected: raw.sourceConnected,
    isSynthetic: raw.isSynthetic,
    origin: raw.origin as 'metadata-persisted' | 'demo-synthetic',
    objectStorageStatus: raw.objectStorageStatus.trim(),
  };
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
    // Fail-closed: reject contradictory mode/status pairs matching backend/app/connectors/service.py
    if (
      (entry.mode === 'disabled' && (entry.status === 'LIGADO' || entry.status === 'SIMULADO')) ||
      (entry.mode === 'simulated' && entry.status === 'LIGADO') ||
      (entry.mode === 'live' && entry.status === 'SIMULADO')
    ) {
      throw new ApiError('Combinação mode/status inválida no estado do conector.', 502, {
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

const OSINT_PROVIDERS_SET = new Set<string>([
  'osm_nominatim',
  'rdap_network',
  'gdelt_events',
  'gleif_entities',
]);
const OSINT_MODES_SET = new Set<string>(['disabled', 'simulated', 'live']);
const OSINT_HEALTH_SET = new Set<string>(['INDISPONIVEL', 'OK', 'ERRO', 'LIGADO']);
const OSINT_STORAGE_MODES_SET = new Set<string>(['in-memory-preview', 'unavailable']);

function validateOsintErrorCode(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string') {
    throw new ApiError('Campo error_code inválido no preview OSINT.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const normalized = value.trim().toUpperCase();
  if (!normalized || OSINT_HEALTH_SET.has(normalized)) {
    throw new ApiError('Campo error_code não pode reutilizar literais de saúde.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  return normalized;
}

function validateOsintProvenance(raw: unknown): OsintPreviewProvenance {
  if (!isPlainRecord(raw)) {
    throw new ApiError('Proveniência OSINT inválida.', 502, { code: 'INVALID_ENVELOPE' });
  }
  if (
    typeof raw.provider_id !== 'string' ||
    !OSINT_PROVIDERS_SET.has(raw.provider_id) ||
    typeof raw.source_id !== 'string' ||
    !raw.source_id.trim() ||
    typeof raw.storage_mode !== 'string' ||
    !OSINT_STORAGE_MODES_SET.has(raw.storage_mode) ||
    typeof raw.endpoint_valid !== 'boolean' ||
    typeof raw.checked_at_utc !== 'string' ||
    !isValidUtcIso(raw.checked_at_utc) ||
    typeof raw.live_probe_verified !== 'boolean' ||
    typeof raw.is_synthetic !== 'boolean'
  ) {
    throw new ApiError('Proveniência OSINT incompleta ou inválida.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const endpointUrl =
    raw.endpoint_url === null || raw.endpoint_url === undefined
      ? null
      : typeof raw.endpoint_url === 'string' && raw.endpoint_url.startsWith('https://')
        ? raw.endpoint_url
        : (() => {
            throw new ApiError('URL de proveniência OSINT inválida.', 502, {
              code: 'INVALID_ENVELOPE',
            });
          })();
  const endpointHash =
    raw.endpoint_hash === null || raw.endpoint_hash === undefined
      ? null
      : typeof raw.endpoint_hash === 'string' && raw.endpoint_hash.trim()
        ? raw.endpoint_hash.trim()
        : null;
  const lastProbeAt =
    raw.last_probe_at_utc === null || raw.last_probe_at_utc === undefined
      ? null
      : typeof raw.last_probe_at_utc === 'string' && isValidUtcIso(raw.last_probe_at_utc)
        ? raw.last_probe_at_utc
        : (() => {
            throw new ApiError('Timestamp de sonda OSINT inválido.', 502, {
              code: 'INVALID_ENVELOPE',
            });
          })();

  return {
    provider_id: raw.provider_id as OsintProviderId,
    source_id: raw.source_id.trim(),
    storage_mode: raw.storage_mode as OsintPreviewStorageMode,
    endpoint_url: endpointUrl,
    endpoint_valid: raw.endpoint_valid,
    endpoint_hash: endpointHash,
    checked_at_utc: raw.checked_at_utc,
    last_probe_at_utc: lastProbeAt,
    live_probe_verified: raw.live_probe_verified,
    is_synthetic: raw.is_synthetic,
  };
}

export function validateOsintPreviewStatusResponse(raw: unknown): OsintPreviewStatusResponse {
  if (!isPlainRecord(raw) || !Array.isArray(raw.providers)) {
    throw new ApiError('Resposta de estado OSINT preview fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (
    typeof raw.contractVersion !== 'string' ||
    typeof raw.requestId !== 'string' ||
    typeof raw.storageMode !== 'string' ||
    !OSINT_STORAGE_MODES_SET.has(raw.storageMode) ||
    typeof raw.repositoryAvailable !== 'boolean' ||
    typeof raw.is_synthetic !== 'boolean' ||
    typeof raw.liveEnabled !== 'boolean' ||
    typeof raw.liveProbeSupported !== 'boolean' ||
    typeof raw.checkedAt !== 'string' ||
    !isValidUtcIso(raw.checkedAt)
  ) {
    throw new ApiError('Cabeçalho de estado OSINT preview inválido.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  const providers: OsintProviderStatusItem[] = raw.providers.map((entry) => {
    if (!isPlainRecord(entry)) {
      throw new ApiError('Provedor OSINT inválido.', 502, { code: 'INVALID_ENVELOPE' });
    }
    if (
      typeof entry.provider_id !== 'string' ||
      !OSINT_PROVIDERS_SET.has(entry.provider_id) ||
      typeof entry.label !== 'string' ||
      !entry.label.trim() ||
      typeof entry.source_id !== 'string' ||
      !entry.source_id.trim() ||
      typeof entry.mode !== 'string' ||
      !OSINT_MODES_SET.has(entry.mode) ||
      typeof entry.health !== 'string' ||
      !OSINT_HEALTH_SET.has(entry.health) ||
      typeof entry.is_synthetic !== 'boolean' ||
      typeof entry.storage_mode !== 'string' ||
      !OSINT_STORAGE_MODES_SET.has(entry.storage_mode) ||
      typeof entry.live_enabled !== 'boolean' ||
      typeof entry.live_probe_verified !== 'boolean' ||
      typeof entry.requires_user_agent !== 'boolean' ||
      typeof entry.user_agent_configured !== 'boolean' ||
      typeof entry.timeout_ms !== 'number' ||
      !Number.isFinite(entry.timeout_ms) ||
      typeof entry.rate_limit_min_interval_ms !== 'number' ||
      !Number.isFinite(entry.rate_limit_min_interval_ms) ||
      typeof entry.endpoint_valid !== 'boolean'
    ) {
      throw new ApiError('Campos obrigatórios inválidos no provedor OSINT.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }

    // Strict fail-closed consistency: never allow LIGADO when disabled, synthetic, or unprobed
    if (
      entry.health === 'LIGADO' &&
      (!entry.live_enabled || !entry.live_probe_verified || entry.is_synthetic || entry.mode !== 'live')
    ) {
      throw new ApiError('Estado LIGADO inconsistente com configuração ou sonda OSINT.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }
    if (entry.storage_mode === 'in-memory-preview' && !entry.is_synthetic) {
      throw new ApiError('Preview em memória sem marcação is_synthetic=true.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }

    const endpointUrl =
      entry.endpoint_url === null || entry.endpoint_url === undefined
        ? null
        : typeof entry.endpoint_url === 'string' && entry.endpoint_url.startsWith('https://')
          ? entry.endpoint_url
          : null;

    return {
      provider_id: entry.provider_id as OsintProviderId,
      label: entry.label.trim(),
      source_id: entry.source_id.trim(),
      mode: entry.mode as OsintProviderMode,
      health: entry.health as OsintProviderHealth,
      error_code: validateOsintErrorCode(entry.error_code),
      is_synthetic: entry.is_synthetic,
      storage_mode: entry.storage_mode as OsintPreviewStorageMode,
      live_enabled: entry.live_enabled,
      live_probe_verified: entry.live_probe_verified,
      requires_user_agent: entry.requires_user_agent,
      user_agent_configured: entry.user_agent_configured,
      timeout_ms: entry.timeout_ms,
      rate_limit_min_interval_ms: entry.rate_limit_min_interval_ms,
      circuit_breaker_state:
        typeof entry.circuit_breaker_state === 'string' ? entry.circuit_breaker_state : null,
      cache_entries:
        typeof entry.cache_entries === 'number' && Number.isFinite(entry.cache_entries)
          ? entry.cache_entries
          : null,
      last_probe_at_utc:
        typeof entry.last_probe_at_utc === 'string' && isValidUtcIso(entry.last_probe_at_utc)
          ? entry.last_probe_at_utc
          : null,
      endpoint_url: endpointUrl,
      endpoint_valid: entry.endpoint_valid,
      provenance: validateOsintProvenance(entry.provenance),
    };
  });

  return {
    contractVersion: raw.contractVersion,
    requestId: raw.requestId,
    storageMode: raw.storageMode as OsintPreviewStorageMode,
    repositoryAvailable: raw.repositoryAvailable,
    is_synthetic: raw.is_synthetic,
    liveEnabled: raw.liveEnabled,
    liveProbeSupported: raw.liveProbeSupported,
    checkedAt: raw.checkedAt,
    providers,
  };
}

export function validateOsintPreviewQueryResponse(raw: unknown): OsintPreviewQueryResponse {
  if (!isPlainRecord(raw)) {
    throw new ApiError('Resposta de consulta OSINT preview inválida.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (
    typeof raw.contractVersion !== 'string' ||
    typeof raw.requestId !== 'string' ||
    typeof raw.provider_id !== 'string' ||
    !OSINT_PROVIDERS_SET.has(raw.provider_id) ||
    typeof raw.source_id !== 'string' ||
    !raw.source_id.trim() ||
    typeof raw.correlation_id !== 'string' ||
    !raw.correlation_id.trim() ||
    typeof raw.mode !== 'string' ||
    !OSINT_MODES_SET.has(raw.mode) ||
    typeof raw.health !== 'string' ||
    !OSINT_HEALTH_SET.has(raw.health) ||
    typeof raw.is_synthetic !== 'boolean' ||
    typeof raw.storageMode !== 'string' ||
    !OSINT_STORAGE_MODES_SET.has(raw.storageMode) ||
    typeof raw.query_hash !== 'string' ||
    !raw.query_hash.trim() ||
    typeof raw.limit !== 'number' ||
    !Number.isInteger(raw.limit) ||
    typeof raw.timeout_ms !== 'number' ||
    !Number.isFinite(raw.timeout_ms) ||
    typeof raw.checkedAt !== 'string' ||
    !isValidUtcIso(raw.checkedAt)
  ) {
    throw new ApiError('Envelope OSINT preview incompleto ou inválido.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  const provenance = validateOsintProvenance(raw.provenance);
  if (
    raw.health === 'LIGADO' &&
    (raw.mode !== 'live' || raw.is_synthetic || !provenance.live_probe_verified)
  ) {
    throw new ApiError('Consulta OSINT LIGADO sem evidência de sonda verificada.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  let payload: OsintPreviewQueryResponse['payload'] = null;
  if (raw.payload !== null && raw.payload !== undefined) {
    if (isPlainRecord(raw.payload)) {
      payload = raw.payload;
    } else if (Array.isArray(raw.payload) && raw.payload.every(isPlainRecord)) {
      payload = raw.payload;
    } else {
      throw new ApiError('Payload OSINT preview inválido.', 502, { code: 'INVALID_ENVELOPE' });
    }
  }

  return {
    contractVersion: raw.contractVersion,
    requestId: raw.requestId,
    provider_id: raw.provider_id as OsintProviderId,
    source_id: raw.source_id.trim(),
    correlation_id: raw.correlation_id.trim(),
    mode: raw.mode as OsintProviderMode,
    health: raw.health as OsintProviderHealth,
    error_code: validateOsintErrorCode(raw.error_code),
    is_synthetic: raw.is_synthetic,
    storageMode: raw.storageMode as OsintPreviewStorageMode,
    payload,
    query_hash: raw.query_hash.trim(),
    limit: raw.limit,
    timeout_ms: raw.timeout_ms,
    checkedAt: raw.checkedAt,
    provenance,
  };
}

export function validateOsintPreviewTriageResponse(raw: unknown): OsintPreviewTriageResponse {
  if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
    throw new ApiError('Resposta de triagem preview inválida.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (
    typeof raw.contractVersion !== 'string' ||
    typeof raw.requestId !== 'string' ||
    typeof raw.storageMode !== 'string' ||
    !OSINT_STORAGE_MODES_SET.has(raw.storageMode) ||
    typeof raw.repositoryAvailable !== 'boolean' ||
    typeof raw.is_synthetic !== 'boolean' ||
    typeof raw.total !== 'number' ||
    !Number.isInteger(raw.total) ||
    raw.total < 0 ||
    typeof raw.actionsEnabled !== 'boolean' ||
    typeof raw.actionsDisabledReason !== 'string' ||
    typeof raw.checkedAt !== 'string' ||
    !isValidUtcIso(raw.checkedAt)
  ) {
    throw new ApiError('Campos obrigatórios inválidos na resposta de triagem preview.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }

  const items = raw.items.filter(isPlainRecord);
  return {
    contractVersion: raw.contractVersion,
    requestId: raw.requestId,
    storageMode: raw.storageMode as OsintPreviewStorageMode,
    repositoryAvailable: raw.repositoryAvailable,
    is_synthetic: raw.is_synthetic,
    error_code: validateOsintErrorCode(raw.error_code),
    items,
    total: raw.total,
    actionsEnabled: raw.actionsEnabled,
    actionsDisabledReason: raw.actionsDisabledReason,
    checkedAt: raw.checkedAt,
  };
}

export function validateDossierPreviewListResponse(raw: unknown): DossierPreviewListResponse {
  if (!isPlainRecord(raw) || !Array.isArray(raw.items)) {
    throw new ApiError('Resposta de dossiers preview inválida.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (
    typeof raw.contractVersion !== 'string' ||
    typeof raw.requestId !== 'string' ||
    typeof raw.storageMode !== 'string' ||
    !OSINT_STORAGE_MODES_SET.has(raw.storageMode) ||
    typeof raw.repositoryAvailable !== 'boolean' ||
    typeof raw.is_synthetic !== 'boolean' ||
    typeof raw.clearanceCeiling !== 'string' ||
    typeof raw.actionsEnabled !== 'boolean' ||
    typeof raw.actionsDisabledReason !== 'string' ||
    typeof raw.total !== 'number' ||
    !Number.isInteger(raw.total) ||
    raw.total < 0 ||
    typeof raw.checkedAt !== 'string' ||
    !isValidUtcIso(raw.checkedAt)
  ) {
    throw new ApiError('Cabeçalho de dossiers preview inválido.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (raw.storageMode === 'in-memory-preview' && !raw.is_synthetic) {
    throw new ApiError('Dossiers em memória sem marcação is_synthetic=true.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const items = raw.items.filter(isPlainRecord) as unknown as DossierWorkspaceRecord[];
  return {
    contractVersion: raw.contractVersion,
    requestId: raw.requestId,
    storageMode: raw.storageMode as OsintPreviewStorageMode,
    repositoryAvailable: raw.repositoryAvailable,
    is_synthetic: raw.is_synthetic,
    error_code: validateOsintErrorCode(raw.error_code),
    clearanceCeiling: raw.clearanceCeiling,
    clearanceLockedReason:
      typeof raw.clearanceLockedReason === 'string' ? raw.clearanceLockedReason : null,
    actionsEnabled: raw.actionsEnabled,
    actionsDisabledReason: raw.actionsDisabledReason,
    items,
    total: raw.total,
    checkedAt: raw.checkedAt,
  };
}

export function validateHealthResponse(raw: unknown): HealthResponse {
  if (
    !isPlainRecord(raw) ||
    typeof raw.status !== 'string' ||
    typeof raw.service !== 'string' ||
    typeof raw.legalDesignation !== 'string' ||
    typeof raw.apiContractVersion !== 'string' ||
    typeof raw.timestamp !== 'string'
  ) {
    throw new ApiError('Resposta de saúde inválida.', 502, { code: 'INVALID_ENVELOPE' });
  }
  return {
    status: raw.status,
    service: raw.service,
    legalDesignation: raw.legalDesignation,
    apiContractVersion: raw.apiContractVersion,
    timestamp: raw.timestamp,
  };
}

export function validateFastApiOsintStatusResponse(raw: unknown): FastApiOsintStatusResponse {
  if (!isPlainRecord(raw) || !Array.isArray(raw.providers) || typeof raw.live_enabled !== 'boolean') {
    throw new ApiError('Resposta de estado OSINT fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  return {
    providers: raw.providers.filter(isPlainRecord),
    live_enabled: raw.live_enabled,
  };
}

export const DOSSIERS_TRIAGE_PAGE_DEFAULT = 25;
export const DOSSIERS_TRIAGE_PAGE_MAX = 100;

export function validatePageBounds(
  limit = DOSSIERS_TRIAGE_PAGE_DEFAULT,
  offset = 0,
): { limit: number; offset: number } {
  if (!Number.isInteger(limit) || limit < 1 || limit > DOSSIERS_TRIAGE_PAGE_MAX) {
    throw new ApiError(
      `Parâmetro limit fora do intervalo permitido (1..${DOSSIERS_TRIAGE_PAGE_MAX}).`,
      400,
      { code: 'INVALID_PAGINATION' },
    );
  }
  if (!Number.isInteger(offset) || offset < 0) {
    throw new ApiError('Parâmetro offset inválido (deve ser inteiro >= 0).', 400, {
      code: 'INVALID_PAGINATION',
    });
  }
  return { limit, offset };
}

export function validateFastApiDossierListResponse(raw: unknown): FastApiDossierListResponse {
  if (
    !isPlainRecord(raw) ||
    !Array.isArray(raw.items) ||
    typeof raw.total !== 'number' ||
    !Number.isInteger(raw.total) ||
    raw.total < 0 ||
    typeof raw.limit !== 'number' ||
    !Number.isInteger(raw.limit) ||
    raw.limit < 1 ||
    raw.limit > DOSSIERS_TRIAGE_PAGE_MAX ||
    typeof raw.offset !== 'number' ||
    !Number.isInteger(raw.offset) ||
    raw.offset < 0 ||
    typeof raw.clearanceCeiling !== 'string' ||
    typeof raw.actionsEnabled !== 'boolean' ||
    typeof raw.actionsDisabledReason !== 'string'
  ) {
    throw new ApiError('Resposta de dossiers fora do contrato paginado.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const storageMode = raw.storageMode === 'postgresql' ? 'postgresql' : 'unavailable';
  return {
    contractVersion: typeof raw.contractVersion === 'string' ? raw.contractVersion : 'v1',
    requestId: typeof raw.requestId === 'string' ? raw.requestId : '',
    storageMode,
    repositoryAvailable: Boolean(raw.repositoryAvailable),
    is_synthetic: Boolean(raw.is_synthetic),
    clearanceCeiling: raw.clearanceCeiling,
    clearanceLockedReason:
      typeof raw.clearanceLockedReason === 'string' ? raw.clearanceLockedReason : null,
    actionsEnabled: raw.actionsEnabled,
    actionsDisabledReason: raw.actionsDisabledReason,
    items: raw.items.filter(isPlainRecord) as unknown as FastApiDossierSummary[],
    total: raw.total,
    limit: raw.limit,
    offset: raw.offset,
    checkedAt: typeof raw.checkedAt === 'string' ? raw.checkedAt : new Date().toISOString(),
  };
}

export function validateFastApiTriageResponse(raw: unknown): FastApiTriageResponse {
  if (
    !isPlainRecord(raw) ||
    !Array.isArray(raw.items) ||
    typeof raw.total !== 'number' ||
    typeof raw.actionsEnabled !== 'boolean' ||
    typeof raw.actionsDisabledReason !== 'string'
  ) {
    throw new ApiError('Resposta de triagem fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  return {
    code: typeof raw.code === 'string' ? raw.code : undefined,
    error: typeof raw.error === 'string' ? raw.error : undefined,
    mode: typeof raw.mode === 'string' ? raw.mode : undefined,
    health: typeof raw.health === 'string' ? raw.health : undefined,
    error_code: validateOsintErrorCode(raw.error_code),
    storage_mode: typeof raw.storage_mode === 'string' ? raw.storage_mode : undefined,
    repository_available:
      typeof raw.repository_available === 'boolean' ? raw.repository_available : undefined,
    is_synthetic: typeof raw.is_synthetic === 'boolean' ? raw.is_synthetic : undefined,
    items: raw.items.filter(isPlainRecord),
    total: raw.total,
    limit: typeof raw.limit === 'number' ? raw.limit : undefined,
    offset: typeof raw.offset === 'number' ? raw.offset : undefined,
    actionsEnabled: raw.actionsEnabled,
    actionsDisabledReason: raw.actionsDisabledReason,
    provenance: isPlainRecord(raw.provenance) ? raw.provenance : undefined,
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
  getHealth: async (timeoutMs = 5000): Promise<HealthResponse> => {
    const raw = await requestJson<unknown>('/api/health', { timeoutMs });
    return validateHealthResponse(raw);
  },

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

  listDocuments: (query = '', scope = 'all') => {
    const params = new URLSearchParams({ q: query, scope });
    return requestJson<DocumentListResponse>(`/api/documents?${params.toString()}`);
  },

  getDocument: async (docId: string): Promise<DocumentDetailResponse> => {
    const raw = await requestJson<unknown>(`/api/documents/${encodeURIComponent(docId)}`);
    return validateDocumentDetailResponse(raw);
  },

  getAuditEvents: (
    limit = 100,
    options?: { scope?: 'operational' | 'admin'; offset?: number },
  ) => {
    const scope = options?.scope ?? 'operational';
    const params = new URLSearchParams({
      scope,
      limit: String(limit),
    });
    if (options?.offset !== undefined && options.offset > 0) {
      params.set('offset', String(options.offset));
    }
    return requestJson<{
      events: AuditEvent[];
      total: number;
      scope?: 'operational' | 'admin';
      limit?: number;
      offset?: number;
    }>(`/api/audit?${params.toString()}`);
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

  getMetadata: (id: string) =>
    requestJson<ApiEnvelope<MetadataRecord>>(`/api/metadata/${encodeURIComponent(id)}`),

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

  patchMetadata: (id: string, payload: Partial<MetadataPayload>) =>
    requestJson<ApiEnvelope<MetadataRecord>>(`/api/metadata/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  archiveMetadata: (id: string) =>
    requestJson<ApiEnvelope<MetadataRecord>>(`/api/metadata/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getMetadataHistory: (id: string) =>
    requestJson<ApiEnvelope<MetadataVersionEntry[]>>(`/api/metadata/${encodeURIComponent(id)}/history`),

  getMetadataVersions: (id: string) =>
    requestJson<ApiEnvelope<MetadataVersionEntry[]>>(`/api/metadata/${encodeURIComponent(id)}/versions`),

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

  getOsintStatus: async (timeoutMs = 8000): Promise<FastApiOsintStatusResponse> => {
    const raw = await requestJson<unknown>('/api/connectors/osint/status', { timeoutMs });
    return validateFastApiOsintStatusResponse(raw);
  },

  queryOsint: async (
    providerId: OsintProviderId,
    payload: OsintPreviewQueryRequest,
    timeoutMs = 10000,
  ): Promise<ConnectorEnvelope> => {
    const raw = await requestJson<unknown>(
      `/api/connectors/osint/${encodeURIComponent(providerId)}/query`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    );
    return validateConnectorEnvelope(raw);
  },

  getTriage: async (
    optionsOrTimeout:
      | number
      | {
          limit?: number;
          offset?: number;
          status?: string;
          isSynthetic?: boolean;
          correlationId?: string;
        } = 8000,
    timeoutMs = 8000,
  ): Promise<FastApiTriageResponse> => {
    const isNum = typeof optionsOrTimeout === 'number';
    const effectiveTimeout = isNum ? optionsOrTimeout : timeoutMs;
    const opts = isNum ? {} : optionsOrTimeout;
    const page = validatePageBounds(opts.limit, opts.offset);
    const params = new URLSearchParams({
      limit: String(page.limit),
      offset: String(page.offset),
    });
    if (opts.status) params.set('status', opts.status);
    if (opts.isSynthetic !== undefined) params.set('is_synthetic', String(opts.isSynthetic));
    if (opts.correlationId) params.set('correlation_id', opts.correlationId);
    const raw = await requestJson<unknown>(`/api/triage?${params.toString()}`, {
      timeoutMs: effectiveTimeout,
    });
    return validateFastApiTriageResponse(raw);
  },

  promoteTriageItem: (
    itemId: string,
    bodyOrTimeout?: number | { promoted_dossier_id: string; decision_reason?: string },
    timeoutMs = 8000,
  ) => {
    const isNum = typeof bodyOrTimeout === 'number';
    const effectiveTimeout = isNum ? bodyOrTimeout : timeoutMs;
    const body = !isNum && bodyOrTimeout ? JSON.stringify(bodyOrTimeout) : undefined;
    return requestJson<ApiEnvelope<Record<string, unknown>> | FailClosed503Response>(
      `/api/triage/${encodeURIComponent(itemId)}/promote`,
      {
        method: 'POST',
        body,
        timeoutMs: effectiveTimeout,
      },
    );
  },

  discardTriageItem: (
    itemId: string,
    bodyOrTimeout?: number | { decision_reason?: string },
    timeoutMs = 8000,
  ) => {
    const isNum = typeof bodyOrTimeout === 'number';
    const effectiveTimeout = isNum ? bodyOrTimeout : timeoutMs;
    const body = !isNum && bodyOrTimeout ? JSON.stringify(bodyOrTimeout) : undefined;
    return requestJson<ApiEnvelope<Record<string, unknown>> | FailClosed503Response>(
      `/api/triage/${encodeURIComponent(itemId)}/discard`,
      {
        method: 'POST',
        body,
        timeoutMs: effectiveTimeout,
      },
    );
  },

  listDossiers: async (
    options: {
      limit?: number;
      offset?: number;
      isSynthetic?: boolean;
      includeArchived?: boolean;
      minRank?: number;
      maxRank?: number;
    } = {},
    timeoutMs = 8000,
  ): Promise<FastApiDossierListResponse> => {
    const page = validatePageBounds(options.limit, options.offset);
    const params = new URLSearchParams({
      limit: String(page.limit),
      offset: String(page.offset),
    });
    if (options.isSynthetic !== undefined) params.set('is_synthetic', String(options.isSynthetic));
    if (options.includeArchived) params.set('include_archived', 'true');
    if (options.minRank !== undefined) params.set('min_rank', String(options.minRank));
    if (options.maxRank !== undefined) params.set('max_rank', String(options.maxRank));
    const raw = await requestJson<unknown>(`/api/dossiers?${params.toString()}`, { timeoutMs });
    return validateFastApiDossierListResponse(raw);
  },

  getDossierDetail: (dossierId: string, timeoutMs = 8000) =>
    requestJson<ApiEnvelope<DossierWorkspaceRecord>>(
      `/api/dossiers/${encodeURIComponent(dossierId)}`,
      { timeoutMs },
    ),

  exportDossierBriefingPdf: async (
    dossierId: string,
    timeoutMs = 15000,
  ): Promise<{
    blob: Blob;
    filename: string;
    artifactId: string;
    sha256: string;
    contentSha256: string;
    classification: string;
    isSynthetic: boolean;
    redactedCount: number;
    withheldCount: number;
  }> => {
    const url = buildApiUrl(`/api/dossiers/${encodeURIComponent(dossierId)}/briefing.pdf`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response: Response;
    try {
      response = await fetch(url, {
        method: 'GET',
        credentials: 'include',
        headers: {
          Accept: 'application/pdf, application/json',
          'X-Requested-With': 'SINSE-Client',
        },
        signal: controller.signal,
      });
    } catch (err) {
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      throw new ApiError(
        isTimeout ? 'Tempo limite excedido ao gerar PDF.' : 'Erro de rede ao exportar PDF.',
        0,
        {
          code: isTimeout ? 'REQUEST_TIMEOUT' : 'NETWORK_ERROR',
          isTimeout,
          isNetworkError: !isTimeout,
        },
      );
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      let code: string | undefined;
      let message = `Erro HTTP ${response.status} ao exportar PDF.`;
      try {
        const body = (await response.json()) as Record<string, unknown>;
        if (typeof body.code === 'string') code = body.code;
        else if (typeof body.error_code === 'string') code = body.error_code;
        if (typeof body.error === 'string') message = body.error;
        else if (typeof body.detail === 'string') message = body.detail;
      } catch {
        // Keep generic HTTP error message without masking status code.
      }
      throw new ApiError(message, response.status, { code });
    }

    const contentType = response.headers.get('content-type') ?? '';
    if (!contentType.toLowerCase().includes('application/pdf')) {
      throw new ApiError('Resposta de exportação não é um ficheiro PDF válido.', 502, {
        code: 'INVALID_PDF_RESPONSE',
      });
    }

    const disposition = response.headers.get('content-disposition') ?? '';
    const fnMatch = disposition.match(/filename="?([^";]+)"?/i);
    const safeFallback = dossierId.replace(/[^A-Za-z0-9._-]+/g, '-') || 'dossier';
    const filename = fnMatch?.[1]?.trim() || `sinse-briefing-${safeFallback}.pdf`;

    const blob = await response.blob();
    return {
      blob,
      filename,
      artifactId: response.headers.get('x-sinse-artifact-id') ?? '',
      sha256: response.headers.get('x-sinse-artifact-sha256') ?? '',
      contentSha256: response.headers.get('x-sinse-content-sha256') ?? '',
      classification: response.headers.get('x-sinse-classification') ?? 'PUBLICO',
      isSynthetic: response.headers.get('x-sinse-synthetic') === 'true',
      redactedCount: Number(response.headers.get('x-sinse-redacted-count') ?? '0') || 0,
      withheldCount: Number(response.headers.get('x-sinse-withheld-count') ?? '0') || 0,
    };
  },

  createDossier: (
    payload: {
      dossier_id: string;
      title: string;
      classification_rank?: number;
      validation_state?: string;
      correlation_id: string;
    },
    timeoutMs = 8000,
  ) =>
    requestJson<ApiEnvelope<FastApiDossierSummary>>('/api/dossiers', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs,
    }),

  updateDossier: (
    dossierId: string,
    payload: {
      title?: string;
      classification_rank?: number;
      validation_state?: string;
      archived_at_utc?: string | null;
      set_archived?: boolean;
    },
    timeoutMs = 8000,
  ) =>
    requestJson<ApiEnvelope<FastApiDossierSummary>>(
      `/api/dossiers/${encodeURIComponent(dossierId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    ),

  getOsintPreviewStatus: async (timeoutMs = 8000): Promise<OsintPreviewStatusResponse> => {
    const raw = await requestJson<unknown>('/api/preview/osint/status', { timeoutMs });
    return validateOsintPreviewStatusResponse(raw);
  },

  queryOsintPreview: async (
    providerId: OsintProviderId,
    payload: OsintPreviewQueryRequest,
    timeoutMs = 8000,
  ): Promise<OsintPreviewQueryResponse> => {
    const raw = await requestJson<unknown>(
      `/api/preview/osint/${encodeURIComponent(providerId)}/query`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    );
    return validateOsintPreviewQueryResponse(raw);
  },

  getOsintPreviewTriage: async (timeoutMs = 8000): Promise<OsintPreviewTriageResponse> => {
    const raw = await requestJson<unknown>('/api/preview/triage', { timeoutMs });
    return validateOsintPreviewTriageResponse(raw);
  },

  promoteOsintPreviewTriageItem: (itemId: string, timeoutMs = 8000) =>
    requestJson<FailClosed503Response>(
      `/api/preview/triage/${encodeURIComponent(itemId)}/promote`,
      {
        method: 'POST',
        timeoutMs,
      },
    ),

  discardOsintPreviewTriageItem: (itemId: string, timeoutMs = 8000) =>
    requestJson<FailClosed503Response>(
      `/api/preview/triage/${encodeURIComponent(itemId)}/discard`,
      {
        method: 'POST',
        timeoutMs,
      },
    ),

  getDossiersPreview: async (timeoutMs = 8000): Promise<DossierPreviewListResponse> => {
    const raw = await requestJson<unknown>('/api/preview/dossiers', { timeoutMs });
    return validateDossierPreviewListResponse(raw);
  },
  getGeoCatalog: async (province?: string, timeoutMs = 8000) => {
    const qs = province && province.trim()
      ? `?province=${encodeURIComponent(province.trim())}`
      : '';
    return requestJson<import('../types/sinse').GeoCatalogResponse>(
      `/api/geo/catalog${qs}`,
      { timeoutMs },
    );
  },

  createDossierPreview: (payload: Record<string, unknown>, timeoutMs = 8000) =>
    requestJson<FailClosed503Response>('/api/preview/dossiers', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs,
    }),

  ingestMediaPdf: (payload: MediaIngestPayload, timeoutMs = 30000) =>
    requestJson<ApiEnvelope<MediaAssetRecord>>('/api/media/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs,
    }),

  listMediaAssets: (timeoutMs = 8000) =>
    requestJson<ApiEnvelope<MediaAssetRecord[]>>('/api/media', { timeoutMs }),

  getMediaAsset: (assetId: string, timeoutMs = 8000) =>
    requestJson<ApiEnvelope<MediaAssetRecord>>(
      `/api/media/${encodeURIComponent(assetId)}`,
      { timeoutMs },
    ),

  promoteMediaAsset: (
    assetId: string,
    payload: {
      humanValidated?: boolean;
      validationNote?: string;
      requestedClassificationRank?: number;
    } = {},
    timeoutMs = 8000,
  ) =>
    requestJson<{ error: string; code: string; promotionAllowed: boolean }>(
      `/api/media/${encodeURIComponent(assetId)}/promote`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    ),

  listWatchlists: async (
    options?: { status?: WatchlistStatus; q?: string; limit?: number; offset?: number; runtime?: BackendRuntime },
    timeoutMs = 8000,
  ): Promise<ApiEnvelope<WatchlistRecord[]> & { meta: WatchlistListMeta }> => {
    const base = resolveWatchlistsBasePath(options?.runtime);
    const params = new URLSearchParams();
    if (options?.status) params.set('status', options.status);
    if (options?.q?.trim()) params.set('q', options.q.trim());
    if (options?.limit !== undefined) params.set('limit', String(options.limit));
    if (options?.offset !== undefined) params.set('offset', String(options.offset));
    const qs = params.toString();
    const raw = await requestJson<unknown>(
      `${base}${qs ? `?${qs}` : ''}`,
      { timeoutMs },
    );
    return validateWatchlistListResponse(raw);
  },

  getWatchlist: async (
    id: string,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistDetailRecord>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(
      `${base}/${encodeURIComponent(id)}`,
      { timeoutMs },
    );
    return validateWatchlistEnvelope(raw, 'detail') as ApiEnvelope<WatchlistDetailRecord>;
  },

  createWatchlist: async (
    payload: WatchlistCreatePayload,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistRecord>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(base, {
      method: 'POST',
      body: JSON.stringify(payload),
      timeoutMs,
    });
    return validateWatchlistEnvelope(raw, 'record') as ApiEnvelope<WatchlistRecord>;
  },

  updateWatchlist: async (
    id: string,
    payload: WatchlistUpdatePayload,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistRecord>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(
      `${base}/${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
        timeoutMs,
      },
    );
    return validateWatchlistEnvelope(raw, 'record') as ApiEnvelope<WatchlistRecord>;
  },

  toggleWatchlist: async (
    id: string,
    active?: boolean,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistRecord>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(
      `${base}/${encodeURIComponent(id)}/toggle`,
      {
        method: 'POST',
        body: JSON.stringify(active === undefined ? {} : { active }),
        timeoutMs,
      },
    );
    return validateWatchlistEnvelope(raw, 'record') as ApiEnvelope<WatchlistRecord>;
  },

  evaluateWatchlist: async (
    id: string,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistEvaluationResult>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(
      `${base}/${encodeURIComponent(id)}/evaluate`,
      {
        method: 'POST',
        timeoutMs,
      },
    );
    return validateWatchlistEnvelope(raw, 'evaluation') as ApiEnvelope<WatchlistEvaluationResult>;
  },

  pollWatchlistAlerts: async (
    options?: {
      since?: number;
      limit?: number;
      status?: AlertStatus;
      watchlistId?: string;
      signal?: AbortSignal;
      runtime?: BackendRuntime;
    },
    timeoutMs = 8000,
  ): Promise<ApiEnvelope<WatchlistAlertRecord[]> & { meta: WatchlistAlertFeedMeta }> => {
    const base = resolveWatchlistsBasePath(options?.runtime);
    const since = options?.since ?? 0;
    if (!Number.isInteger(since) || since < 0) {
      throw new ApiError('Cursor since inválido.', 400, { code: 'INVALID_CURSOR' });
    }
    const params = new URLSearchParams({ since: String(since) });
    if (options?.limit !== undefined) params.set('limit', String(options.limit));
    if (options?.status) params.set('status', options.status);
    if (options?.watchlistId) params.set('watchlistId', options.watchlistId);
    const raw = await requestJson<unknown>(
      `${base}/alerts?${params.toString()}`,
      { timeoutMs, signal: options?.signal },
    );
    return validateWatchlistAlertFeedResponse(raw);
  },

  acknowledgeWatchlistAlert: async (
    alertId: string,
    note?: string,
    timeoutMs = 8000,
    runtime?: BackendRuntime,
  ): Promise<ApiEnvelope<WatchlistAlertRecord>> => {
    const base = resolveWatchlistsBasePath(runtime);
    const raw = await requestJson<unknown>(
      `${base}/alerts/${encodeURIComponent(alertId)}/ack`,
      {
        method: 'POST',
        body: JSON.stringify(note ? { note } : {}),
        timeoutMs,
      },
    );
    return validateWatchlistEnvelope(raw, 'alert') as ApiEnvelope<WatchlistAlertRecord>;
  },
};

const WATCHLIST_STORAGE_MODES_SET = new Set<string>(['in-memory-preview', 'postgresql']);
const WATCHLIST_STATUS_SET = new Set<string>(['ACTIVO', 'PAUSADO', 'BLOQUEADO', 'ERRO']);
const ALERT_STATUS_SET = new Set<string>(['PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO']);

export function resolveWatchlistsBasePath(runtime?: BackendRuntime | null): string {
  const effective = runtime ?? getCachedBackendRuntime();
  if (effective === 'fastapi-postgresql') {
    return '/api/watchlists';
  }
  if (effective === 'node-preview') {
    return '/api/preview/watchlists';
  }
  throw new ApiError('Runtime de watchlists indisponível ou não resolvido.', 503, {
    code: 'RUNTIME_UNKNOWN',
  });
}

function validateWatchlistProvenanceMeta(meta: Record<string, unknown>): {
  storageMode: string;
  isSynthetic: boolean;
  clearanceCeiling: string;
  clearanceLockedReason: string | null;
  deliveryMode: string;
  serverTime: string;
} {
  if (
    typeof meta.storageMode !== 'string' ||
    !WATCHLIST_STORAGE_MODES_SET.has(meta.storageMode) ||
    typeof meta.isSynthetic !== 'boolean' ||
    typeof meta.clearanceCeiling !== 'string' ||
    !meta.clearanceCeiling.trim() ||
    typeof meta.deliveryMode !== 'string' ||
    !meta.deliveryMode.trim() ||
    typeof meta.serverTime !== 'string' ||
    !isValidUtcIso(meta.serverTime)
  ) {
    throw new ApiError('Metadados de proveniência ou credenciação ausentes na resposta de watchlists.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  const rawLocked = meta.clearanceLockedReason;
  const lockedReason =
    rawLocked === null
      ? null
      : typeof rawLocked === 'string' && rawLocked.trim()
        ? rawLocked.trim()
        : undefined;
  if (lockedReason === undefined) {
    throw new ApiError('Metadado clearanceLockedReason inválido na resposta de watchlists.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  if (meta.storageMode === 'in-memory-preview') {
    if (!meta.isSynthetic) {
      throw new ApiError('Watchlist em memória sem marcação isSynthetic=true.', 502, {
        code: 'INVALID_PROVENANCE',
      });
    }
    if (!lockedReason) {
      throw new ApiError('Watchlist em memória sem motivo explícito de bloqueio de clearance.', 502, {
        code: 'INVALID_PROVENANCE',
      });
    }
  }
  if (meta.storageMode === 'postgresql' && meta.isSynthetic) {
    throw new ApiError('Resposta PostgreSQL de watchlists não pode declarar isSynthetic=true.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  return {
    storageMode: meta.storageMode,
    isSynthetic: meta.isSynthetic,
    clearanceCeiling: meta.clearanceCeiling.trim().toUpperCase(),
    clearanceLockedReason: lockedReason,
    deliveryMode: meta.deliveryMode.trim(),
    serverTime: meta.serverTime,
  };
}

function assertWatchlistItemShape(entry: unknown, metaIsSynthetic: boolean): WatchlistRecord {
  if (
    !isPlainRecord(entry) ||
    typeof entry.id !== 'string' ||
    typeof entry.name !== 'string' ||
    !Array.isArray(entry.keywords) ||
    typeof entry.status !== 'string' ||
    !WATCHLIST_STATUS_SET.has(entry.status) ||
    typeof entry.classificationLevel !== 'string' ||
    typeof entry.classificationRank !== 'number' ||
    typeof entry.isSynthetic !== 'boolean'
  ) {
    throw new ApiError('Registo de watchlist fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (entry.isSynthetic !== metaIsSynthetic) {
    throw new ApiError('Contradição de proveniência sintética no registo de watchlist.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  return entry as unknown as WatchlistRecord;
}

function assertAlertItemShape(entry: unknown, metaIsSynthetic: boolean): WatchlistAlertRecord {
  if (
    !isPlainRecord(entry) ||
    typeof entry.id !== 'string' ||
    typeof entry.seq !== 'number' ||
    !Number.isInteger(entry.seq) ||
    entry.seq < 1 ||
    typeof entry.dedupeKey !== 'string' ||
    typeof entry.status !== 'string' ||
    !ALERT_STATUS_SET.has(entry.status) ||
    typeof entry.classificationLevel !== 'string' ||
    typeof entry.classificationRank !== 'number' ||
    typeof entry.isSynthetic !== 'boolean'
  ) {
    throw new ApiError('Registo de alerta fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  if (entry.isSynthetic !== metaIsSynthetic) {
    throw new ApiError('Contradição de proveniência sintética no alerta.', 502, {
      code: 'INVALID_PROVENANCE',
    });
  }
  return entry as unknown as WatchlistAlertRecord;
}

export function validateWatchlistEnvelope(
  raw: unknown,
  kind: 'record' | 'detail' | 'alert' | 'evaluation',
): ApiEnvelope<unknown> {
  if (!isPlainRecord(raw) || !isPlainRecord(raw.meta) || typeof raw.contractVersion !== 'string') {
    throw new ApiError('Envelope de watchlists fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const prov = validateWatchlistProvenanceMeta(raw.meta);
  if (kind === 'record') {
    assertWatchlistItemShape(raw.data, prov.isSynthetic);
  } else if (kind === 'detail') {
    assertWatchlistItemShape(raw.data, prov.isSynthetic);
    const detail = raw.data as Record<string, unknown>;
    if (!Array.isArray(detail.recentAlerts) || !Array.isArray(detail.versionHistory)) {
      throw new ApiError('Detalhe de watchlist sem recentAlerts/versionHistory.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }
    detail.recentAlerts.forEach((a) => assertAlertItemShape(a, prov.isSynthetic));
  } else if (kind === 'alert') {
    assertAlertItemShape(raw.data, prov.isSynthetic);
  } else if (kind === 'evaluation') {
    if (!isPlainRecord(raw.data) || !Array.isArray(raw.data.createdAlerts)) {
      throw new ApiError('Resultado de avaliação fora do contrato.', 502, {
        code: 'INVALID_ENVELOPE',
      });
    }
    assertWatchlistItemShape(raw.data.watchlist, prov.isSynthetic);
    raw.data.createdAlerts.forEach((a) => assertAlertItemShape(a, prov.isSynthetic));
  }
  return {
    contractVersion: raw.contractVersion,
    requestId: typeof raw.requestId === 'string' ? raw.requestId : '',
    data: raw.data,
    meta: { ...raw.meta, ...prov },
  };
}

export function validateWatchlistListResponse(
  raw: unknown,
): ApiEnvelope<WatchlistRecord[]> & { meta: WatchlistListMeta } {
  if (!isPlainRecord(raw) || !Array.isArray(raw.data) || !isPlainRecord(raw.meta)) {
    throw new ApiError('Resposta de watchlists fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const prov = validateWatchlistProvenanceMeta(raw.meta);
  const items = raw.data.map((entry) => assertWatchlistItemShape(entry, prov.isSynthetic));
  return {
    contractVersion: typeof raw.contractVersion === 'string' ? raw.contractVersion : '1.0.0',
    requestId: typeof raw.requestId === 'string' ? raw.requestId : '',
    data: items,
    meta: {
      total: typeof raw.meta.total === 'number' ? raw.meta.total : items.length,
      limit: typeof raw.meta.limit === 'number' ? raw.meta.limit : 25,
      offset: typeof raw.meta.offset === 'number' ? raw.meta.offset : 0,
      ...prov,
    },
  };
}

export function validateWatchlistAlertFeedResponse(
  raw: unknown,
): ApiEnvelope<WatchlistAlertRecord[]> & { meta: WatchlistAlertFeedMeta } {
  if (!isPlainRecord(raw) || !Array.isArray(raw.data) || !isPlainRecord(raw.meta)) {
    throw new ApiError('Resposta do feed de alertas fora do contrato.', 502, {
      code: 'INVALID_ENVELOPE',
    });
  }
  const prov = validateWatchlistProvenanceMeta(raw.meta);
  const nextCursor = raw.meta.nextCursor;
  const highWaterSeq = raw.meta.highWaterSeq;
  if (
    typeof nextCursor !== 'number' ||
    !Number.isInteger(nextCursor) ||
    nextCursor < 0 ||
    typeof highWaterSeq !== 'number' ||
    !Number.isInteger(highWaterSeq) ||
    highWaterSeq < 0
  ) {
    throw new ApiError('Cursor inválido recebido do feed de alertas.', 502, {
      code: 'INVALID_CURSOR',
    });
  }
  const items = raw.data.map((entry) => assertAlertItemShape(entry, prov.isSynthetic));
  return {
    contractVersion: typeof raw.contractVersion === 'string' ? raw.contractVersion : '1.0.0',
    requestId: typeof raw.requestId === 'string' ? raw.requestId : '',
    data: items,
    meta: {
      nextCursor,
      highWaterSeq,
      hasMore: Boolean(raw.meta.hasMore),
      total: typeof raw.meta.total === 'number' ? raw.meta.total : items.length,
      ...prov,
    },
  };
}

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

