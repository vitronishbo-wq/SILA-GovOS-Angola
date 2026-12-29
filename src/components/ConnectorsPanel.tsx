import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { ChevronDown, ChevronRight, Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import {
  fetchBackendRuntime,
  resolveRouteSupport,
  type BackendRuntime,
} from '../api/runtime';
import {
  CONNECTOR_STATUS_DESCRIPTIONS,
  getConnectorErrorMessage,
  normalizeConnectorErrorCode,
  sanitizeValidationMessage,
} from '../api/connectorErrors';
import { useAccessControl } from './AccessControl';
import {
  DEMO_DATA_BADGE,
  DEMO_FALLBACK_TRIAGE,
  DEMO_MODE_BANNER,
  canRenderDemoFallback,
} from '../api/demoFallback';
import type {
  ConnectorDomain,
  ConnectorEnvelope,
  ConnectorStatus,
  ConnectorStatusItem,
  FastApiDossierSummary,
  FastApiTriageResponse,
  OperationalWindow,
  OsintPreviewQueryResponse,
  OsintPreviewStatusResponse,
  OsintPreviewTriageResponse,
  OsintProviderHealth,
  OsintProviderId,
  OsintProviderMode,
  WindowType,
} from '../types/sinse';

const CONNECTOR_LABELS: Record<ConnectorDomain, string> = {
  consulta_entidade: 'Consulta de Entidade',
  registo_fiscal: 'Registo Fiscal',
  registo_automovel: 'Registo Automóvel',
  fontes_abertas: 'Fontes Abertas',
};

const ALL_DOMAINS: ConnectorDomain[] = [
  'consulta_entidade',
  'registo_fiscal',
  'registo_automovel',
  'fontes_abertas',
];

interface NormalizedConnectorError {
  code: string;
  message: string;
  httpStatus?: number;
}

interface DomainQueryState {
  query: string;
  limit: string;
  correlationId: string;
  manualCorrelation: boolean;
  loading: boolean;
  envelope: ConnectorEnvelope | null;
  error: NormalizedConnectorError | null;
}

function generateCorrelationId(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `corr-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`;
}

function createInitialDomainState(): DomainQueryState {
  return {
    query: '',
    limit: '5',
    correlationId: generateCorrelationId(),
    manualCorrelation: false,
    loading: false,
    envelope: null,
    error: null,
  };
}

function createInitialStateMap(): Record<ConnectorDomain, DomainQueryState> {
  return {
    consulta_entidade: createInitialDomainState(),
    registo_fiscal: createInitialDomainState(),
    registo_automovel: createInitialDomainState(),
    fontes_abertas: createInitialDomainState(),
  };
}

function normalizeConnectorError(err: unknown): NormalizedConnectorError {
  if (err instanceof ApiError) {
    if (err.isTimeout || err.status === 408) {
      const code = normalizeConnectorErrorCode(err.code ?? 'TIMEOUT');
      return {
        code,
        message: getConnectorErrorMessage(code),
        httpStatus: 408,
      };
    }
    if (err.isNetworkError || err.status === 0) {
      const code = normalizeConnectorErrorCode(err.code ?? 'NETWORK_ERROR');
      return {
        code,
        message: getConnectorErrorMessage(code),
        httpStatus: 0,
      };
    }
    if (err.status === 401) {
      return {
        code: 'UNAUTHORIZED',
        message: getConnectorErrorMessage('UNAUTHORIZED'),
        httpStatus: 401,
      };
    }
    if (err.status === 403) {
      return {
        code: 'FORBIDDEN',
        message: getConnectorErrorMessage('FORBIDDEN'),
        httpStatus: 403,
      };
    }
    if (err.status === 400 || err.status === 422) {
      const code = normalizeConnectorErrorCode(err.code ?? 'VALIDATION_ERROR');
      return {
        code,
        message: sanitizeValidationMessage(err.message, getConnectorErrorMessage('VALIDATION_ERROR')),
        httpStatus: err.status,
      };
    }
    if (err.status === 503) {
      const code = normalizeConnectorErrorCode(err.code ?? 'SERVICE_UNAVAILABLE');
      return {
        code,
        message: getConnectorErrorMessage(code),
        httpStatus: 503,
      };
    }
    if (err.code === 'INVALID_ENVELOPE') {
      return {
        code: 'INVALID_ENVELOPE',
        message: getConnectorErrorMessage('INVALID_ENVELOPE'),
        httpStatus: err.status,
      };
    }
    const code = normalizeConnectorErrorCode(err.code ?? `HTTP_${err.status}`);
    return {
      code,
      message: getConnectorErrorMessage(code),
      httpStatus: err.status,
    };
  }
  return {
    code: 'UNKNOWN_ERROR',
    message: getConnectorErrorMessage('UNKNOWN_ERROR'),
  };
}

function statusTextClass(status: ConnectorStatus): string {
  switch (status) {
    case 'LIGADO':
      return 'text-emerald-400';
    case 'SIMULADO':
      return 'text-[#c9a24b]';
    case 'INDISPONIVEL':
      return 'text-zinc-400';
    case 'ERRO':
      return 'text-red-400';
  }
}

const OSINT_PROVIDER_ORDER: OsintProviderId[] = [
  'osm_nominatim',
  'rdap_network',
  'gdelt_events',
  'gleif_entities',
];

const OSINT_MODE_LABELS: Record<OsintProviderMode, string> = {
  disabled: 'DESACTIVADO',
  simulated: 'SIMULADO',
  live: 'LIVE',
};

function osintModeClass(mode: OsintProviderMode): string {
  switch (mode) {
    case 'live':
      return 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30';
    case 'simulated':
      return 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10';
    case 'disabled':
      return 'border-zinc-700 text-zinc-400 bg-zinc-900/60';
  }
}

function osintHealthClass(health: OsintProviderHealth): string {
  switch (health) {
    case 'LIGADO':
    case 'OK':
      return 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30';
    case 'INDISPONIVEL':
      return 'border-zinc-700 text-zinc-400 bg-zinc-900/60';
    case 'ERRO':
      return 'border-red-900/70 text-red-300 bg-red-950/30';
  }
}

export interface ConnectorsPanelProps {
  onOpenWindow?: (type: WindowType, payload?: OperationalWindow['payload']) => void;
}

export function ConnectorsPanel({ onOpenWindow }: ConnectorsPanelProps = {}) {
  const { authenticated, hasPermission } = useAccessControl();
  const canExecute = authenticated && hasPermission('search:execute');
  const canWriteMetadata = authenticated && hasPermission('metadata:write');
  const canCrossLink = authenticated && hasPermission('crosslink:execute');

  const [runtime, setRuntime] = useState<BackendRuntime | null>(null);
  const [connectors, setConnectors] = useState<ConnectorStatusItem[]>([]);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState<NormalizedConnectorError | null>(null);
  const [connectorRuntimeNotice, setConnectorRuntimeNotice] = useState<string | null>(null);
  const [selectedDomain, setSelectedDomain] = useState<ConnectorDomain>('consulta_entidade');
  const [domainStates, setDomainStates] = useState<Record<ConnectorDomain, DomainQueryState>>(
    () => createInitialStateMap(),
  );

  // Additive collapsible OSINT Preview & Triage state (isolated from v1 domain connectors)
  const [osintExpanded, setOsintExpanded] = useState(false);
  const [provenanceExpanded, setProvenanceExpanded] = useState(false);
  const [osintRuntimeNotice, setOsintRuntimeNotice] = useState<string | null>(null);
  const [osintStatus, setOsintStatus] = useState<OsintPreviewStatusResponse | null>(null);
  const [osintLoading, setOsintLoading] = useState(false);
  const [osintError, setOsintError] = useState<NormalizedConnectorError | null>(null);
  const [selectedOsintProvider, setSelectedOsintProvider] =
    useState<OsintProviderId>('osm_nominatim');
  const [osintQueryInput, setOsintQueryInput] = useState('');
  const [osintQueryLoading, setOsintQueryLoading] = useState(false);
  const [osintQueryError, setOsintQueryError] = useState<NormalizedConnectorError | null>(null);
  const [osintLastQuery, setOsintLastQuery] = useState<OsintPreviewQueryResponse | null>(null);

  const [triageState, setTriageState] = useState<OsintPreviewTriageResponse | null>(null);
  const [fastApiTriage, setFastApiTriage] = useState<FastApiTriageResponse | null>(null);
  const [targetDossiers, setTargetDossiers] = useState<FastApiDossierSummary[]>([]);
  const [selectedTargetDossierId, setSelectedTargetDossierId] = useState('');
  const [triageActionReason, setTriageActionReason] = useState('');
  const [triageActionBusyId, setTriageActionBusyId] = useState<string | null>(null);
  const [triageActionNotice, setTriageActionNotice] = useState<string | null>(null);
  const [lastPromotedDossierId, setLastPromotedDossierId] = useState<string | null>(null);
  const [triageLoading, setTriageLoading] = useState(false);
  const [triageUnavailable, setTriageUnavailable] = useState<NormalizedConnectorError | null>(null);
  const [triageError, setTriageError] = useState<NormalizedConnectorError | null>(null);

  const statusSeqRef = useRef(0);
  const querySeqRef = useRef<Record<ConnectorDomain, number>>({
    consulta_entidade: 0,
    registo_fiscal: 0,
    registo_automovel: 0,
    fontes_abertas: 0,
  });

  const clearDomainEnvelopes = useCallback(() => {
    setDomainStates((prev) => ({
      consulta_entidade: { ...prev.consulta_entidade, loading: false, envelope: null },
      registo_fiscal: { ...prev.registo_fiscal, loading: false, envelope: null },
      registo_automovel: { ...prev.registo_automovel, loading: false, envelope: null },
      fontes_abertas: { ...prev.fontes_abertas, loading: false, envelope: null },
    }));
  }, []);

  useEffect(() => {
    if (!canExecute) {
      statusSeqRef.current += 1;
      for (const domain of ALL_DOMAINS) {
        querySeqRef.current[domain] += 1;
      }
      setConnectors([]);
      setStatusError(null);
      setStatusLoading(false);
      setConnectorRuntimeNotice(null);
      setDomainStates(createInitialStateMap());
      setOsintStatus(null);
      setOsintLastQuery(null);
      setOsintError(null);
      setOsintQueryError(null);
      setOsintRuntimeNotice(null);
      setTriageState(null);
      setFastApiTriage(null);
      setTargetDossiers([]);
      setSelectedTargetDossierId('');
      setTriageActionNotice(null);
      setLastPromotedDossierId(null);
      setTriageUnavailable(null);
      setTriageError(null);
    }
    return () => {
      statusSeqRef.current += 1;
      for (const domain of ALL_DOMAINS) {
        querySeqRef.current[domain] += 1;
      }
    };
  }, [canExecute]);

  const loadStatus = useCallback(
    async (forceRefresh = false) => {
      if (!canExecute) return;
      const seq = ++statusSeqRef.current;
      setStatusLoading(true);
      setStatusError(null);
      setConnectorRuntimeNotice(null);
      try {
        const activeRuntime = await fetchBackendRuntime({ forceRefresh });
        if (seq !== statusSeqRef.current) return;
        setRuntime(activeRuntime);
        if (!resolveRouteSupport(activeRuntime).fastapiConnectors) {
          setConnectors([]);
          clearDomainEnvelopes();
          setConnectorRuntimeNotice(
            activeRuntime === 'node-preview'
              ? 'RUNTIME_ROUTE_UNAVAILABLE — As rotas /api/connectors/* pertencem exclusivamente ao backend FastAPI/PostgreSQL. Nenhuma chamada foi disparada neste runtime (node-preview).'
              : 'RUNTIME_UNKNOWN — Não foi possível confirmar o runtime activo via /api/system/status. Chamadas exclusivas a /api/connectors/* retidas (fail-closed).',
          );
          return;
        }
        const res = await apiClient.getConnectorsStatus();
        if (seq !== statusSeqRef.current) return;
        setConnectors(res.connectors);
      } catch (err) {
        if (seq !== statusSeqRef.current) return;
        // Fail-closed: never retain stale LIGADO/SIMULADO statuses after a failed fetch
        setConnectors([]);
        setStatusError(normalizeConnectorError(err));
      } finally {
        if (seq === statusSeqRef.current) {
          setStatusLoading(false);
        }
      }
    },
    [canExecute, clearDomainEnvelopes],
  );

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const loadOsintPreview = useCallback(
    async (forceRefresh = false) => {
      if (!canExecute) return;
      setOsintLoading(true);
      setOsintError(null);
      setOsintRuntimeNotice(null);
      setTriageLoading(true);
      setTriageUnavailable(null);
      setTriageError(null);

      const activeRuntime = await fetchBackendRuntime({ forceRefresh });
      setRuntime(activeRuntime);
      const support = resolveRouteSupport(activeRuntime);
      if (!support.expressPreviewOsint) {
        setOsintStatus(null);
        setTriageState(null);
        setOsintRuntimeNotice(
          activeRuntime === 'fastapi-postgresql'
            ? 'RUNTIME_ROUTE_UNAVAILABLE — As rotas /api/preview/osint/* e /api/preview/triage pertencem exclusivamente ao runtime node-preview. Nenhuma chamada foi disparada neste backend (fastapi-postgresql).'
            : 'RUNTIME_UNKNOWN — Não foi possível confirmar o runtime activo via /api/system/status. Chamadas exclusivas a /api/preview/* retidas (fail-closed).',
        );
        setOsintLoading(false);

        if (support.fastapiOsintAndTriage) {
          const [faTriageRes, faDossiersRes] = await Promise.allSettled([
            apiClient.getTriage({ limit: 25, offset: 0 }),
            apiClient.listDossiers({ limit: 25, offset: 0 }),
          ]);
          if (faTriageRes.status === 'fulfilled') {
            setFastApiTriage(faTriageRes.value);
          } else {
            setFastApiTriage(null);
            const normalized = normalizeConnectorError(faTriageRes.reason);
            if (
              canRenderDemoFallback(normalized.httpStatus, normalized.code) &&
              (normalized.httpStatus === 503 || normalized.code === 'PERSISTENCE_NOT_CONFIGURED')
            ) {
              setTriageUnavailable(normalized);
            } else {
              setTriageError(normalized);
            }
          }
          if (faDossiersRes.status === 'fulfilled') {
            setTargetDossiers(faDossiersRes.value.items);
            setSelectedTargetDossierId((prev) =>
              prev && faDossiersRes.value.items.some((d) => d.dossier_id === prev)
                ? prev
                : (faDossiersRes.value.items[0]?.dossier_id ?? ''),
            );
          } else {
            setTargetDossiers([]);
          }
        } else {
          setFastApiTriage(null);
          setTargetDossiers([]);
        }
        setTriageLoading(false);
        return;
      }

      setFastApiTriage(null);
      setTargetDossiers([]);
      const [statusResult, triageResult] = await Promise.allSettled([
        apiClient.getOsintPreviewStatus(),
        apiClient.getOsintPreviewTriage(),
      ]);

      if (statusResult.status === 'fulfilled') {
        setOsintStatus(statusResult.value);
      } else {
        setOsintStatus(null);
        setOsintError(normalizeConnectorError(statusResult.reason));
      }
      setOsintLoading(false);

      if (triageResult.status === 'fulfilled') {
        setTriageState(triageResult.value);
      } else {
        setTriageState(null);
        const normalized = normalizeConnectorError(triageResult.reason);
        if (
          canRenderDemoFallback(normalized.httpStatus, normalized.code) &&
          (normalized.httpStatus === 503 || normalized.code === 'PERSISTENCE_NOT_CONFIGURED')
        ) {
          setTriageUnavailable(normalized);
        } else {
          setTriageError(normalized);
        }
      }
      setTriageLoading(false);
    },
    [canExecute],
  );

  const handleTriageDecision = useCallback(
    async (itemId: string, action: 'promote' | 'discard') => {
      if (!canWriteMetadata || triageActionBusyId) return;
      if (action === 'promote' && !selectedTargetDossierId.trim()) {
        setTriageError({
          code: 'VALIDATION_ERROR',
          message: 'Seleccione ou indique um dossier destino antes de promover.',
        });
        return;
      }
      setTriageActionBusyId(itemId);
      setTriageActionNotice(null);
      setTriageError(null);
      try {
        const cleanReason = triageActionReason.trim() || undefined;
        if (action === 'promote') {
          await apiClient.promoteTriageItem(itemId, {
            promoted_dossier_id: selectedTargetDossierId.trim(),
            decision_reason: cleanReason,
          });
          setLastPromotedDossierId(selectedTargetDossierId.trim());
          setTriageActionNotice(
            `Item ${itemId} promovido para ${selectedTargetDossierId.trim()} (artefacto/nó/evento criados como NÃO VERIFICADO).`,
          );
        } else {
          await apiClient.discardTriageItem(itemId, {
            decision_reason: cleanReason,
          });
          setTriageActionNotice(`Item ${itemId} descartado com política de retenção.`);
        }
        setTriageActionReason('');
        await loadOsintPreview();
      } catch (err) {
        setTriageError(normalizeConnectorError(err));
      } finally {
        setTriageActionBusyId(null);
      }
    },
    [canWriteMetadata, triageActionBusyId, selectedTargetDossierId, triageActionReason, loadOsintPreview],
  );

  useEffect(() => {
    if (
      osintExpanded &&
      !osintStatus &&
      !osintLoading &&
      !osintError &&
      !osintRuntimeNotice
    ) {
      void loadOsintPreview();
    }
  }, [osintExpanded, osintStatus, osintLoading, osintError, osintRuntimeNotice, loadOsintPreview]);

  const handleOsintQuerySubmit = async (event: FormEvent) => {
    event.preventDefault();
    const activeRuntime = await fetchBackendRuntime();
    setRuntime(activeRuntime);
    if (!resolveRouteSupport(activeRuntime).expressPreviewOsint) {
      setOsintQueryError({
        code: activeRuntime === 'fastapi-postgresql' ? 'RUNTIME_ROUTE_UNAVAILABLE' : 'RUNTIME_UNKNOWN',
        message: 'Consulta /api/preview/osint/* indisponível neste runtime (exclusiva de node-preview).',
      });
      return;
    }
    const trimmed = osintQueryInput.trim();
    if (!trimmed || trimmed.length > 120) {
      setOsintQueryError({
        code: 'VALIDATION_ERROR',
        message: 'Introduza um termo de consulta entre 1 e 120 caracteres.',
      });
      return;
    }
    setOsintQueryLoading(true);
    setOsintQueryError(null);
    setOsintLastQuery(null);
    try {
      const response = await apiClient.queryOsintPreview(selectedOsintProvider, {
        query: trimmed,
        limit: 5,
        correlation_id: generateCorrelationId(),
      });
      setOsintLastQuery(response);
      setProvenanceExpanded(true);
    } catch (err) {
      setOsintQueryError(normalizeConnectorError(err));
    } finally {
      setOsintQueryLoading(false);
    }
  };

  const updateDomainState = useCallback(
    (domain: ConnectorDomain, patch: Partial<DomainQueryState>) => {
      setDomainStates((prev) => ({
        ...prev,
        [domain]: { ...prev[domain], ...patch },
      }));
    },
    [],
  );

  if (!canExecute) {
    return (
      <div className="flex-1 flex flex-col items-center justify-center p-6 text-center text-zinc-400 text-[11px]">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p>Acesso restrito a perfis autenticados com permissão search:execute.</p>
      </div>
    );
  }

  const activeState = domainStates[selectedDomain];
  const activeMeta = connectors.find((c) => c.domain === selectedDomain);

  const connectorRouteSupported = resolveRouteSupport(runtime ?? 'unknown').fastapiConnectors;
  const previewOsintSupported = resolveRouteSupport(runtime ?? 'unknown').expressPreviewOsint;

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const targetDomain = selectedDomain;
    const seq = ++querySeqRef.current[targetDomain];
    const activeRuntime = await fetchBackendRuntime();
    if (seq !== querySeqRef.current[targetDomain]) return;
    setRuntime(activeRuntime);
    if (!resolveRouteSupport(activeRuntime).fastapiConnectors) {
      updateDomainState(targetDomain, {
        loading: false,
        envelope: null,
        error: {
          code: activeRuntime === 'node-preview' ? 'RUNTIME_ROUTE_UNAVAILABLE' : 'RUNTIME_UNKNOWN',
          message: 'Consulta /api/connectors/* indisponível neste runtime (exclusiva de fastapi-postgresql).',
        },
      });
      return;
    }
    const current = domainStates[targetDomain];
    const trimmedQuery = current.query.trim();

    if (!trimmedQuery || trimmedQuery.length > 120) {
      updateDomainState(targetDomain, {
        error: {
          code: 'VALIDATION_ERROR',
          message: 'Introduza um termo de consulta entre 1 e 120 caracteres.',
        },
      });
      return;
    }

    const parsedLimit = Number.parseInt(current.limit, 10);
    if (!Number.isFinite(parsedLimit) || parsedLimit < 1 || parsedLimit > 20) {
      updateDomainState(targetDomain, {
        error: {
          code: 'VALIDATION_ERROR',
          message: 'O limite deve ser um número inteiro entre 1 e 20.',
        },
      });
      return;
    }

    const corrId = current.manualCorrelation
      ? current.correlationId.trim()
      : generateCorrelationId();

    if (current.manualCorrelation && (!corrId || corrId.length > 128)) {
      updateDomainState(targetDomain, {
        error: {
          code: 'VALIDATION_ERROR',
          message: 'correlation_id manual deve ter entre 1 e 128 caracteres.',
        },
      });
      return;
    }

    updateDomainState(targetDomain, {
      loading: true,
      error: null,
      envelope: null,
      correlationId: corrId,
    });

    try {
      const envelope = await apiClient.queryConnector(targetDomain, {
        query: trimmedQuery,
        limit: parsedLimit,
        correlation_id: corrId,
      });
      if (seq !== querySeqRef.current[targetDomain]) return;
      updateDomainState(targetDomain, {
        loading: false,
        envelope,
        error: null,
      });
    } catch (err) {
      if (seq !== querySeqRef.current[targetDomain]) return;
      updateDomainState(targetDomain, {
        loading: false,
        envelope: null,
        error: normalizeConnectorError(err),
      });
    }
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden text-[11px] text-zinc-200">
      {/* Header / Refresh */}
      <div className="flex items-center justify-between px-2.5 py-1.5 border-b border-[#23262c] bg-[#111215] shrink-0">
        <span className="font-mono text-zinc-400">
          Conectores agnósticos ({connectors.length}/{ALL_DOMAINS.length})
        </span>
        <button
          type="button"
          onClick={() => void loadStatus(true)}
          disabled={statusLoading}
          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${statusLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {connectorRuntimeNotice && (
        <div
          role="status"
          className="px-2.5 py-1.5 border-b border-[#23262c] bg-[#1a160f] text-[#e0bd6d] flex items-center gap-1.5 shrink-0 font-mono text-[10px]"
        >
          <Lock className="w-3.5 h-3.5 shrink-0 text-[#c9a24b]" aria-hidden="true" />
          <span>{connectorRuntimeNotice}</span>
        </div>
      )}

      {statusError && (
        <div
          role="alert"
          className="px-2.5 py-1.5 border-b border-[#23262c] bg-[#1a1314] text-red-300 flex items-center gap-1.5 shrink-0"
        >
          <ShieldAlert className="w-3.5 h-3.5 shrink-0 text-red-400" aria-hidden="true" />
          <span className="font-mono text-[10px] shrink-0">{statusError.code}</span>
          <span className="truncate">{statusError.message}</span>
        </div>
      )}

      {/* Domain Status Matrix */}
      <div className="border-b border-[#23262c] max-h-[150px] overflow-auto sinse-scroll shrink-0">
        <table className="w-full text-left border-collapse">
          <thead className="sticky top-0 bg-[#14161a]">
            <tr className="border-b border-[#23262c] text-zinc-500">
              <th className="py-1 px-2.5 font-medium">Domínio</th>
              <th className="py-1 px-2 font-medium">Modo</th>
              <th className="py-1 px-2 font-medium">Estado</th>
              <th className="py-1 px-2 font-medium">Origem</th>
              <th className="py-1 px-2 font-medium text-right">Segredo</th>
            </tr>
          </thead>
          <tbody>
            {ALL_DOMAINS.map((domain) => {
              const item = connectors.find((c) => c.domain === domain);
              const isSelected = selectedDomain === domain;
              return (
                <tr
                  key={domain}
                  onClick={() => setSelectedDomain(domain)}
                  className={`border-b border-[#1c1f24] cursor-pointer transition-colors ${
                    isSelected ? 'bg-zinc-800/60' : 'hover:bg-zinc-800/30'
                  }`}
                >
                  <td className="py-1 px-2.5 font-mono text-zinc-100 whitespace-nowrap">
                    {domain}
                  </td>
                  <td className="py-1 px-2 font-mono text-zinc-400 whitespace-nowrap">
                    {item?.mode ?? '—'}
                  </td>
                  <td
                    className={`py-1 px-2 font-mono whitespace-nowrap ${
                      item ? statusTextClass(item.status) : 'text-zinc-500'
                    }`}
                    title={item ? CONNECTOR_STATUS_DESCRIPTIONS[item.status] : undefined}
                  >
                    {item?.status ?? (statusLoading ? '…' : 'DESCONHECIDO')}
                  </td>
                  <td
                    className="py-1 px-2 font-mono text-zinc-400 truncate max-w-[140px]"
                    title={item?.source_id ?? ''}
                  >
                    {item?.source_id ?? '—'}
                  </td>
                  <td className="py-1 px-2 font-mono text-right whitespace-nowrap text-zinc-400">
                    {item ? (item.has_secret_ref ? 'Sim' : 'Não') : '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Isolated Query Form */}
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="p-2.5 border-b border-[#23262c] space-y-1.5 shrink-0"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-zinc-400">
          <span className="font-mono text-zinc-200">
            {CONNECTOR_LABELS[selectedDomain]} ({selectedDomain})
          </span>
          {activeMeta?.error_code && (
            <span
              className="font-mono text-zinc-400"
              title={getConnectorErrorMessage(activeMeta.error_code)}
            >
              código: {normalizeConnectorErrorCode(activeMeta.error_code)} —{' '}
              {getConnectorErrorMessage(activeMeta.error_code)}
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-[1fr_72px] gap-1.5">
          <input
            type="text"
            value={activeState.query}
            onChange={(e) => updateDomainState(selectedDomain, { query: e.target.value })}
            placeholder="Referência ou termo de consulta…"
            aria-label="Termo de consulta do conector"
            maxLength={120}
            className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
          />
          <input
            type="number"
            min={1}
            max={20}
            value={activeState.limit}
            onChange={(e) => updateDomainState(selectedDomain, { limit: e.target.value })}
            aria-label="Limite de registos"
            title="Limite (1..20)"
            className="h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 font-mono tabular-nums"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <input
            type="text"
            value={activeState.correlationId}
            onChange={(e) =>
              updateDomainState(selectedDomain, {
                correlationId: e.target.value,
                manualCorrelation: true,
              })
            }
            placeholder="correlation_id"
            aria-label="Identificador de correlação"
            maxLength={128}
            className="flex-1 min-w-[140px] h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-[10px] text-zinc-300 font-mono"
          />
          <button
            type="button"
            onClick={() =>
              updateDomainState(selectedDomain, {
                correlationId: generateCorrelationId(),
                manualCorrelation: false,
              })
            }
            className="h-7 px-2 text-[10px] text-zinc-400 border border-[#2c3038] hover:text-zinc-100 hover:bg-zinc-800/60 rounded cursor-pointer whitespace-nowrap"
          >
            Gerar ID
          </button>
          <button
            type="submit"
            disabled={activeState.loading || !connectorRouteSupported}
            title={
              !connectorRouteSupported
                ? 'Rota exclusiva do backend FastAPI/PostgreSQL (/api/connectors/*).'
                : undefined
            }
            className="h-7 px-2.5 font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 disabled:cursor-not-allowed rounded cursor-pointer whitespace-nowrap"
          >
            {activeState.loading ? 'A consultar…' : 'Consultar'}
          </button>
        </div>
      </form>

      {/* Isolated Result / Error View */}
      <div className="flex-1 min-h-0 overflow-auto sinse-scroll p-2.5 space-y-2">
        {activeState.error && (
          <div
            role="alert"
            className="p-2 border border-red-900/60 bg-[#1a1314] rounded space-y-0.5 text-red-300"
          >
            <div className="flex items-center justify-between font-mono text-[10px]">
              <span>{activeState.error.code}</span>
              {activeState.error.httpStatus !== undefined && activeState.error.httpStatus > 0 && (
                <span>HTTP {activeState.error.httpStatus}</span>
              )}
            </div>
            <p className="text-[11px]">{activeState.error.message}</p>
          </div>
        )}

        {activeState.envelope ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-[#23262c]">
              <div className="flex items-center gap-2 font-mono text-[10px]">
                <span
                  className={statusTextClass(activeState.envelope.status)}
                  title={CONNECTOR_STATUS_DESCRIPTIONS[activeState.envelope.status]}
                >
                  {activeState.envelope.status}
                </span>
                <span className="text-zinc-500">{activeState.envelope.source_id}</span>
                <span className="text-zinc-600 tabular-nums">
                  {activeState.envelope.latency_ms.toFixed(1)} ms
                </span>
              </div>
              {activeState.envelope.is_synthetic && (
                <span className="px-1.5 py-0.5 text-[9px] font-mono font-medium tracking-wide bg-[#c9a24b]/15 border border-[#c9a24b]/40 text-[#e0bd6d] rounded">
                  DADOS FICTÍCIOS
                </span>
              )}
            </div>

            <div className="grid grid-cols-[100px_1fr] gap-y-0.5 font-mono text-[10px] text-zinc-400">
              <span className="text-zinc-500">estado</span>
              <span className="text-zinc-300">
                {CONNECTOR_STATUS_DESCRIPTIONS[activeState.envelope.status]}
              </span>
              <span className="text-zinc-500">correlation_id</span>
              <span className="text-zinc-200 break-all">{activeState.envelope.correlation_id}</span>
              <span className="text-zinc-500">contrato</span>
              <span>{activeState.envelope.contract_version}</span>
              <span className="text-zinc-500">obtido em</span>
              <span className="tabular-nums">{activeState.envelope.fetched_at_utc}</span>
              {activeState.envelope.error_code && (
                <>
                  <span className="text-zinc-500">error_code</span>
                  <span className="text-red-400">
                    {normalizeConnectorErrorCode(activeState.envelope.error_code)} —{' '}
                    {getConnectorErrorMessage(activeState.envelope.error_code)}
                  </span>
                </>
              )}
            </div>

            {activeState.envelope.payload !== null ? (
              <pre className="p-2 bg-[#0e0f12] border border-[#23262c] rounded font-mono text-[10px] text-zinc-300 overflow-x-auto whitespace-pre-wrap break-words">
                {JSON.stringify(activeState.envelope.payload, null, 2)}
              </pre>
            ) : (
              <p className="text-zinc-500">Sem payload retornado para este estado.</p>
            )}
          </div>
        ) : (
          !activeState.error && (
            <p className="text-zinc-500">
              Seleccione um domínio e execute uma consulta somente-leitura. O estado é isolado por
              conector e não bloqueia as restantes janelas.
            </p>
          )
        )}

        {/* Collapsible OSINT Providers & Triage Preview Section */}
        <section
          aria-label="Provedores OSINT e Triagem (Preview)"
          className="mt-3 border border-[#23262c] rounded bg-[#101216] overflow-hidden"
        >
          <div className="flex items-center justify-between px-2 py-1.5 bg-[#14161a] border-b border-[#23262c]">
            <button
              type="button"
              onClick={() => setOsintExpanded((prev) => !prev)}
              aria-expanded={osintExpanded}
              className="flex items-center gap-1.5 text-left font-mono text-[10px] text-zinc-200 hover:text-white cursor-pointer"
            >
              {osintExpanded ? (
                <ChevronDown className="w-3.5 h-3.5 text-zinc-400 shrink-0" aria-hidden="true" />
              ) : (
                <ChevronRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" aria-hidden="true" />
              )}
              <span>Provedores OSINT &amp; Triagem (Preview)</span>
              <span className="text-zinc-500">({OSINT_PROVIDER_ORDER.length})</span>
            </button>
            <button
              type="button"
              onClick={() => {
                if (!osintExpanded) setOsintExpanded(true);
                void loadOsintPreview(true);
              }}
              disabled={osintLoading || triageLoading}
              className="inline-flex items-center gap-1 text-[10px] text-zinc-400 hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
              title="Actualizar estado preview OSINT e triagem"
            >
              <RefreshCw
                className={`w-3 h-3 ${osintLoading || triageLoading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Actualizar</span>
            </button>
          </div>

          {osintExpanded && (
            <div className="p-2 space-y-2.5 text-[10px]">
              {/* Server-enforced runtime & storage bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-[#1c1f24] font-mono">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-zinc-500">armazenamento:</span>
                  <span
                    className={`px-1.5 py-0.5 border rounded ${
                      osintStatus?.storageMode === 'in-memory-preview'
                        ? 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
                        : 'border-zinc-700 text-zinc-400 bg-zinc-900/60'
                    }`}
                  >
                    {osintStatus?.storageMode ?? (osintLoading ? 'A carregar…' : 'indisponível')}
                  </span>
                  {osintStatus?.is_synthetic && (
                    <span className="px-1.5 py-0.5 border border-[#c9a24b]/40 bg-[#c9a24b]/10 text-[#e0bd6d] rounded">
                      SINTÉTICO
                    </span>
                  )}
                </div>
                <span className="text-zinc-500">
                  OSINT_LIVE_ENABLED:{' '}
                  <span className="text-zinc-300">
                    {osintStatus ? (osintStatus.liveEnabled ? 'true' : 'false') : '—'}
                  </span>
                </span>
              </div>

              {osintLoading && (
                <p className="text-zinc-400 font-mono">A carregar estado dos provedores OSINT…</p>
              )}

              {osintRuntimeNotice && (
                <div
                  role="status"
                  className="p-2 border border-[#c9a24b]/30 bg-[#1a160f] rounded text-[#e0bd6d] font-mono flex items-start gap-1.5"
                >
                  <Lock className="w-3 h-3 shrink-0 mt-0.5 text-[#c9a24b]" aria-hidden="true" />
                  <span>{osintRuntimeNotice}</span>
                </div>
              )}

              {osintError && (
                <div
                  role="alert"
                  className="p-2 border border-red-900/60 bg-[#1a1314] rounded text-red-300 flex items-center gap-1.5"
                >
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0 text-red-400" aria-hidden="true" />
                  <span className="font-mono shrink-0">{osintError.code}</span>
                  <span className="truncate">{osintError.message}</span>
                </div>
              )}

              {!osintLoading && !osintError && osintStatus && osintStatus.providers.length === 0 && (
                <p className="text-zinc-500 font-mono">Nenhum provedor OSINT devolvido pelo servidor.</p>
              )}

              {/* Provider table with strictly separated mode / health / synthetic badges */}
              {!osintLoading && osintStatus && osintStatus.providers.length > 0 && (
                <div className="border border-[#1c1f24] rounded overflow-x-auto">
                  <table className="w-full text-left border-collapse">
                    <thead className="bg-[#14161a] text-zinc-500">
                      <tr className="border-b border-[#1c1f24]">
                        <th className="py-1 px-2 font-medium">Provedor</th>
                        <th className="py-1 px-2 font-medium">Modo</th>
                        <th className="py-1 px-2 font-medium">Saúde</th>
                        <th className="py-1 px-2 font-medium">Proveniência</th>
                        <th className="py-1 px-2 font-medium">error_code</th>
                      </tr>
                    </thead>
                    <tbody>
                      {osintStatus.providers.map((provider) => {
                        const isSelected = selectedOsintProvider === provider.provider_id;
                        return (
                          <tr
                            key={provider.provider_id}
                            onClick={() => setSelectedOsintProvider(provider.provider_id)}
                            className={`border-b border-[#1c1f24] last:border-b-0 cursor-pointer transition-colors ${
                              isSelected ? 'bg-zinc-800/60' : 'hover:bg-zinc-800/30'
                            }`}
                          >
                            <td className="py-1.5 px-2 font-mono text-zinc-100 whitespace-nowrap">
                              {provider.provider_id}
                            </td>
                            <td className="py-1.5 px-2 whitespace-nowrap">
                              <span
                                className={`inline-block px-1.5 py-0.5 text-[9px] font-mono border rounded ${osintModeClass(provider.mode)}`}
                              >
                                {OSINT_MODE_LABELS[provider.mode]}
                              </span>
                            </td>
                            <td className="py-1.5 px-2 whitespace-nowrap">
                              <span
                                className={`inline-block px-1.5 py-0.5 text-[9px] font-mono border rounded ${osintHealthClass(provider.health)}`}
                              >
                                {provider.health}
                              </span>
                            </td>
                            <td className="py-1.5 px-2 whitespace-nowrap">
                              <span
                                className={`inline-block px-1.5 py-0.5 text-[9px] font-mono border rounded ${
                                  provider.is_synthetic
                                    ? 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
                                    : 'border-zinc-700 text-zinc-400 bg-zinc-900/60'
                                }`}
                              >
                                {provider.is_synthetic ? 'SINTÉTICO' : 'NÃO SINTÉTICO'}
                              </span>
                            </td>
                            <td
                              className="py-1.5 px-2 font-mono text-zinc-400 whitespace-nowrap"
                              title={
                                provider.error_code
                                  ? getConnectorErrorMessage(provider.error_code)
                                  : undefined
                              }
                            >
                              {provider.error_code ?? '—'}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}

              {/* Read-only OSINT preview query (fail-closed) */}
              <form
                onSubmit={(e) => void handleOsintQuerySubmit(e)}
                className="flex flex-wrap items-center gap-1.5"
              >
                <span className="font-mono text-zinc-400">{selectedOsintProvider}:</span>
                <input
                  type="text"
                  value={osintQueryInput}
                  onChange={(e) => setOsintQueryInput(e.target.value)}
                  placeholder="Termo de consulta preview…"
                  aria-label="Termo de consulta OSINT preview"
                  maxLength={120}
                  className="flex-1 min-w-[140px] h-7 px-2 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-zinc-100 placeholder:text-zinc-600 font-mono"
                />
                <button
                  type="submit"
                  disabled={osintQueryLoading || !previewOsintSupported}
                  title={
                    !previewOsintSupported
                      ? 'Rota exclusiva do runtime node-preview (/api/preview/osint/*).'
                      : undefined
                  }
                  className="h-7 px-2.5 font-medium bg-zinc-800 border border-[#2c3038] text-zinc-100 hover:bg-zinc-700 disabled:opacity-50 disabled:cursor-not-allowed rounded cursor-pointer whitespace-nowrap"
                >
                  {osintQueryLoading ? 'A verificar…' : 'Verificar consulta'}
                </button>
              </form>

              {osintQueryError && (
                <div
                  role="alert"
                  className="p-2 border border-red-900/60 bg-[#1a1314] rounded text-red-300 font-mono"
                >
                  {osintQueryError.code} — {osintQueryError.message}
                </div>
              )}

              {osintLastQuery && (
                <div className="p-2 border border-[#23262c] bg-[#0e0f12] rounded space-y-1 font-mono">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-zinc-300">{osintLastQuery.provider_id}</span>
                    <span className={`px-1.5 py-0.5 text-[9px] border rounded ${osintModeClass(osintLastQuery.mode)}`}>
                      {OSINT_MODE_LABELS[osintLastQuery.mode]}
                    </span>
                    <span className={`px-1.5 py-0.5 text-[9px] border rounded ${osintHealthClass(osintLastQuery.health)}`}>
                      {osintLastQuery.health}
                    </span>
                    {osintLastQuery.is_synthetic && (
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                        SINTÉTICO
                      </span>
                    )}
                  </div>
                  <p className="text-zinc-400">
                    {osintLastQuery.error_code
                      ? `${osintLastQuery.error_code} — ${getConnectorErrorMessage(osintLastQuery.error_code)}`
                      : 'Sem erro reportado.'}
                  </p>
                </div>
              )}

              {/* Collapsible Provenance Inspector */}
              {(() => {
                const selectedItem = osintStatus?.providers.find(
                  (p) => p.provider_id === selectedOsintProvider,
                );
                const prov =
                  osintLastQuery?.provider_id === selectedOsintProvider
                    ? osintLastQuery.provenance
                    : selectedItem?.provenance;

                return (
                  <div className="border border-[#1c1f24] rounded bg-[#0e0f12]">
                    <button
                      type="button"
                      onClick={() => setProvenanceExpanded((prev) => !prev)}
                      aria-expanded={provenanceExpanded}
                      className="w-full flex items-center justify-between px-2 py-1.5 font-mono text-zinc-300 hover:text-white cursor-pointer"
                    >
                      <span className="flex items-center gap-1">
                        {provenanceExpanded ? (
                          <ChevronDown className="w-3 h-3 text-zinc-500" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="w-3 h-3 text-zinc-500" aria-hidden="true" />
                        )}
                        <span>Inspector de proveniência ({selectedOsintProvider})</span>
                      </span>
                      <span className="text-zinc-500">
                        {prov ? (prov.live_probe_verified ? 'sonda verificada' : 'sem sonda') : '—'}
                      </span>
                    </button>

                    {provenanceExpanded && (
                      <div className="px-2 pb-2 pt-1 border-t border-[#1c1f24] font-mono">
                        {!prov ? (
                          <p className="text-zinc-500">
                            Sem dados de proveniência carregados para este provedor.
                          </p>
                        ) : (
                          <div className="grid grid-cols-[130px_1fr] gap-y-0.5 text-zinc-400">
                            <span className="text-zinc-500">source_id</span>
                            <span className="text-zinc-200 break-all">{prov.source_id}</span>
                            <span className="text-zinc-500">storage_mode</span>
                            <span className="text-zinc-300">{prov.storage_mode}</span>
                            <span className="text-zinc-500">endpoint_url</span>
                            <span className="text-zinc-300 break-all">
                              {prov.endpoint_url ?? 'rejeitado / inválido'}
                            </span>
                            <span className="text-zinc-500">endpoint_valid</span>
                            <span className="text-zinc-300">
                              {prov.endpoint_valid ? 'Sim' : 'Não'}
                            </span>
                            <span className="text-zinc-500">endpoint_hash</span>
                            <span className="text-zinc-300">{prov.endpoint_hash ?? '—'}</span>
                            <span className="text-zinc-500">live_probe_verified</span>
                            <span className="text-zinc-300">
                              {prov.live_probe_verified ? 'Sim' : 'Não (preview)'}
                            </span>
                            <span className="text-zinc-500">circuit_breaker</span>
                            <span className="text-zinc-500">
                              {selectedItem?.circuit_breaker_state ?? 'não verificado'}
                            </span>
                            <span className="text-zinc-500">cache_entries</span>
                            <span className="text-zinc-500">
                              {selectedItem?.cache_entries ?? 'não verificado'}
                            </span>
                            <span className="text-zinc-500">last_probe_at_utc</span>
                            <span className="text-zinc-500">
                              {prov.last_probe_at_utc ?? 'nunca sondado'}
                            </span>
                            <span className="text-zinc-500">checked_at_utc</span>
                            <span className="text-zinc-300 tabular-nums">
                              {prov.checked_at_utc}
                            </span>
                            {osintLastQuery?.provider_id === selectedOsintProvider && (
                              <>
                                <span className="text-zinc-500">query_hash</span>
                                <span className="text-zinc-300">{osintLastQuery.query_hash}</span>
                              </>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })()}

              {/* Triage / Quarantine Status + Real FastAPI Promotion & Pipeline Handoffs */}
              <div className="p-2 border border-[#1c1f24] rounded bg-[#0e0f12] space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                  <span className="text-zinc-200">
                    Triagem / Quarentena ({fastApiTriage?.total ?? triageState?.total ?? 0})
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-zinc-500">
                      {triageLoading
                        ? 'A carregar…'
                        : triageUnavailable
                          ? 'unavailable'
                          : (fastApiTriage?.storage_mode ?? triageState?.storageMode ?? '—')}
                    </span>
                    {onOpenWindow && canCrossLink && (
                      <button
                        type="button"
                        onClick={() =>
                          onOpenWindow('search', {
                            initialSearchTab: 'crosslink',
                            initialEntityRef: osintQueryInput.trim() || undefined,
                          })
                        }
                        className="px-1.5 py-0.5 text-[9px] border border-[#2c3038] text-zinc-300 hover:text-white hover:border-[#c9a24b]/60 rounded cursor-pointer whitespace-nowrap"
                      >
                        Correlacionar →
                      </button>
                    )}
                    {onOpenWindow && (
                      <button
                        type="button"
                        onClick={() =>
                          onOpenWindow('workspace', {
                            initialDossierId:
                              lastPromotedDossierId || selectedTargetDossierId || undefined,
                          })
                        }
                        className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 hover:bg-[#c9a24b]/20 rounded cursor-pointer whitespace-nowrap"
                      >
                        Abrir Dossiers →
                      </button>
                    )}
                  </div>
                </div>

                {triageActionNotice && (
                  <div
                    role="status"
                    className="p-1.5 border border-emerald-800/60 bg-emerald-950/30 rounded text-emerald-300 font-mono"
                  >
                    {triageActionNotice}
                  </div>
                )}

                {triageUnavailable && (
                  <div className="space-y-1.5">
                    <div
                      role="status"
                      className="p-1.5 border border-[#c9a24b]/30 bg-[#1a160f] rounded text-[#e0bd6d] font-mono flex flex-wrap items-center justify-between gap-2"
                    >
                      <span>{triageUnavailable.code} — {triageUnavailable.message}</span>
                      <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/50 bg-[#c9a24b]/10 rounded whitespace-nowrap">
                        {DEMO_MODE_BANNER}
                      </span>
                    </div>
                    <ul className="divide-y divide-[#1c1f24] border border-[#1c1f24] rounded bg-[#101216]">
                      {DEMO_FALLBACK_TRIAGE.map((item) => (
                        <li key={item.id} className="px-2 py-1.5 space-y-0.5">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="text-zinc-200 font-medium">{item.title}</span>
                            <span className="px-1 py-0.5 text-[9px] font-mono border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                              {item.source_badge}
                            </span>
                          </div>
                          <p className="text-zinc-400">{item.summary}</p>
                          <p className="text-[9px] font-mono text-zinc-500">
                            {item.source_id} · {item.provenance} · {item.fetched_at_utc}
                          </p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {triageError && (
                  <div
                    role="alert"
                    className="p-1.5 border border-red-900/60 bg-[#1a1314] rounded text-red-300 font-mono"
                  >
                    {triageError.code} — {triageError.message}
                  </div>
                )}

                {fastApiTriage && fastApiTriage.items.length > 0 && (
                  <div className="space-y-1.5">
                    {fastApiTriage.actionsEnabled && canWriteMetadata && (
                      <div className="flex flex-wrap items-center gap-1.5 font-mono">
                        {targetDossiers.length > 0 ? (
                          <select
                            aria-label="Dossier destino para promoção"
                            value={selectedTargetDossierId}
                            onChange={(e) => setSelectedTargetDossierId(e.target.value)}
                            className="h-6 px-1.5 text-[10px] bg-[#14161a] border border-[#2c3038] rounded text-zinc-100"
                          >
                            {targetDossiers.map((dos) => (
                              <option key={dos.dossier_id} value={dos.dossier_id}>
                                {dos.dossier_id} — {dos.title}
                              </option>
                            ))}
                          </select>
                        ) : (
                          <input
                            type="text"
                            value={selectedTargetDossierId}
                            onChange={(e) => setSelectedTargetDossierId(e.target.value)}
                            placeholder="ID dossier destino"
                            className="h-6 px-1.5 text-[10px] bg-[#14161a] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600"
                          />
                        )}
                        <input
                          type="text"
                          value={triageActionReason}
                          onChange={(e) => setTriageActionReason(e.target.value)}
                          placeholder="Motivo decisão (opcional)"
                          maxLength={280}
                          className="flex-1 min-w-[140px] h-6 px-1.5 text-[10px] bg-[#14161a] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600"
                        />
                      </div>
                    )}
                    <ul className="divide-y divide-[#1c1f24] border border-[#1c1f24] rounded bg-[#101216]">
                      {fastApiTriage.items.map((raw) => {
                        const itemId = String(raw.item_id ?? raw.id ?? '');
                        const providerId = String(raw.provider_id ?? 'osint');
                        const sourceId = String(raw.source_id ?? '—');
                        const status = String(raw.triage_status ?? 'QUARANTINED');
                        const corrId = String(raw.correlation_id ?? '');
                        const promotedId = raw.promoted_dossier_id ? String(raw.promoted_dossier_id) : null;
                        const canAct =
                          Boolean(fastApiTriage.actionsEnabled) &&
                          canWriteMetadata &&
                          status === 'QUARANTINED' &&
                          Boolean(itemId);
                        const busy = triageActionBusyId === itemId;
                        return (
                          <li key={itemId} className="px-2 py-1.5 space-y-1 font-mono">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-zinc-100">{itemId}</span>
                              <div className="flex items-center gap-1">
                                <span className="px-1 py-0.5 text-[9px] border border-zinc-700 text-zinc-300 rounded">
                                  {status}
                                </span>
                                {raw.is_synthetic === true && (
                                  <span className="px-1 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                                    SINTÉTICO
                                  </span>
                                )}
                              </div>
                            </div>
                            <p className="text-[9px] text-zinc-400">
                              {providerId} · {sourceId} · corr: {corrId || '—'}
                              {promotedId ? ` · promovido para ${promotedId}` : ''}
                            </p>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <button
                                type="button"
                                disabled={!canAct || busy}
                                onClick={() => void handleTriageDecision(itemId, 'promote')}
                                className="h-6 px-2 text-[9px] border border-emerald-700/60 text-emerald-300 bg-emerald-950/30 hover:bg-emerald-900/40 disabled:opacity-45 disabled:cursor-not-allowed rounded cursor-pointer"
                              >
                                {busy ? 'A processar…' : 'Promover'}
                              </button>
                              <button
                                type="button"
                                disabled={!canAct || busy}
                                onClick={() => void handleTriageDecision(itemId, 'discard')}
                                className="h-6 px-2 text-[9px] border border-[#2c3038] text-zinc-300 hover:bg-zinc-800/60 disabled:opacity-45 disabled:cursor-not-allowed rounded cursor-pointer"
                              >
                                Descartar
                              </button>
                              {promotedId && onOpenWindow && (
                                <button
                                  type="button"
                                  onClick={() =>
                                    onOpenWindow('workspace', { initialDossierId: promotedId })
                                  }
                                  className="h-6 px-2 text-[9px] border border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10 hover:bg-[#c9a24b]/20 rounded cursor-pointer"
                                >
                                  Ver Dossier →
                                </button>
                              )}
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                )}

                {!triageLoading &&
                  !triageUnavailable &&
                  !triageError &&
                  ((fastApiTriage && fastApiTriage.items.length === 0) ||
                    (!fastApiTriage && triageState && triageState.items.length === 0)) && (
                    <p className="text-zinc-500">
                      Fila vazia (sem ingestão externa activa nem itens sintéticos fabricados).
                    </p>
                  )}

                {(!fastApiTriage || fastApiTriage.items.length === 0) && (
                  <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                    <button
                      type="button"
                      disabled
                      title={
                        fastApiTriage?.actionsDisabledReason ??
                        triageState?.actionsDisabledReason ??
                        'Acção bloqueada: sem persistência homologada nem validação ABAC.'
                      }
                      className="h-6 px-2 text-[10px] font-mono border border-[#2c3038] text-zinc-500 bg-zinc-900/60 rounded cursor-not-allowed opacity-60"
                    >
                      Promover
                    </button>
                    <button
                      type="button"
                      disabled
                      title={
                        fastApiTriage?.actionsDisabledReason ??
                        triageState?.actionsDisabledReason ??
                        'Acção bloqueada: sem persistência homologada nem validação ABAC.'
                      }
                      className="h-6 px-2 text-[10px] font-mono border border-[#2c3038] text-zinc-500 bg-zinc-900/60 rounded cursor-not-allowed opacity-60"
                    >
                      Descartar
                    </button>
                    <span className="text-[10px] text-zinc-500">
                      {fastApiTriage?.actionsDisabledReason ??
                        triageState?.actionsDisabledReason ??
                        'Promoção e descarte desactivados (não-persistente / não-homologado).'}
                    </span>
                  </div>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
