import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import {
  CONNECTOR_STATUS_DESCRIPTIONS,
  getConnectorErrorMessage,
  normalizeConnectorErrorCode,
  sanitizeValidationMessage,
} from '../api/connectorErrors';
import { useAccessControl } from './AccessControl';
import type {
  ConnectorDomain,
  ConnectorEnvelope,
  ConnectorStatus,
  ConnectorStatusItem,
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

export function ConnectorsPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const canExecute = authenticated && hasPermission('search:execute');

  const [connectors, setConnectors] = useState<ConnectorStatusItem[]>([]);
  const [statusLoading, setStatusLoading] = useState(false);
  const [statusError, setStatusError] = useState<NormalizedConnectorError | null>(null);
  const [selectedDomain, setSelectedDomain] = useState<ConnectorDomain>('consulta_entidade');
  const [domainStates, setDomainStates] = useState<Record<ConnectorDomain, DomainQueryState>>(
    () => createInitialStateMap(),
  );

  const loadStatus = useCallback(async () => {
    if (!canExecute) return;
    setStatusLoading(true);
    setStatusError(null);
    try {
      const res = await apiClient.getConnectorsStatus();
      setConnectors(res.connectors);
    } catch (err) {
      setStatusError(normalizeConnectorError(err));
    } finally {
      setStatusLoading(false);
    }
  }, [canExecute]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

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

  const handleSubmit = async (event: FormEvent) => {
    event.preventDefault();
    const targetDomain = selectedDomain;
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
      updateDomainState(targetDomain, {
        loading: false,
        envelope,
        error: null,
      });
    } catch (err) {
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
          Conectores agnósticos ({connectors.length || ALL_DOMAINS.length})
        </span>
        <button
          type="button"
          onClick={() => void loadStatus()}
          disabled={statusLoading}
          className="inline-flex items-center gap-1 text-zinc-400 hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${statusLoading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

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
            disabled={activeState.loading}
            className="h-7 px-2.5 font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded cursor-pointer whitespace-nowrap"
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
      </div>
    </div>
  );
}
