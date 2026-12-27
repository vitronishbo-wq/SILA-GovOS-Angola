import { useCallback, useEffect, useRef, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiClient } from '../api/client';
import { useAccessControl } from './AccessControl';
import type { SystemStatusData } from '../types/sinse';

export type SystemStatusScope = 'operational' | 'admin';

export interface StatusFieldEntry {
  label: string;
  value: string | number;
  mono?: boolean;
  tabular?: boolean;
  className?: string;
}

/**
 * Returns strictly verified operational status fields with zero admin diagnostics,
 * IDP internals, or persistence configuration details.
 */
export function getOperationalStatusEntries(status: SystemStatusData): StatusFieldEntry[] {
  return [
    { label: 'Serviço', value: status.service, mono: true, className: 'text-zinc-100' },
    { label: 'Designação legal', value: status.legalDesignation, className: 'text-zinc-200' },
    { label: 'Referência jurídica', value: status.legalReference, className: 'text-zinc-300' },
    {
      label: 'Contrato de API',
      value: `v${status.apiContractVersion}`,
      mono: true,
      tabular: true,
      className: 'text-zinc-200',
    },
    { label: 'Runtime activo', value: status.runtime, mono: true, className: 'text-zinc-300' },
    {
      label: 'Tempo activo (s)',
      value: status.uptimeSeconds,
      mono: true,
      tabular: true,
      className: 'text-zinc-200',
    },
    {
      label: 'Relógio do servidor',
      value: status.serverTime,
      mono: true,
      tabular: true,
      className: 'text-zinc-400',
    },
  ];
}

interface SystemStatusBarProps {
  onOpenDetails: () => void;
  openWindowCount: number;
}

export function SystemStatus({ onOpenDetails, openWindowCount }: SystemStatusBarProps) {
  const { authenticated } = useAccessControl();
  const [status, setStatus] = useState<SystemStatusData | null>(null);
  const [reachable, setReachable] = useState<boolean | null>(null);
  const requestSeqRef = useRef(0);

  const fetchStatus = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    try {
      const data = await apiClient.getSystemStatus();
      if (seq !== requestSeqRef.current) return;
      setStatus(data);
      setReachable(true);
    } catch {
      if (seq !== requestSeqRef.current) return;
      setStatus(null);
      setReachable(false);
    }
  }, []);

  useEffect(() => {
    void fetchStatus();
    return () => {
      requestSeqRef.current += 1;
    };
  }, [fetchStatus, authenticated]);

  return (
    <footer
      id="system-status-bar"
      className="h-7 shrink-0 px-3 flex items-center justify-between gap-4 bg-[#111215] border-t border-[#23262c] font-mono text-[10px] text-zinc-500 select-none z-40"
    >
      <div className="flex items-center gap-2.5 min-w-0 truncate">
        <button
          type="button"
          onClick={onOpenDetails}
          className="text-zinc-400 hover:text-zinc-100 transition-colors cursor-pointer whitespace-nowrap"
          title="Ver estado técnico mínimo"
        >
          {reachable === null
            ? 'API: a verificar'
            : reachable
              ? `API: ${status?.apiContractVersion ?? 'activa'}`
              : 'API: indisponível'}
        </button>
        <span className="text-zinc-700" aria-hidden="true">·</span>
        <span className="whitespace-nowrap">
          Sessão: {authenticated ? 'autenticada' : 'não iniciada'}
        </span>
        {openWindowCount > 0 && (
          <>
            <span className="text-zinc-700 hidden sm:inline" aria-hidden="true">·</span>
            <span className="tabular-nums hidden sm:inline whitespace-nowrap">
              Janelas: {openWindowCount}
            </span>
          </>
        )}
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        <span className="hidden md:inline whitespace-nowrap">DP n.º 114/19</span>
        <span className="text-zinc-700 hidden md:inline" aria-hidden="true">·</span>
        <span className="whitespace-nowrap text-zinc-400">
          {reachable === null
            ? 'runtime: a verificar'
            : reachable
              ? status?.runtime ?? 'unknown'
              : 'runtime: indisponível'}
        </span>
      </div>
    </footer>
  );
}

export function SystemStatusView({
  scope = 'admin',
}: {
  scope?: SystemStatusScope;
} = {}) {
  const { authenticated } = useAccessControl();
  const [status, setStatus] = useState<SystemStatusData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  const load = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getSystemStatus();
      if (seq !== requestSeqRef.current) return;
      setStatus(data);
    } catch {
      if (seq !== requestSeqRef.current) return;
      // Fail-closed: never retain stale status data when refresh fails
      setStatus(null);
      setError('Estado do sistema indisponível: não foi possível contactar a API.');
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void load();
    return () => {
      requestSeqRef.current += 1;
    };
  }, [load, authenticated]);

  const operationalEntries = status ? getOperationalStatusEntries(status) : [];

  return (
    <div
      className="h-full flex flex-col text-xs text-zinc-200 sinse-scroll overflow-y-auto"
      data-status-scope={scope}
    >
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c]">
        <span className="font-medium text-zinc-300">
          {scope === 'operational'
            ? 'Estado Operacional Verificável'
            : 'Estado Técnico Verificável'}
        </span>
        <button
          type="button"
          disabled={loading}
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 disabled:opacity-50 disabled:cursor-not-allowed rounded transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Verificar</span>
        </button>
      </div>

      <div className="p-4 space-y-4">
        {error && (
          <p role="alert" className="text-[11px] text-red-400">
            {error}
          </p>
        )}

        {status && scope === 'operational' && (
          <div className="grid grid-cols-[150px_1fr] gap-y-2 text-[11px]">
            {operationalEntries.map((entry) => (
              <div key={entry.label} className="contents">
                <span className="text-zinc-500">{entry.label}</span>
                <span
                  className={`${entry.mono ? 'font-mono ' : ''}${entry.tabular ? 'tabular-nums ' : ''}${entry.className ?? 'text-zinc-200'}`}
                >
                  {entry.value}
                </span>
              </div>
            ))}
          </div>
        )}

        {status && scope === 'admin' && (
          <div className="grid grid-cols-[150px_1fr] gap-y-2 text-[11px]">
            <span className="text-zinc-500">Serviço</span>
            <span className="font-mono text-zinc-100">{status.service}</span>

            <span className="text-zinc-500">Designação legal</span>
            <span className="text-zinc-200">{status.legalDesignation}</span>

            <span className="text-zinc-500">Referência jurídica</span>
            <span className="text-zinc-300">{status.legalReference}</span>

            <span className="text-zinc-500">Contrato de API</span>
            <span className="font-mono text-zinc-200 tabular-nums">v{status.apiContractVersion}</span>

            <span className="text-zinc-500">Runtime activo</span>
            <span className="font-mono text-zinc-300">{status.runtime}</span>

            <span className="text-zinc-500">Persistência activa</span>
            <span className="font-mono text-zinc-300">{status.activePersistence}</span>

            <span className="text-zinc-500">Dossiers / Triagem (0005)</span>
            <span className="font-mono text-zinc-300">
              {status.dossiersStorageEnabled ? 'activo (durável)' : 'desactivado (DOSSIERS_STORAGE_ENABLED=false)'}
            </span>

            <span className="text-zinc-500">Alvo de migração</span>
            <span className="font-mono text-zinc-300">{status.persistenceTarget}</span>

            <span className="text-zinc-500">Identidade actual</span>
            <span className="font-mono text-zinc-300">{status.identityMode}</span>

            <span className="text-zinc-500">Identidade futura</span>
            <span className="font-mono text-zinc-300">{status.futureIdentityProvider}</span>

            <span className="text-zinc-500">Tempo activo (s)</span>
            <span className="font-mono text-zinc-200 tabular-nums">{status.uptimeSeconds}</span>

            <span className="text-zinc-500">Relógio do servidor</span>
            <span className="font-mono text-zinc-400 tabular-nums">{status.serverTime}</span>

            {typeof status.activeSessions === 'number' && (
              <>
                <span className="text-zinc-500">Sessões activas</span>
                <span className="font-mono text-zinc-200 tabular-nums">{status.activeSessions}</span>
              </>
            )}

            {typeof status.registeredAccounts === 'number' && (
              <>
                <span className="text-zinc-500">Contas registadas</span>
                <span className="font-mono text-zinc-200 tabular-nums">{status.registeredAccounts}</span>
              </>
            )}
          </div>
        )}

        <p className="pt-3 border-t border-[#23262c] text-[11px] text-zinc-500 leading-relaxed">
          {scope === 'operational'
            ? 'Resumo operacional obtido directamente da API do sistema.'
            : 'Ambiente de fundação sem dados operacionais reais nem informação classificada. A arquitectura portátil encontra-se preparada para Python/FastAPI, PostgreSQL/PostGIS e Alembic.'}
        </p>
      </div>
    </div>
  );
}
