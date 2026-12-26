import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { apiClient } from '../api/client';
import { useAccessControl } from './AccessControl';
import type { SystemStatusData } from '../types/sinse';

interface SystemStatusBarProps {
  onOpenDetails: () => void;
  openWindowCount: number;
}

export function SystemStatus({ onOpenDetails, openWindowCount }: SystemStatusBarProps) {
  const { authenticated } = useAccessControl();
  const [status, setStatus] = useState<SystemStatusData | null>(null);
  const [reachable, setReachable] = useState<boolean | null>(null);

  const fetchStatus = useCallback(async () => {
    try {
      const data = await apiClient.getSystemStatus();
      setStatus(data);
      setReachable(true);
    } catch {
      setReachable(false);
    }
  }, []);

  useEffect(() => {
    void fetchStatus();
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

export function SystemStatusView() {
  const { authenticated } = useAccessControl();
  const [status, setStatus] = useState<SystemStatusData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getSystemStatus();
      setStatus(data);
    } catch {
      setError('Não foi possível contactar a API do sistema.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, authenticated]);

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 sinse-scroll overflow-y-auto">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c]">
        <span className="font-medium text-zinc-300">Estado Técnico Verificável</span>
        <button
          type="button"
          onClick={() => void load()}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Verificar</span>
        </button>
      </div>

      <div className="p-4 space-y-4">
        {error && <p className="text-[11px] text-red-400">{error}</p>}

        {status && (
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
          Ambiente de fundação sem dados operacionais reais nem informação classificada.
          A arquitectura portátil encontra-se preparada para Python/FastAPI, PostgreSQL/PostGIS e Alembic.
        </p>
      </div>
    </div>
  );
}
