import { useCallback, useEffect, useState } from 'react';
import { Lock, RefreshCw } from 'lucide-react';
import { ApiError } from '../api/client';
import { auditService } from '../services/auditService';
import { useAccessControl } from './AccessControl';
import type { AuditEvent } from '../types/sinse';

type OutcomeFilter = 'ALL' | 'ALLOWED' | 'DENIED' | 'INFO';

export function AuditServiceView() {
  const { authenticated, hasPermission } = useAccessControl();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [filter, setFilter] = useState<OutcomeFilter>('ALL');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    if (!authenticated || !hasPermission('audit:read')) {
      setEvents([]);
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await auditService.fetchEvents(100);
      setEvents(data.events);
    } catch (err) {
      // Fail-closed: never retain stale logs as current on refresh error / 401 / 403 / 503
      setEvents([]);
      setError(err instanceof ApiError ? err.message : 'Erro ao consultar auditoria.');
    } finally {
      setLoading(false);
    }
  }, [authenticated, hasPermission]);

  useEffect(() => {
    if (!authenticated || !hasPermission('audit:read')) {
      setEvents([]);
      setError(null);
      return;
    }
    void loadEvents();
  }, [authenticated, hasPermission, loadEvents]);

  if (!authenticated || !hasPermission('audit:read')) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-6 text-center text-zinc-400">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p className="text-xs">Acesso restrito a perfis com permissão de auditoria.</p>
      </div>
    );
  }

  const visibleEvents = filter === 'ALL' ? events : events.filter((e) => e.outcome === filter);

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200">
      <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-[#23262c] shrink-0">
        <div className="flex items-center gap-1">
          {(['ALL', 'ALLOWED', 'DENIED', 'INFO'] as const).map((key) => {
            const label =
              key === 'ALL' ? 'Todos' : key === 'ALLOWED' ? 'Permitidos' : key === 'DENIED' ? 'Negados' : 'Info';
            return (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(key)}
                className={`px-2 py-1 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
                  filter === key
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-500 hover:text-zinc-300 hover:bg-zinc-800/40'
                }`}
              >
                {label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          disabled={loading}
          onClick={() => void loadEvents()}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 disabled:opacity-50 disabled:cursor-not-allowed rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {error && (
        <div className="px-3 py-2 text-[11px] text-red-400 border-b border-[#23262c]">{error}</div>
      )}

      <div className="flex-1 overflow-auto sinse-scroll">
        {visibleEvents.length === 0 ? (
          <div className="h-full flex items-center justify-center p-6 text-[11px] text-zinc-500">
            Sem eventos registados para o filtro seleccionado.
          </div>
        ) : (
          <table className="w-full text-left border-collapse text-[11px]">
            <thead className="sticky top-0 bg-[#14161a] z-10">
              <tr className="border-b border-[#23262c] text-zinc-500">
                <th className="py-1.5 px-3 font-medium whitespace-nowrap">Data/Hora</th>
                <th className="py-1.5 px-3 font-medium whitespace-nowrap">Evento</th>
                <th className="py-1.5 px-3 font-medium whitespace-nowrap">Actor</th>
                <th className="py-1.5 px-3 font-medium whitespace-nowrap">Estado</th>
                <th className="py-1.5 px-3 font-medium whitespace-nowrap">Detalhe</th>
              </tr>
            </thead>
            <tbody>
              {visibleEvents.map((ev) => (
                <tr
                  key={ev.id}
                  className="border-b border-[#1c1f24] hover:bg-zinc-800/30 transition-colors"
                >
                  <td className="py-1.5 px-3 font-mono text-zinc-400 whitespace-nowrap tabular-nums">
                    {auditService.formatTimestamp(ev.timestamp)}
                  </td>
                  <td className="py-1.5 px-3 font-mono text-zinc-200 whitespace-nowrap">{ev.event}</td>
                  <td className="py-1.5 px-3 font-mono text-zinc-300 whitespace-nowrap">{ev.actor}</td>
                  <td
                    className={`py-1.5 px-3 font-mono whitespace-nowrap ${
                      ev.outcome === 'ALLOWED'
                        ? 'text-emerald-400'
                        : ev.outcome === 'DENIED'
                          ? 'text-red-400'
                          : 'text-zinc-400'
                    }`}
                  >
                    {ev.outcome}
                  </td>
                  <td className="py-1.5 px-3 text-zinc-400 max-w-xs truncate" title={ev.detail}>
                    {ev.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
