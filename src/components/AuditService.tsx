import { useCallback, useEffect, useRef, useState } from 'react';
import { Lock, RefreshCw } from 'lucide-react';
import { ApiError } from '../api/client';
import { auditService } from '../services/auditService';
import { useAccessControl } from './AccessControl';
import type { AuditEvent } from '../types/sinse';

type OutcomeFilter = 'ALL' | 'ALLOWED' | 'DENIED' | 'INFO';
export type AuditScope = 'operational' | 'admin';

/**
 * Secondary client-side defense-in-depth display filter matching the server-enforced scope.
 * Security boundary lives strictly on GET /api/audit (session actor + explicit audit:read:global).
 */
export function scopeAuditEvents(
  events: AuditEvent[],
  scope: AuditScope,
  actorIdentifier?: string | null,
): AuditEvent[] {
  if (scope === 'admin') return events;
  const actor = actorIdentifier?.trim().toLowerCase();
  if (!actor) return [];
  return events.filter((ev) => ev.actor.trim().toLowerCase() === actor);
}

export function AuditServiceView({
  scope = 'operational',
}: {
  scope?: AuditScope;
} = {}) {
  const { authenticated, user, hasPermission } = useAccessControl();
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [filter, setFilter] = useState<OutcomeFilter>('ALL');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  const canReadScope =
    authenticated &&
    hasPermission('audit:read') &&
    (scope === 'operational' || hasPermission('audit:read:global'));

  const loadEvents = useCallback(async () => {
    const seq = ++requestSeqRef.current;
    if (!canReadScope) {
      setEvents([]);
      setTotal(0);
      setError(null);
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await auditService.fetchEvents(100, scope);
      if (seq !== requestSeqRef.current) return;
      if (data.scope && data.scope !== scope) {
        // Fail-closed if server response scope does not match requested scope
        setEvents([]);
        setTotal(0);
        setError('Âmbito de auditoria inesperado devolvido pelo servidor.');
        return;
      }
      setEvents(data.events);
      setTotal(typeof data.total === 'number' ? data.total : data.events.length);
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      // Fail-closed: never retain stale logs as current on refresh error / 401 / 403 / 503
      setEvents([]);
      setTotal(0);
      setError(err instanceof ApiError ? err.message : 'Erro ao consultar auditoria.');
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  }, [canReadScope, scope]);

  useEffect(() => {
    requestSeqRef.current += 1;
    if (!canReadScope) {
      setEvents([]);
      setTotal(0);
      setError(null);
      setLoading(false);
      return;
    }
    setEvents([]);
    setTotal(0);
    setFilter('ALL');
    void loadEvents();
    return () => {
      requestSeqRef.current += 1;
    };
  }, [authenticated, user?.id, user?.identifier, user?.permissions, scope, canReadScope, loadEvents]);

  if (!authenticated || !hasPermission('audit:read')) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-6 text-center text-zinc-400">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p className="text-xs">Acesso restrito a perfis com permissão de auditoria.</p>
      </div>
    );
  }

  if (scope === 'admin' && !hasPermission('audit:read:global')) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-6 text-center text-zinc-400">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p className="text-xs">
          Leitura global de auditoria requer permissão explícita (audit:read:global).
        </p>
      </div>
    );
  }

  const scopedEvents = scopeAuditEvents(events, scope, user?.identifier);
  const visibleEvents =
    filter === 'ALL' ? scopedEvents : scopedEvents.filter((e) => e.outcome === filter);

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200" data-audit-scope={scope}>
      <div className="flex items-center justify-between gap-2 px-3 py-2 border-b border-[#23262c] shrink-0">
        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <span className="font-mono text-[10px] text-zinc-400 whitespace-nowrap">
            {scope === 'operational'
              ? 'Escopo operacional · minha actividade'
              : 'Escopo administrativo · trilha global'}
          </span>
          <span className="text-zinc-700" aria-hidden="true">·</span>
          <span className="font-mono text-[10px] text-zinc-500 whitespace-nowrap tabular-nums">
            {visibleEvents.length} / {total}
          </span>
          <span className="text-zinc-700" aria-hidden="true">·</span>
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

      {scope === 'operational' && (
        <div className="px-3 py-1.5 text-[10px] font-mono text-zinc-500 border-b border-[#23262c] bg-[#111215]">
          Filtragem por actor imposta no servidor (âmbito operacional · sessão autenticada).
        </div>
      )}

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
