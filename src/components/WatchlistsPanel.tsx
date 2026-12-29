import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  Bell,
  Check,
  Edit3,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import { ApiError, apiClient } from '../api/client';
import {
  fetchBackendRuntime,
  resolveRouteSupport,
  type BackendRuntime,
} from '../api/runtime';
import { useAccessControl } from './AccessControl';
import type {
  AlertStatus,
  WatchlistAlertRecord,
  WatchlistEntityType,
  WatchlistRecord,
  WatchlistSeverity,
  WatchlistStatus,
} from '../types/sinse';

type DeliveryState = 'ACTIVO' | 'PAUSADO' | 'PROCESSAMENTO' | 'ENTREGUE' | 'BLOQUEADO' | 'ERRO';
type PanelTab = 'watchlists' | 'alerts';

const POLL_BASE_MS = 5000;
const BACKOFF_INITIAL_MS = 2000;
const BACKOFF_MAX_MS = 30000;

function statusTone(status: DeliveryState): string {
  switch (status) {
    case 'ACTIVO':
    case 'ENTREGUE':
      return 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30';
    case 'PAUSADO':
      return 'border-zinc-700 text-zinc-400 bg-zinc-900/60';
    case 'PROCESSAMENTO':
      return 'border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10';
    case 'BLOQUEADO':
      return 'border-amber-800/70 text-amber-300 bg-amber-950/30';
    case 'ERRO':
      return 'border-red-800/70 text-red-300 bg-red-950/30';
  }
}

function severityTone(severity: WatchlistSeverity): string {
  switch (severity) {
    case 'HIGH':
      return 'text-red-300 border-red-900/70 bg-red-950/30';
    case 'MEDIUM':
      return 'text-[#e0bd6d] border-[#c9a24b]/40 bg-[#c9a24b]/10';
    case 'LOW':
      return 'text-zinc-400 border-zinc-700 bg-zinc-900/50';
  }
}

export function WatchlistsPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const canRead = authenticated && hasPermission('metadata:read');
  const canWrite = authenticated && hasPermission('metadata:write');

  const [tab, setTab] = useState<PanelTab>('watchlists');
  const [runtime, setRuntime] = useState<BackendRuntime | null>(null);
  const [deliveryState, setDeliveryState] = useState<DeliveryState>('PROCESSAMENTO');
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [pollingEnabled, setPollingEnabled] = useState(true);
  const [cursor, setCursor] = useState(0);
  const [highWaterSeq, setHighWaterSeq] = useState(0);
  const [retryInMs, setRetryInMs] = useState<number | null>(null);

  const [watchlists, setWatchlists] = useState<WatchlistRecord[]>([]);
  const [wlFilterStatus, setWlFilterStatus] = useState<WatchlistStatus | 'ALL'>('ALL');
  const [wlQuery, setWlQuery] = useState('');
  const [alertFilterStatus, setAlertFilterStatus] = useState<AlertStatus | 'ALL'>('ALL');
  const [alertsById, setAlertsById] = useState<Map<string, WatchlistAlertRecord>>(() => new Map());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);

  // Compact inline form fields
  const [formName, setFormName] = useState('');
  const [formKeywords, setFormKeywords] = useState('');
  const [formEntityType, setFormEntityType] = useState<WatchlistEntityType>('');
  const [formScope, setFormScope] = useState<'all' | 'documents' | 'events' | 'metadata'>('all');
  const [formSeverity, setFormSeverity] = useState<WatchlistSeverity>('MEDIUM');
  const [formInterval, setFormInterval] = useState('30');
  const [formError, setFormError] = useState<string | null>(null);
  const [formSubmitting, setFormSubmitting] = useState(false);

  const [clearanceCeiling, setClearanceCeiling] = useState<string>('PUBLICO');
  const [clearanceLockedReason, setClearanceLockedReason] = useState<string>('CLEARANCE_PROVIDER_UNCONFIGURED');

  const createRequestIdRef = useRef<string>('');
  const cursorRef = useRef(0);
  const seenDedupeKeysRef = useRef<Set<string>>(new Set());
  const backoffAttemptRef = useRef(0);
  const pollTimerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const stoppedForAuthRef = useRef(false);

  const clearPollTimer = useCallback(() => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }, []);

  const resetForm = useCallback(() => {
    setFormName('');
    setFormKeywords('');
    setFormEntityType('');
    setFormScope('all');
    setFormSeverity('MEDIUM');
    setFormInterval('30');
    setFormError(null);
    setEditingId(null);
    createRequestIdRef.current = '';
    setFormOpen(false);
  }, []);

  const openCreateForm = useCallback(() => {
    resetForm();
    createRequestIdRef.current =
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? `ui-${crypto.randomUUID()}`
        : `ui-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
    setFormOpen(true);
  }, [resetForm]);

  const loadWatchlists = useCallback(async () => {
    if (!canRead) {
      setDeliveryState('BLOQUEADO');
      setStatusMessage('Permissão metadata:read necessária.');
      return;
    }
    try {
      const res = await apiClient.listWatchlists({
        status: wlFilterStatus === 'ALL' ? undefined : wlFilterStatus,
        q: wlQuery || undefined,
        limit: 50,
        runtime: runtime ?? undefined,
      });
      setWatchlists(res.data);
      setClearanceCeiling(res.meta.clearanceCeiling);
      setClearanceLockedReason(res.meta.clearanceLockedReason ?? 'DYNAMIC');
      if (!stoppedForAuthRef.current) {
        setStatusMessage(null);
      }
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 401 || err.status === 403) {
          stoppedForAuthRef.current = true;
          setPollingEnabled(false);
          setDeliveryState('BLOQUEADO');
          setStatusMessage(`Acesso bloqueado (HTTP ${err.status}): ${err.message}`);
          return;
        }
        if (err.status === 503) {
          setDeliveryState('BLOQUEADO');
          setStatusMessage(err.message);
          return;
        }
        setDeliveryState('ERRO');
        setStatusMessage(err.message);
        return;
      }
      setDeliveryState('ERRO');
      setStatusMessage('Falha ao carregar watchlists.');
    }
  }, [canRead, runtime, wlFilterStatus, wlQuery]);

  const pollOnce = useCallback(async (opts?: { silent?: boolean }): Promise<'ok' | 'blocked' | 'error'> => {
    if (!canRead) {
      setDeliveryState('BLOQUEADO');
      setStatusMessage('Sessão sem permissão metadata:read.');
      return 'blocked';
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    if (!opts?.silent) {
      setDeliveryState((prev) => (prev === 'BLOQUEADO' ? prev : 'PROCESSAMENTO'));
    }

    try {
      const res = await apiClient.pollWatchlistAlerts({
        since: cursorRef.current,
        limit: 50,
        signal: controller.signal,
        runtime: runtime ?? undefined,
      });
      if (controller.signal.aborted) return 'ok';

      backoffAttemptRef.current = 0;
      setRetryInMs(null);

      if (res.data.length > 0) {
        setAlertsById((prev) => {
          const next = new Map(prev);
          for (const item of res.data) {
            // Client-side dedupe by alert ID and deterministic dedupeKey
            if (next.has(item.id) || seenDedupeKeysRef.current.has(item.dedupeKey)) {
              const existing = next.get(item.id);
              if (existing) {
                next.set(item.id, item);
              }
              continue;
            }
            seenDedupeKeysRef.current.add(item.dedupeKey);
            next.set(item.id, item);
          }
          return next;
        });
      }

      if (res.meta.nextCursor > cursorRef.current) {
        cursorRef.current = res.meta.nextCursor;
        setCursor(res.meta.nextCursor);
      }
      setHighWaterSeq(res.meta.highWaterSeq);
      setDeliveryState(res.data.length > 0 ? 'ENTREGUE' : 'ACTIVO');
      setStatusMessage(null);
      return 'ok';
    } catch (err) {
      if (controller.signal.aborted) return 'ok';
      if (err instanceof ApiError) {
        if (err.status === 401 || err.status === 403) {
          stoppedForAuthRef.current = true;
          setPollingEnabled(false);
          setRetryInMs(null);
          setDeliveryState('BLOQUEADO');
          setStatusMessage(`Permissão revogada ou sessão expirada (HTTP ${err.status}).`);
          return 'blocked';
        }
        if (err.status === 503) {
          setDeliveryState('BLOQUEADO');
          setStatusMessage(err.message);
          return 'error';
        }
        setDeliveryState('ERRO');
        setStatusMessage(err.message);
        return 'error';
      }
      setDeliveryState('ERRO');
      setStatusMessage('Falha de ligação ao feed de alertas.');
      return 'error';
    }
  }, [canRead, runtime]);

  // Resolve active backend runtime once per auth change (decoupled from wlQuery filter edits)
  useEffect(() => {
    let active = true;
    stoppedForAuthRef.current = false;

    if (!canRead) {
      setRuntime(null);
      setDeliveryState('BLOQUEADO');
      setStatusMessage('Inicie sessão com permissão metadata:read para consultar watchlists.');
      return;
    }

    setDeliveryState('PROCESSAMENTO');
    fetchBackendRuntime()
      .then((detected) => {
        if (!active) return;
        setRuntime(detected);
        const support = resolveRouteSupport(detected);
        if (!support.expressPreviewWatchlists && !support.fastapiWatchlists) {
          setDeliveryState('BLOQUEADO');
          setStatusMessage(
            detected === 'unknown'
              ? 'Runtime indisponível (RUNTIME_UNKNOWN).'
              : 'Rotas de watchlists indisponíveis neste runtime (RUNTIME_ROUTE_UNAVAILABLE).',
          );
        }
      })
      .catch(() => {
        if (!active) return;
        setDeliveryState('ERRO');
        setStatusMessage('Não foi possível verificar o runtime activo.');
      });

    return () => {
      active = false;
    };
  }, [canRead]);

  // Reload watchlists automatically when runtime resolves or status filter changes
  useEffect(() => {
    const support = runtime ? resolveRouteSupport(runtime) : null;
    if (!canRead || !support || (!support.expressPreviewWatchlists && !support.fastapiWatchlists)) return;
    void loadWatchlists();
  }, [canRead, runtime, wlFilterStatus, loadWatchlists]);

  // Reconnectable cursor-polling loop (sequential setTimeout, never overlapping intervals)
  useEffect(() => {
    clearPollTimer();
    const support = runtime ? resolveRouteSupport(runtime) : null;
    const supported = Boolean(support && (support.expressPreviewWatchlists || support.fastapiWatchlists));
    if (!canRead || !pollingEnabled || !supported || stoppedForAuthRef.current) {
      if (!pollingEnabled && canRead && !stoppedForAuthRef.current && supported) {
        setDeliveryState('PAUSADO');
        setRetryInMs(null);
      }
      return;
    }

    let cancelled = false;

    const schedule = (delayMs: number) => {
      if (cancelled) return;
      pollTimerRef.current = window.setTimeout(async () => {
        if (cancelled) return;
        const outcome = await pollOnce({ silent: true });
        if (cancelled || outcome === 'blocked') return;
        if (outcome === 'error') {
          backoffAttemptRef.current += 1;
          const nextDelay = Math.min(
            BACKOFF_INITIAL_MS * 2 ** (backoffAttemptRef.current - 1),
            BACKOFF_MAX_MS,
          );
          setRetryInMs(nextDelay);
          schedule(nextDelay);
        } else {
          schedule(POLL_BASE_MS);
        }
      }, delayMs);
    };

    // Immediate initial pull, then scheduled polling
    void pollOnce().then((outcome) => {
      if (cancelled || outcome === 'blocked') return;
      if (outcome === 'error') {
        backoffAttemptRef.current += 1;
        const nextDelay = Math.min(
          BACKOFF_INITIAL_MS * 2 ** (backoffAttemptRef.current - 1),
          BACKOFF_MAX_MS,
        );
        setRetryInMs(nextDelay);
        schedule(nextDelay);
      } else {
        schedule(POLL_BASE_MS);
      }
    });

    return () => {
      cancelled = true;
      clearPollTimer();
      abortRef.current?.abort();
    };
  }, [canRead, pollingEnabled, runtime, pollOnce, clearPollTimer]);

  const handleSubmitForm = async (event: FormEvent) => {
    event.preventDefault();
    if (!canWrite) return;
    setFormError(null);
    const keywords = formKeywords
      .split(/[,\n;]+/)
      .map((k) => k.trim())
      .filter((k) => k.length >= 2);
    if (formName.trim().length < 3) {
      setFormError('Nome mínimo: 3 caracteres.');
      return;
    }
    if (keywords.length === 0) {
      setFormError('Indique pelo menos um termo (mínimo 2 caracteres).');
      return;
    }
    const intervalNum = Number(formInterval);
    if (!Number.isInteger(intervalNum) || intervalNum < 10 || intervalNum > 3600) {
      setFormError('Intervalo deve estar entre 10 e 3600 segundos.');
      return;
    }

    setFormSubmitting(true);
    try {
      if (editingId) {
        await apiClient.updateWatchlist(editingId, {
          name: formName.trim(),
          keywords,
          entityType: formEntityType,
          scope: formScope,
          severity: formSeverity,
          intervalSeconds: intervalNum,
        });
      } else {
        await apiClient.createWatchlist({
          name: formName.trim(),
          keywords,
          entityType: formEntityType,
          scope: formScope,
          severity: formSeverity,
          intervalSeconds: intervalNum,
          clientRequestId: createRequestIdRef.current || undefined,
        });
      }
      resetForm();
      await loadWatchlists();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Erro ao guardar watchlist.');
    } finally {
      setFormSubmitting(false);
    }
  };

  const handleEdit = (wl: WatchlistRecord) => {
    setEditingId(wl.id);
    setFormName(wl.name);
    setFormKeywords(wl.keywords.join(', '));
    setFormEntityType(wl.entityType);
    setFormScope(wl.scope);
    setFormSeverity(wl.severity);
    setFormInterval(String(wl.intervalSeconds));
    setFormError(null);
    setFormOpen(true);
    setTab('watchlists');
  };

  const handleToggle = async (wl: WatchlistRecord) => {
    if (!canWrite) return;
    setBusyId(wl.id);
    try {
      const targetActive = wl.status !== 'ACTIVO';
      const res = await apiClient.toggleWatchlist(wl.id, targetActive);
      setWatchlists((prev) => prev.map((item) => (item.id === wl.id ? res.data : item)));
      setStatusMessage(null);
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Falha ao alternar estado.');
      setDeliveryState(err instanceof ApiError && (err.status === 401 || err.status === 403 || err.status === 409) ? 'BLOQUEADO' : 'ERRO');
    } finally {
      setBusyId(null);
    }
  };

  const handleEvaluate = async (wl: WatchlistRecord) => {
    if (!canWrite) return;
    setBusyId(wl.id);
    setDeliveryState('PROCESSAMENTO');
    try {
      const res = await apiClient.evaluateWatchlist(wl.id);
      setWatchlists((prev) => prev.map((item) => (item.id === wl.id ? res.data.watchlist : item)));
      setStatusMessage(
        `${res.data.createdAlerts.length} novo(s) · ${res.data.deduplicatedCount} deduplicado(s) (${res.data.evaluatedRecords} avaliados).`,
      );
      await pollOnce();
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Falha ao avaliar watchlist.');
      setDeliveryState(err instanceof ApiError && (err.status === 401 || err.status === 403 || err.status === 409) ? 'BLOQUEADO' : 'ERRO');
    } finally {
      setBusyId(null);
    }
  };

  const handleAck = async (alert: WatchlistAlertRecord) => {
    if (!canWrite || alert.acknowledgedAt) return;
    setBusyId(alert.id);
    try {
      const res = await apiClient.acknowledgeWatchlistAlert(alert.id);
      setAlertsById((prev) => {
        const next = new Map(prev);
        next.set(alert.id, res.data);
        return next;
      });
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : 'Falha ao reconhecer alerta.');
      setDeliveryState(err instanceof ApiError && (err.status === 401 || err.status === 403 || err.status === 409) ? 'BLOQUEADO' : 'ERRO');
    } finally {
      setBusyId(null);
    }
  };

  const allAlerts = useMemo<WatchlistAlertRecord[]>(
    () => Array.from<WatchlistAlertRecord>(alertsById.values()).sort((a, b) => b.seq - a.seq),
    [alertsById],
  );

  const visibleAlerts = useMemo(
    () =>
      alertFilterStatus === 'ALL'
        ? allAlerts
        : allAlerts.filter((a) => a.status === alertFilterStatus),
    [allAlerts, alertFilterStatus],
  );

  const unackedCount = useMemo(
    () => allAlerts.filter((a) => !a.acknowledgedAt).length,
    [allAlerts],
  );

  const supportOk = Boolean(
    runtime &&
      (resolveRouteSupport(runtime).expressPreviewWatchlists ||
        resolveRouteSupport(runtime).fastapiWatchlists),
  );

  return (
    <div className="h-full flex flex-col bg-[#0c0d0f] text-zinc-200 overflow-hidden text-xs">
      {/* Compact Header Toolbar */}
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 px-3 py-2 border-b border-[#23262c] bg-[#111215]">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setTab('watchlists')}
            className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer ${
              tab === 'watchlists'
                ? 'bg-zinc-800 text-zinc-100 border border-[#3a3f4a]'
                : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
            }`}
          >
            Watchlists ({watchlists.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('alerts')}
            className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors cursor-pointer flex items-center gap-1.5 ${
              tab === 'alerts'
                ? 'bg-zinc-800 text-zinc-100 border border-[#3a3f4a]'
                : 'text-zinc-400 hover:text-zinc-200 border border-transparent'
            }`}
          >
            <Bell className="w-3 h-3" aria-hidden="true" />
            <span>Alertas ({allAlerts.length})</span>
            {unackedCount > 0 && (
              <span className="font-mono text-[10px] text-[#e0bd6d]">{unackedCount}</span>
            )}
          </button>
        </div>

        <div className="flex items-center gap-2">
          <span
            data-testid="watchlists-delivery-state"
            className={`px-1.5 py-0.5 rounded border font-mono text-[10px] tracking-wide ${statusTone(deliveryState)}`}
          >
            {deliveryState}
          </span>
          <span className="font-mono text-[10px] text-zinc-500">
            cursor:{cursor}/{highWaterSeq}
          </span>
          <button
            type="button"
            disabled={!canRead || !supportOk || stoppedForAuthRef.current}
            onClick={() => setPollingEnabled((prev) => !prev)}
            title={pollingEnabled ? 'Pausar polling' : 'Retomar polling'}
            className="p-1 rounded border border-[#23262c] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
          >
            {pollingEnabled ? (
              <Pause className="w-3.5 h-3.5" aria-hidden="true" />
            ) : (
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
            )}
          </button>
          <button
            type="button"
            disabled={!canRead || !supportOk}
            onClick={() => {
              stoppedForAuthRef.current = false;
              void loadWatchlists();
              void pollOnce();
            }}
            title="Actualizar agora"
            className="p-1 rounded border border-[#23262c] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Explicit provenance & clearance ceiling bar */}
      <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 px-3 py-1 border-b border-[#23262c] bg-[#0f1114] font-mono text-[10px] text-zinc-500">
        <span>
          {runtime === 'fastapi-postgresql'
            ? 'postgresql · persistência real · outbox transaccional'
            : 'in-memory-preview · DADOS FICTÍCIOS · sem PostgreSQL/outbox'}
        </span>
        <span>
          tecto: {clearanceCeiling}
          {clearanceLockedReason && clearanceLockedReason !== 'DYNAMIC'
            ? ` (${clearanceLockedReason})`
            : ''}
        </span>
      </div>

      {/* Explicit state / notice bar */}
      {(statusMessage || retryInMs !== null || !canWrite) && (
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-b border-[#23262c] bg-[#14161a] text-[11px] text-zinc-400">
          <div className="flex items-center gap-1.5 min-w-0">
            {(deliveryState === 'BLOQUEADO' || deliveryState === 'ERRO') && (
              <ShieldAlert className="w-3.5 h-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            )}
            <span className="truncate">
              {statusMessage ?? (!canWrite ? 'Modo leitura: sem permissão metadata:write.' : '')}
            </span>
          </div>
          {retryInMs !== null && (
            <span className="font-mono text-[10px] text-zinc-500 shrink-0">
              reconexão em {Math.round(retryInMs / 1000)}s
            </span>
          )}
        </div>
      )}

      {/* Body */}
      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-3 space-y-2.5">
        {tab === 'watchlists' ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={wlQuery}
                onChange={(e) => setWlQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void loadWatchlists();
                }}
                placeholder="Filtrar por nome ou termo..."
                className="flex-1 min-w-[160px] px-2.5 py-1.5 rounded bg-[#111215] border border-[#23262c] text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-[#c9a24b]/50"
              />
              <select
                value={wlFilterStatus}
                onChange={(e) => setWlFilterStatus(e.target.value as WatchlistStatus | 'ALL')}
                className="px-2 py-1.5 rounded bg-[#111215] border border-[#23262c] text-zinc-200 focus:outline-none"
              >
                <option value="ALL">Todos estados</option>
                <option value="ACTIVO">ACTIVO</option>
                <option value="PAUSADO">PAUSADO</option>
                <option value="BLOQUEADO">BLOQUEADO</option>
                <option value="ERRO">ERRO</option>
              </select>
              {canWrite && supportOk && (
                <button
                  type="button"
                  onClick={() => {
                    if (formOpen && !editingId) {
                      resetForm();
                    } else {
                      openCreateForm();
                    }
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#c9a24b]/40 bg-[#c9a24b]/10 text-[#e0bd6d] hover:bg-[#c9a24b]/20 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Nova</span>
                </button>
              )}
            </div>

            {formOpen && canWrite && (
              <form
                onSubmit={handleSubmitForm}
                className="p-2.5 rounded border border-[#2a2e37] bg-[#111215] space-y-2"
              >
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-medium text-zinc-200">
                    {editingId ? 'Editar watchlist' : 'Nova watchlist'}
                  </span>
                  <button
                    type="button"
                    onClick={resetForm}
                    className="text-[11px] text-zinc-500 hover:text-zinc-300 cursor-pointer"
                  >
                    Cancelar
                  </button>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    type="text"
                    required
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    placeholder="Nome da watchlist"
                    className="px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-[#c9a24b]/50"
                  />
                  <input
                    type="text"
                    required
                    value={formKeywords}
                    onChange={(e) => setFormKeywords(e.target.value)}
                    placeholder="Termos separados por vírgula"
                    className="px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-100 placeholder:text-zinc-600 focus:outline-none focus:border-[#c9a24b]/50"
                  />
                  <select
                    value={formEntityType}
                    onChange={(e) => setFormEntityType(e.target.value as WatchlistEntityType)}
                    className="px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-200"
                  >
                    <option value="">Qualquer entidade</option>
                    <option value="processo">processo</option>
                    <option value="infraestrutura">infraestrutura</option>
                    <option value="documento">documento</option>
                    <option value="evento">evento</option>
                  </select>
                  <select
                    value={formScope}
                    onChange={(e) => setFormScope(e.target.value as 'all' | 'documents' | 'events' | 'metadata')}
                    className="px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-200"
                  >
                    <option value="all">Âmbito: all</option>
                    <option value="metadata">Âmbito: metadata</option>
                    <option value="documents">Âmbito: documents</option>
                    <option value="events">Âmbito: events</option>
                  </select>
                  <div className="flex gap-2">
                    <select
                      value={formSeverity}
                      onChange={(e) => setFormSeverity(e.target.value as WatchlistSeverity)}
                      className="flex-1 px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-200"
                    >
                      <option value="LOW">LOW</option>
                      <option value="MEDIUM">MEDIUM</option>
                      <option value="HIGH">HIGH</option>
                    </select>
                    <input
                      type="number"
                      min={10}
                      max={3600}
                      value={formInterval}
                      onChange={(e) => setFormInterval(e.target.value)}
                      title="Intervalo (s)"
                      className="w-20 px-2 py-1.5 rounded bg-[#0c0d0f] border border-[#23262c] text-zinc-100 font-mono"
                    />
                  </div>
                </div>
                {formError && <p className="text-[11px] text-red-400">{formError}</p>}
                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={formSubmitting}
                    className="px-3 py-1 rounded bg-zinc-100 text-zinc-950 font-medium hover:bg-white disabled:opacity-50 cursor-pointer"
                  >
                    {formSubmitting ? 'A guardar...' : editingId ? 'Actualizar' : 'Criar watchlist'}
                  </button>
                </div>
              </form>
            )}

            {watchlists.length === 0 ? (
              <div className="p-6 text-center text-zinc-500 border border-dashed border-[#23262c] rounded">
                Sem watchlists registadas neste ambiente (in-memory-preview).
              </div>
            ) : (
              <div className="divide-y divide-[#1f2228] border border-[#23262c] rounded bg-[#111215]">
                {watchlists.map((wl) => {
                  const isBusy = busyId === wl.id;
                  return (
                    <div
                      key={wl.id}
                      className="p-2.5 flex flex-wrap items-center justify-between gap-2"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-zinc-100 truncate">{wl.name}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${statusTone(wl.status)}`}
                          >
                            {wl.status}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${severityTone(wl.severity)}`}
                          >
                            {wl.severity}
                          </span>
                          <span className="font-mono text-[10px] text-zinc-500">v{wl.version}</span>
                        </div>
                        <div className="text-[11px] text-zinc-400 truncate">
                          {wl.keywords.join(', ')}
                          {wl.entityType ? ` · ${wl.entityType}` : ''}
                          {' · '}
                          <span className="font-mono text-zinc-500">
                            {wl.matchCount} alerta(s) · {wl.intervalSeconds}s
                          </span>
                        </div>
                      </div>

                      {canWrite && (
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            type="button"
                            disabled={isBusy || wl.status !== 'ACTIVO'}
                            onClick={() => void handleEvaluate(wl)}
                            title="Avaliar contra metadados activos"
                            className="px-2 py-1 rounded border border-[#2b303a] text-[11px] text-zinc-300 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
                          >
                            Avaliar
                          </button>
                          <button
                            type="button"
                            disabled={isBusy || wl.status === 'BLOQUEADO'}
                            onClick={() => void handleToggle(wl)}
                            title={wl.status === 'ACTIVO' ? 'Pausar watchlist' : 'Activar watchlist'}
                            className="px-2 py-1 rounded border border-[#2b303a] text-[11px] text-zinc-300 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
                          >
                            {wl.status === 'ACTIVO' ? 'Pausar' : 'Activar'}
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleEdit(wl)}
                            title="Editar"
                            className="p-1 rounded border border-[#2b303a] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800 cursor-pointer"
                          >
                            <Edit3 className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1">
                {(['ALL', 'PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO'] as const).map((st) => (
                  <button
                    key={st}
                    type="button"
                    onClick={() => setAlertFilterStatus(st)}
                    className={`px-2 py-1 rounded font-mono text-[10px] border transition-colors cursor-pointer ${
                      alertFilterStatus === st
                        ? 'border-[#3a3f4a] bg-zinc-800 text-zinc-100'
                        : 'border-[#23262c] text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {st === 'ALL' ? 'TODOS' : st}
                  </button>
                ))}
              </div>
              <span className="font-mono text-[10px] text-zinc-500">
                polling · {POLL_BASE_MS / 1000}s · deduplicação activa
              </span>
            </div>

            {visibleAlerts.length === 0 ? (
              <div className="p-6 text-center text-zinc-500 border border-dashed border-[#23262c] rounded">
                Sem alertas entregues para o filtro seleccionado.
              </div>
            ) : (
              <div className="divide-y divide-[#1f2228] border border-[#23262c] rounded bg-[#111215]">
                {visibleAlerts.map((alert) => (
                  <div
                    key={alert.id}
                    className="p-2.5 flex flex-wrap items-start justify-between gap-2"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[10px] text-zinc-500">#{alert.seq}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${statusTone(alert.status)}`}
                        >
                          {alert.status}
                        </span>
                        <span
                          className={`px-1.5 py-0.5 rounded border font-mono text-[10px] ${severityTone(alert.severity)}`}
                        >
                          {alert.severity}
                        </span>
                        <span className="font-medium text-zinc-200">{alert.watchlistName}</span>
                      </div>
                      <p className="text-[11px] text-zinc-300">{alert.summary}</p>
                      <div className="font-mono text-[10px] text-zinc-500 flex flex-wrap gap-x-3">
                        <span>{alert.sourceRecordKey} v{alert.sourceRecordVersion}</span>
                        <span>dedupe:{alert.dedupeKey.slice(0, 8)}</span>
                        {alert.acknowledgedAt && (
                          <span className="text-emerald-400">
                            reconhecido por {alert.acknowledgedBy}
                          </span>
                        )}
                      </div>
                    </div>

                    {canWrite && !alert.acknowledgedAt && (
                      <button
                        type="button"
                        disabled={busyId === alert.id || alert.status === 'BLOQUEADO'}
                        onClick={() => void handleAck(alert)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#2b303a] text-[11px] text-zinc-200 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer shrink-0"
                      >
                        <Check className="w-3 h-3" aria-hidden="true" />
                        <span>Reconhecer</span>
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
