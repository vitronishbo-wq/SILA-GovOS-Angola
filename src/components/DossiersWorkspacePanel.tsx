import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  FileText,
  GitBranch,
  Lock,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  apiClient,
  ApiError,
  DOSSIERS_TRIAGE_PAGE_DEFAULT,
} from '../api/client';
import { fetchBackendRuntime, resolveRouteSupport } from '../api/runtime';
import { getConnectorErrorMessage, normalizeConnectorErrorCode } from '../api/connectorErrors';
import {
  DEMO_DATA_BADGE,
  DEMO_FALLBACK_DOSSIERS,
  DEMO_MODE_BANNER,
  canRenderDemoFallback,
} from '../api/demoFallback';
import { useAccessControl } from './AccessControl';
import { GraphExplorerPanel } from './GraphExplorerPanel';
import { LineageProvenancePanel } from './LineageProvenancePanel';
import type {
  CorrelationHandoffContext,
  DossierEvidenceBucket,
  DossierPreviewListResponse,
  DossierValidationState,
  DossierWorkspaceRecord,
  FastApiDossierListResponse,
  FastApiDossierSummary,
  OperationalWindow,
  WindowType,
} from '../types/sinse';

const BUCKET_ORDER: DossierEvidenceBucket[] = [
  'FACT_CONFIRMED',
  'METADATA',
  'UNVERIFIED_CONTENT',
  'SOURCE_UNAVAILABLE',
];

const BUCKET_LABELS: Record<DossierEvidenceBucket, string> = {
  FACT_CONFIRMED: 'Factos confirmados',
  METADATA: 'Metadados',
  UNVERIFIED_CONTENT: 'Conteúdo não verificado',
  SOURCE_UNAVAILABLE: 'Fonte indisponível',
};

const VALIDATION_BADGE_LABELS: Record<DossierValidationState, string> = {
  VERIFIED: 'VERIFICADO',
  UNVERIFIED: 'NÃO VERIFICADO',
  UNAVAILABLE: 'INDISPONÍVEL',
  DISPUTED: 'CONTESTADO',
};

function validationBadgeClass(state: DossierValidationState): string {
  switch (state) {
    case 'VERIFIED':
      return 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30';
    case 'UNVERIFIED':
      return 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10';
    case 'DISPUTED':
      return 'border-amber-700/70 text-amber-300 bg-amber-950/30';
    case 'UNAVAILABLE':
      return 'border-zinc-700 text-zinc-400 bg-zinc-900/60';
  }
}

function provenanceBadge(isSynthetic: boolean) {
  return (
    <span
      className={`inline-block px-1.5 py-0.5 text-[9px] font-mono border rounded whitespace-nowrap ${
        isSynthetic
          ? 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
          : 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30'
      }`}
    >
      {isSynthetic ? 'SINTÉTICO' : 'REAL'}
    </span>
  );
}

interface NormalizedPanelError {
  code: string;
  message: string;
  httpStatus?: number;
}

function normalizeError(err: unknown): NormalizedPanelError {
  if (err instanceof ApiError) {
    const code = normalizeConnectorErrorCode(
      err.code ?? (err.status === 503 ? 'DOSSIER_STORAGE_NOT_CONFIGURED' : `HTTP_${err.status}`),
    );
    return {
      code,
      message: getConnectorErrorMessage(code) || err.message,
      httpStatus: err.status,
    };
  }
  return {
    code: 'UNKNOWN_ERROR',
    message: getConnectorErrorMessage('UNKNOWN_ERROR'),
  };
}

export interface DossiersWorkspacePanelProps {
  defaultExpanded?: boolean;
  initialDossierId?: string;
  initialCorrelationContext?: CorrelationHandoffContext;
  onOpenWindow?: (type: WindowType, payload?: OperationalWindow['payload']) => void;
}

export function DossiersWorkspacePanel({
  defaultExpanded = false,
  initialDossierId,
  initialCorrelationContext,
  onOpenWindow,
}: DossiersWorkspacePanelProps = {}) {
  const { authenticated, hasPermission } = useAccessControl();
  const canExecute = authenticated && hasPermission('search:execute');
  const canWriteMetadata = authenticated && hasPermission('metadata:write');
  const canCrossLink = authenticated && hasPermission('crosslink:execute');

  const [expanded, setExpanded] = useState(defaultExpanded);
  const [loading, setLoading] = useState(false);
  const [activeRuntimeMode, setActiveRuntimeMode] = useState<'fastapi-postgresql' | 'node-preview' | 'unknown'>('unknown');
  const [response, setResponse] = useState<DossierPreviewListResponse | null>(null);
  const [fastApiPage, setFastApiPage] = useState<FastApiDossierListResponse | null>(null);
  const [fastApiDetail, setFastApiDetail] = useState<DossierWorkspaceRecord | null>(null);
  const [pageLimit, setPageLimit] = useState<number>(DOSSIERS_TRIAGE_PAGE_DEFAULT);
  const [pageOffset, setPageOffset] = useState<number>(0);
  const [unavailable, setUnavailable] = useState<NormalizedPanelError | null>(null);
  const [error, setError] = useState<NormalizedPanelError | null>(null);
  const [selectedDossierId, setSelectedDossierId] = useState<string | null>(initialDossierId ?? null);
  const [correlationContext, setCorrelationContext] = useState<CorrelationHandoffContext | null>(
    initialCorrelationContext ?? null,
  );
  const [createOpen, setCreateOpen] = useState(false);
  const [newDossierId, setNewDossierId] = useState('');
  const [newDossierTitle, setNewDossierTitle] = useState('');
  const [creating, setCreating] = useState(false);
  const [createNotice, setCreateNotice] = useState<string | null>(null);

  // Shared synchronized selection across Dossier, Graph, and Timeline lenses
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [selectedArtifactId, setSelectedArtifactId] = useState<string | null>(null);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [exportingPdf, setExportingPdf] = useState(false);
  const [pdfNotice, setPdfNotice] = useState<{
    tone: 'ok' | 'err';
    text: string;
  } | null>(null);
  const [graphExplorerOpen, setGraphExplorerOpen] = useState(false);
  const [lineagePanelOpen, setLineagePanelOpen] = useState(false);

  useEffect(() => {
    if (initialDossierId) {
      setSelectedDossierId(initialDossierId);
    }
  }, [initialDossierId]);

  useEffect(() => {
    if (initialCorrelationContext) {
      setCorrelationContext(initialCorrelationContext);
    }
  }, [initialCorrelationContext]);

  const loadDossierDetail = useCallback(async (dossierId: string) => {
    try {
      const env = await apiClient.getDossierDetail(dossierId);
      setFastApiDetail(env.data);
      setError(null);
    } catch (err) {
      setFastApiDetail(null);
      const norm = normalizeError(err);
      if (norm.httpStatus === 503 || norm.code === 'DOSSIER_STORAGE_NOT_CONFIGURED') {
        setUnavailable(norm);
      } else {
        setError(norm);
      }
    }
  }, []);

  const loadDossiers = useCallback(
    async (
      forceRefresh = false,
      overrideLimit?: number,
      overrideOffset?: number,
    ) => {
      if (!canExecute) return;
      const reqLimit = overrideLimit ?? pageLimit;
      const reqOffset = overrideOffset ?? pageOffset;
      setLoading(true);
      setUnavailable(null);
      setError(null);
      try {
        const activeRuntime = await fetchBackendRuntime({ forceRefresh });
        setActiveRuntimeMode(activeRuntime);
        const support = resolveRouteSupport(activeRuntime);

        if (support.fastapiDossiers) {
          setResponse(null);
          const page = await apiClient.listDossiers({ limit: reqLimit, offset: reqOffset });
          setFastApiPage(page);
          setPageLimit(page.limit);
          setPageOffset(page.offset);
          const nextId =
            selectedDossierId && page.items.some((d) => d.dossier_id === selectedDossierId)
              ? selectedDossierId
              : (page.items[0]?.dossier_id ?? null);
          setSelectedDossierId(nextId);
          if (nextId) {
            await loadDossierDetail(nextId);
          } else {
            setFastApiDetail(null);
          }
          return;
        }

        if (support.expressPreviewDossiers) {
          setFastApiPage(null);
          setFastApiDetail(null);
          const res = await apiClient.getDossiersPreview();
          setResponse(res);
          setSelectedDossierId((prev) =>
            prev && res.items.some((d) => d.dossier_id === prev)
              ? prev
              : (res.items[0]?.dossier_id ?? null),
          );
          return;
        }

        setResponse(null);
        setFastApiPage(null);
        setFastApiDetail(null);
        setUnavailable({
          code: 'DOSSIER_STORAGE_NOT_CONFIGURED',
          message:
            'Runtime activo não confirmado via /api/system/status. Chamada exclusiva a /api/dossiers ou /api/preview/dossiers retida (fail-closed).',
        });
      } catch (err) {
        setResponse(null);
        setFastApiPage(null);
        setFastApiDetail(null);
        const norm = normalizeError(err);
        if (norm.httpStatus === 401 || norm.httpStatus === 403 || norm.httpStatus === 404) {
          setError(norm);
        } else if (
          canRenderDemoFallback(norm.httpStatus, norm.code) &&
          (norm.httpStatus === 503 || norm.code === 'DOSSIER_STORAGE_NOT_CONFIGURED')
        ) {
          setUnavailable(norm);
        } else {
          setError(norm);
        }
      } finally {
        setLoading(false);
      }
    },
    [canExecute, pageLimit, pageOffset, selectedDossierId, loadDossierDetail],
  );

  useEffect(() => {
    if (expanded && !response && !fastApiPage && !loading && !unavailable && !error) {
      void loadDossiers();
    }
  }, [expanded, response, fastApiPage, loading, unavailable, error, loadDossiers]);

  const canCreateFastApiDossier =
    activeRuntimeMode === 'fastapi-postgresql' &&
    Boolean(fastApiPage?.actionsEnabled) &&
    canWriteMetadata;

  const handleCreateDossier = useCallback(async () => {
    if (!canCreateFastApiDossier || creating) return;
    const cleanId = newDossierId.trim();
    const cleanTitle = newDossierTitle.trim();
    if (!cleanId || !cleanTitle) {
      setError({
        code: 'VALIDATION_ERROR',
        message: 'Informe identificador e título do dossier.',
      });
      return;
    }
    setCreating(true);
    setError(null);
    setCreateNotice(null);
    try {
      const corrId =
        correlationContext?.sourceIds?.length
          ? `corr-${correlationContext.ruleVersion}-${correlationContext.sourceIds.slice(0, 2).join('-')}`.slice(0, 128)
          : `corr-${Date.now()}`;
      await apiClient.createDossier({
        dossier_id: cleanId,
        title: cleanTitle,
        classification_rank: 1,
        validation_state: 'UNVERIFIED',
        correlation_id: corrId,
      });
      setNewDossierId('');
      setNewDossierTitle('');
      setCreateOpen(false);
      setSelectedDossierId(cleanId);
      setCreateNotice(`Dossier ${cleanId} criado (PUBLICO · NÃO VERIFICADO).`);
      await loadDossiers(true, pageLimit, 0);
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setCreating(false);
    }
  }, [
    canCreateFastApiDossier,
    creating,
    newDossierId,
    newDossierTitle,
    correlationContext,
    loadDossiers,
    pageLimit,
  ]);

  const activeDossier: DossierWorkspaceRecord | null = useMemo(() => {
    if (activeRuntimeMode === 'fastapi-postgresql') {
      return fastApiDetail;
    }
    if (!response || response.items.length === 0) return null;
    return response.items.find((d) => d.dossier_id === selectedDossierId) ?? response.items[0];
  }, [activeRuntimeMode, fastApiDetail, response, selectedDossierId]);

  const totalCount =
    activeRuntimeMode === 'fastapi-postgresql' ? (fastApiPage?.total ?? 0) : (response?.total ?? 0);
  const storageModeLabel =
    activeRuntimeMode === 'fastapi-postgresql'
      ? (fastApiPage?.storageMode ?? (loading ? 'A carregar…' : 'unavailable'))
      : (response?.storageMode ?? (loading ? 'A carregar…' : 'unavailable'));
  const clearanceCeilingLabel =
    activeRuntimeMode === 'fastapi-postgresql'
      ? (fastApiPage?.clearanceCeiling ?? 'PUBLICO')
      : (response?.clearanceCeiling ?? 'PUBLICO');
  const clearanceLockedLabel =
    activeRuntimeMode === 'fastapi-postgresql'
      ? (fastApiPage?.clearanceLockedReason ?? 'CLEARANCE_PROVIDER_UNCONFIGURED')
      : (response?.clearanceLockedReason ?? 'CLEARANCE_PROVIDER_UNCONFIGURED');
  const isSyntheticBatch =
    activeRuntimeMode === 'fastapi-postgresql'
      ? Boolean(fastApiPage?.is_synthetic)
      : Boolean(response?.is_synthetic);
  const hasLoadedBatch =
    activeRuntimeMode === 'fastapi-postgresql' ? Boolean(fastApiPage) : Boolean(response);
  const fastApiItems: FastApiDossierSummary[] = fastApiPage?.items ?? [];

  const clearSelection = useCallback(() => {
    setSelectedNodeId(null);
    setSelectedArtifactId(null);
    setSelectedEventId(null);
  }, []);

  const handleSelectArtifact = useCallback(
    (artifactId: string) => {
      setSelectedArtifactId(artifactId);
      if (!activeDossier) return;
      const linkedNode = activeDossier.graph.nodes.find((n) => n.artifact_ids.includes(artifactId));
      setSelectedNodeId(linkedNode?.node_id ?? null);
      const linkedEvent = activeDossier.timeline.find((ev) => ev.artifact_id === artifactId);
      setSelectedEventId(linkedEvent?.event_id ?? null);
    },
    [activeDossier],
  );

  const handleSelectNode = useCallback(
    (nodeId: string) => {
      setSelectedNodeId(nodeId);
      if (!activeDossier) return;
      const node = activeDossier.graph.nodes.find((n) => n.node_id === nodeId);
      const firstArtifactId = node?.artifact_ids[0] ?? null;
      setSelectedArtifactId(firstArtifactId);
      const linkedEvent = activeDossier.timeline.find(
        (ev) => ev.node_id === nodeId || (firstArtifactId && ev.artifact_id === firstArtifactId),
      );
      setSelectedEventId(linkedEvent?.event_id ?? null);
    },
    [activeDossier],
  );

  const handleSelectEvent = useCallback(
    (eventId: string) => {
      setSelectedEventId(eventId);
      if (!activeDossier) return;
      const ev = activeDossier.timeline.find((item) => item.event_id === eventId);
      if (!ev) return;
      setSelectedArtifactId(ev.artifact_id);
      setSelectedNodeId(ev.node_id);
    },
    [activeDossier],
  );

  // Simple deterministic SVG layout for edges when verified edges exist
  const nodePositions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    if (!activeDossier) return map;
    const nodes = activeDossier.graph.nodes;
    const count = nodes.length;
    if (count === 0) return map;
    const cx = 180;
    const cy = 62;
    const rx = Math.min(130, 50 + count * 14);
    const ry = 40;
    nodes.forEach((node, index) => {
      const angle = (2 * Math.PI * index) / count - Math.PI / 2;
      map.set(node.node_id, {
        x: Math.round(cx + (count === 1 ? 0 : rx * Math.cos(angle))),
        y: Math.round(cy + (count === 1 ? 0 : ry * Math.sin(angle))),
      });
    });
    return map;
  }, [activeDossier]);

  if (!canExecute) return null;

  return (
    <section
      aria-label="Dossiers, Grafo e Linha Temporal (Preview)"
      className="mt-3 border border-[#23262c] rounded bg-[#101216] overflow-hidden"
    >
      <div className="flex items-center justify-between px-2 py-1.5 bg-[#14161a] border-b border-[#23262c]">
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="flex items-center gap-1.5 text-left font-mono text-[10px] text-zinc-200 hover:text-white cursor-pointer"
        >
          {expanded ? (
            <ChevronDown className="w-3.5 h-3.5 text-zinc-400 shrink-0" aria-hidden="true" />
          ) : (
            <ChevronRight className="w-3.5 h-3.5 text-zinc-400 shrink-0" aria-hidden="true" />
          )}
          <span>
            Dossiers, Grafo &amp; Linha Temporal
            {activeRuntimeMode === 'fastapi-postgresql' ? '' : ' (Preview)'}
          </span>
          <span className="text-zinc-500">({totalCount})</span>
        </button>
        <button
          type="button"
          onClick={() => {
            if (!expanded) setExpanded(true);
            void loadDossiers(true);
          }}
          disabled={loading}
          className="inline-flex items-center gap-1 text-[10px] text-zinc-400 hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
          title="Actualizar vista preview de dossiers, grafo e linha temporal"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      {expanded && (
        <div className="p-2 space-y-2.5 text-[10px]">
          {/* Clearance & Storage Lock Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 pb-1.5 border-b border-[#1c1f24] font-mono">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-zinc-500">armazenamento:</span>
              <span
                className={`px-1.5 py-0.5 border rounded ${
                  storageModeLabel === 'in-memory-preview'
                    ? 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10'
                    : storageModeLabel === 'postgresql'
                      ? 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30'
                      : 'border-zinc-700 text-zinc-400 bg-zinc-900/60'
                }`}
              >
                {storageModeLabel}
              </span>
              {hasLoadedBatch && provenanceBadge(isSyntheticBatch)}
              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 border border-zinc-700 bg-zinc-900/60 text-zinc-300 rounded">
                <Lock className="w-2.5 h-2.5 text-[#c9a24b]" aria-hidden="true" />
                <span>tecto: {clearanceCeilingLabel}</span>
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {onOpenWindow && (
                <>
                  <button
                    type="button"
                    onClick={() => onOpenWindow('connectors')}
                    className="h-6 px-2 text-[9px] font-mono border border-[#2c3038] text-zinc-300 hover:text-white hover:bg-zinc-800/60 rounded cursor-pointer whitespace-nowrap"
                  >
                    ← OSINT &amp; Triagem
                  </button>
                  {canCrossLink && (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenWindow('search', {
                          initialSearchTab: 'crosslink',
                          initialCorrelationKeys: correlationContext?.keys,
                          initialEntityType: correlationContext?.entityType,
                          initialEntityRef: correlationContext?.entityRef,
                        })
                      }
                      className="h-6 px-2 text-[9px] font-mono border border-[#2c3038] text-zinc-300 hover:text-white hover:bg-zinc-800/60 rounded cursor-pointer whitespace-nowrap"
                    >
                      ← Correlação
                    </button>
                  )}
                </>
              )}
              <button
                type="button"
                disabled={!canCreateFastApiDossier}
                onClick={() => setCreateOpen((prev) => !prev)}
                title={
                  canCreateFastApiDossier
                    ? 'Criar novo dossier operacional no backend FastAPI'
                    : (activeRuntimeMode === 'fastapi-postgresql'
                        ? fastApiPage?.actionsDisabledReason
                        : response?.actionsDisabledReason) ||
                      'Persistência de dossiers bloqueada (DOSSIER_STORAGE_NOT_CONFIGURED).'
                }
                className={`h-6 px-2 text-[10px] font-mono border rounded whitespace-nowrap ${
                  canCreateFastApiDossier
                    ? 'border-[#c9a24b]/60 text-[#e0bd6d] bg-[#c9a24b]/10 hover:bg-[#c9a24b]/20 cursor-pointer'
                    : 'border-[#2c3038] text-zinc-500 bg-zinc-900/60 cursor-not-allowed opacity-60'
                }`}
              >
                {canCreateFastApiDossier ? 'Criar Dossier' : 'Guardar Dossier'}
              </button>
            </div>
          </div>

          {createNotice && (
            <div
              role="status"
              className="p-1.5 border border-emerald-800/60 bg-emerald-950/30 rounded text-emerald-300 font-mono"
            >
              {createNotice}
            </div>
          )}

          {createOpen && canCreateFastApiDossier && (
            <div className="p-2 border border-[#2c3038] bg-[#0e0f12] rounded flex flex-wrap items-center gap-1.5 font-mono">
              <input
                type="text"
                value={newDossierId}
                onChange={(e) => setNewDossierId(e.target.value)}
                placeholder="ID (ex: dos-2026-01)"
                maxLength={128}
                className="h-6 px-1.5 text-[10px] bg-[#14161a] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600"
              />
              <input
                type="text"
                value={newDossierTitle}
                onChange={(e) => setNewDossierTitle(e.target.value)}
                placeholder="Título do dossier"
                maxLength={280}
                className="flex-1 min-w-[160px] h-6 px-1.5 text-[10px] bg-[#14161a] border border-[#2c3038] rounded text-zinc-100 placeholder:text-zinc-600"
              />
              <button
                type="button"
                disabled={creating}
                onClick={() => void handleCreateDossier()}
                className="h-6 px-2 text-[10px] bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded cursor-pointer"
              >
                {creating ? 'A criar…' : 'Confirmar'}
              </button>
            </div>
          )}

          {/* Active read-only correlation handoff context */}
          {correlationContext && (
            <div
              data-testid="correlation-handoff-context"
              className="p-2 border border-[#c9a24b]/40 bg-[#17130d] rounded font-mono space-y-1.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-[#e0bd6d]">
                  Contexto de Correlação ({correlationContext.ruleVersion}) · {correlationContext.totalMatches} correspondências
                </span>
                <div className="flex items-center gap-1.5">
                  <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                    NÃO PERSISTIDO
                  </span>
                  <button
                    type="button"
                    onClick={() => setCorrelationContext(null)}
                    className="text-[9px] text-zinc-400 hover:text-zinc-100 underline cursor-pointer"
                  >
                    Limpar contexto
                  </button>
                </div>
              </div>
              <p className="text-[9px] text-zinc-400">
                origens: {correlationContext.sourceIds.join(', ') || '—'} · proveniência:{' '}
                {correlationContext.provenance.join(', ') || '—'} · sem auto-promoção a facto confirmado.
              </p>
              {correlationContext.matches.length > 0 && (
                <ul className="divide-y divide-[#2a2318] border border-[#2a2318] rounded bg-[#100e0a]">
                  {correlationContext.matches.slice(0, 6).map((m) => (
                    <li
                      key={`${m.rule_id}-${m.source_ids.join('-')}`}
                      className="px-2 py-1 text-[9px] text-zinc-300 flex flex-wrap items-center justify-between gap-2"
                    >
                      <span>
                        <strong className="text-zinc-100">{m.rule_id}</strong> ({m.source_ids.join(' ↔ ')}) — {m.reason}
                      </span>
                      <span className="text-[#e0bd6d] tabular-nums">score {m.score}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* Explicit technical notice when clearance provider is unconfigured */}
          <div className="p-1.5 border border-[#c9a24b]/30 bg-[#1a160f] rounded text-[#e0bd6d] font-mono flex items-start gap-1.5">
            <Lock className="w-3 h-3 shrink-0 mt-0.5" aria-hidden="true" />
            <span>
              {clearanceLockedLabel} — Conteúdo acima de {clearanceCeilingLabel} retido até
              activação homologada do provedor de credenciação.
            </span>
          </div>

          {loading && (
            <p className="text-zinc-400 font-mono">
              A carregar dossiers, grafo e linha temporal…
            </p>
          )}

          {unavailable && (
            <div className="space-y-2">
              <div
                role="status"
                className="p-2 border border-[#c9a24b]/30 bg-[#1a160f] rounded text-[#e0bd6d] font-mono space-y-0.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>{unavailable.code}</span>
                  <div className="flex items-center gap-1.5">
                    {unavailable.httpStatus !== undefined && <span>HTTP {unavailable.httpStatus}</span>}
                    <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/50 bg-[#c9a24b]/10 rounded">
                      {DEMO_MODE_BANNER}
                    </span>
                  </div>
                </div>
                <p>{unavailable.message}</p>
              </div>

              <div className="border border-[#1c1f24] rounded bg-[#0e0f12] divide-y divide-[#1c1f24]">
                {DEMO_FALLBACK_DOSSIERS.map((dos) => (
                  <div key={dos.dossier_id} className="p-2 space-y-1 font-mono">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-zinc-200 font-medium">{dos.title}</span>
                      <div className="flex items-center gap-1">
                        <span className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded">
                          {DEMO_DATA_BADGE}
                        </span>
                        <span className="px-1.5 py-0.5 text-[9px] border border-zinc-700 text-zinc-400 bg-zinc-900/60 rounded">
                          {dos.classification_level}
                        </span>
                      </div>
                    </div>
                    <p className="text-zinc-400">
                      Artefactos: {dos.buckets.METADATA.length} · Nós: {dos.graph.nodes.length} · Arestas inferidas: 0 · Eventos: {dos.timeline.length}
                    </p>
                    <p className="text-[9px] text-zinc-500">
                      Pré-visualização sintética somente leitura (acções de escrita bloqueadas até DOSSIERS_STORAGE_ENABLED=true).
                    </p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-2 border border-red-900/60 bg-[#1a1314] rounded text-red-300 flex items-center justify-between gap-2 font-mono"
            >
              <div className="flex items-center gap-1.5 min-w-0">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0 text-red-400" aria-hidden="true" />
                <span className="shrink-0">{error.code}</span>
                <span className="truncate">{error.message}</span>
              </div>
              {error.httpStatus !== undefined && (
                <span className="shrink-0 text-red-400">HTTP {error.httpStatus}</span>
              )}
            </div>
          )}

          {!loading &&
            !unavailable &&
            !error &&
            activeRuntimeMode === 'fastapi-postgresql' &&
            fastApiPage && (
              <div className="flex flex-wrap items-center justify-between gap-2 px-2 py-1 border border-[#1c1f24] bg-[#0e0f12] rounded font-mono text-zinc-400">
                <div className="flex items-center gap-2">
                  <span>
                    página: {fastApiPage.offset + (fastApiItems.length > 0 ? 1 : 0)}–
                    {fastApiPage.offset + fastApiItems.length} / {fastApiPage.total}
                  </span>
                  <select
                    aria-label="Registos por página"
                    value={pageLimit}
                    onChange={(e) => {
                      const nextLimit = Number(e.target.value);
                      setPageLimit(nextLimit);
                      setPageOffset(0);
                      void loadDossiers(false, nextLimit, 0);
                    }}
                    className="bg-[#14161a] border border-[#2c3038] rounded px-1 py-0.5 text-[9px] text-zinc-200"
                  >
                    <option value={25}>25</option>
                    <option value={50}>50</option>
                    <option value={100}>100</option>
                  </select>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    disabled={pageOffset <= 0 || loading}
                    onClick={() => {
                      const nextOffset = Math.max(0, pageOffset - pageLimit);
                      setPageOffset(nextOffset);
                      void loadDossiers(false, pageLimit, nextOffset);
                    }}
                    className="px-1.5 py-0.5 border border-[#2c3038] rounded text-[9px] disabled:opacity-40 cursor-pointer"
                  >
                    Anterior
                  </button>
                  <button
                    type="button"
                    disabled={pageOffset + pageLimit >= fastApiPage.total || loading}
                    onClick={() => {
                      const nextOffset = pageOffset + pageLimit;
                      setPageOffset(nextOffset);
                      void loadDossiers(false, pageLimit, nextOffset);
                    }}
                    className="px-1.5 py-0.5 border border-[#2c3038] rounded text-[9px] disabled:opacity-40 cursor-pointer"
                  >
                    Seguinte
                  </button>
                </div>
              </div>
            )}

          {!loading &&
            !unavailable &&
            !error &&
            hasLoadedBatch &&
            (activeRuntimeMode === 'fastapi-postgresql'
              ? fastApiItems.length === 0
              : (response?.items.length ?? 0) === 0) && (
              <div className="p-2 border border-[#1c1f24] bg-[#0e0f12] rounded text-zinc-400 font-mono">
                Sem dossiers disponíveis. Registos autorizados serão projectados aqui sem inferência
                de arestas nem fabricação de factos.
              </div>
            )}

          {!loading && !unavailable && !error && activeDossier && (
            <div className="space-y-2.5">
              {/* Dossier Selector / Header */}
              <div className="flex flex-wrap items-center justify-between gap-2 p-2 border border-[#1c1f24] bg-[#0e0f12] rounded font-mono">
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-zinc-100 font-medium">{activeDossier.title}</span>
                    {provenanceBadge(activeDossier.is_synthetic)}
                    <span
                      className={`px-1.5 py-0.5 text-[9px] border rounded ${validationBadgeClass(activeDossier.validation_state)}`}
                    >
                      {VALIDATION_BADGE_LABELS[activeDossier.validation_state]}
                    </span>
                    <span className="px-1.5 py-0.5 text-[9px] border border-zinc-700 text-zinc-300 bg-zinc-900/60 rounded">
                      {activeDossier.classification_level}
                    </span>
                  </div>
                  <div className="text-zinc-500 flex flex-wrap items-center gap-2">
                    <span>id: {activeDossier.dossier_id}</span>
                    <span>correlation_id: {activeDossier.correlation_id}</span>
                    {activeDossier.withheld_classified_items > 0 && (
                      <span className="text-[#e0bd6d]">
                        retidos: {activeDossier.withheld_classified_items}
                      </span>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {activeRuntimeMode === 'fastapi-postgresql' && canExecute && (
                    <button
                      type="button"
                      disabled={exportingPdf}
                      data-testid="dossier-export-pdf-btn"
                      onClick={async () => {
                        setExportingPdf(true);
                        setPdfNotice(null);
                        try {
                          const exported = await apiClient.exportDossierBriefingPdf(
                            activeDossier.dossier_id,
                          );
                          const objectUrl = URL.createObjectURL(exported.blob);
                          const link = document.createElement('a');
                          link.href = objectUrl;
                          link.download = exported.filename;
                          document.body.appendChild(link);
                          link.click();
                          link.remove();
                          setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
                          const shortHash = exported.sha256 ? exported.sha256.slice(0, 8) : 'n/d';
                          setPdfNotice({
                            tone: 'ok',
                            text: `PDF · ${exported.classification}${exported.isSynthetic ? ' · SINTÉTICO' : ''} · SHA-256 ${shortHash}`,
                          });
                        } catch (err) {
                          const norm = normalizeError(err);
                          const statusTag = norm.httpStatus ? `HTTP ${norm.httpStatus} · ` : '';
                          setPdfNotice({
                            tone: 'err',
                            text: `${statusTag}${norm.code}`,
                          });
                        } finally {
                          setExportingPdf(false);
                        }
                      }}
                      className="h-6 inline-flex items-center gap-1 px-2 text-[9px] font-mono border border-[#c9a24b]/50 bg-[#c9a24b]/10 text-[#f0d592] hover:bg-[#c9a24b]/20 disabled:opacity-50 rounded cursor-pointer"
                    >
                      <Download className="w-3 h-3" aria-hidden="true" />
                      <span>{exportingPdf ? 'A gerar PDF…' : 'Exportar PDF'}</span>
                    </button>
                  )}
                  {pdfNotice && (
                    <span
                      role={pdfNotice.tone === 'err' ? 'alert' : 'status'}
                      data-testid="dossier-export-pdf-status"
                      className={`px-1.5 py-0.5 text-[9px] font-mono border rounded ${
                        pdfNotice.tone === 'ok'
                          ? 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30'
                          : 'border-red-900/70 text-red-300 bg-red-950/40'
                      }`}
                    >
                      {pdfNotice.text}
                    </span>
                  )}
                  {(selectedNodeId || selectedArtifactId || selectedEventId) && (
                    <button
                      type="button"
                      onClick={clearSelection}
                      className="h-6 px-2 text-[9px] font-mono border border-[#2c3038] text-zinc-300 hover:text-white hover:bg-zinc-800/60 rounded cursor-pointer"
                    >
                      Limpar selecção
                    </button>
                  )}
                </div>
              </div>

              {/* 3 Synchronized Lenses: Dossier Buckets | Graph | Timeline */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-2">
                {/* Lens 1: Dossier (4 separated evidence buckets) */}
                <div className="border border-[#1c1f24] rounded bg-[#0e0f12] flex flex-col min-h-0">
                  <div className="flex items-center gap-1.5 px-2 py-1.5 border-b border-[#1c1f24] bg-[#14161a] font-mono text-zinc-200">
                    <FileText className="w-3 h-3 text-zinc-400" aria-hidden="true" />
                    <span>Dossier ({activeDossier.artifacts.length})</span>
                  </div>
                  <div className="p-2 space-y-2 max-h-[260px] overflow-auto sinse-scroll">
                    {BUCKET_ORDER.map((bucket) => {
                      const items = activeDossier.buckets[bucket] ?? [];
                      return (
                        <div key={bucket} className="space-y-1">
                          <div className="flex items-center justify-between font-mono text-[9px] text-zinc-500 uppercase tracking-wide">
                            <span>{BUCKET_LABELS[bucket]}</span>
                            <span className="tabular-nums">{items.length}</span>
                          </div>
                          {items.length === 0 ? (
                            <p className="text-zinc-600 font-mono text-[9px] pl-1">Nenhum item.</p>
                          ) : (
                            <div className="space-y-1">
                              {items.map((art) => {
                                const isSelected = selectedArtifactId === art.artifact_id;
                                return (
                                  <button
                                    key={art.artifact_id}
                                    type="button"
                                    onClick={() => handleSelectArtifact(art.artifact_id)}
                                    className={`w-full text-left p-1.5 border rounded font-mono transition-colors cursor-pointer ${
                                      isSelected
                                        ? 'border-[#c9a24b]/80 bg-[#c9a24b]/10 text-zinc-100'
                                        : 'border-[#23262c] bg-[#121418] text-zinc-300 hover:bg-zinc-800/40'
                                    }`}
                                  >
                                    <div className="flex flex-wrap items-center gap-1 mb-0.5">
                                      <span className="text-zinc-100 truncate">
                                        {art.artifact_id}
                                      </span>
                                      {provenanceBadge(art.is_synthetic)}
                                      <span
                                        className={`px-1 py-0.5 text-[8px] border rounded ${validationBadgeClass(art.validation_state)}`}
                                      >
                                        {VALIDATION_BADGE_LABELS[art.validation_state]}
                                      </span>
                                    </div>
                                    <p className="text-[9px] text-zinc-400 break-words">
                                      {art.summary}
                                    </p>
                                    <div className="mt-0.5 text-[8px] text-zinc-500 flex flex-wrap gap-x-2">
                                      <span>fonte: {art.source}</span>
                                      <span>tipo: {art.type}</span>
                                      <span>
                                        data: {art.provenance_date ?? 'sem data comprovada'}
                                      </span>
                                    </div>
                                  </button>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Lens 2: Graph (stable node/edge IDs, zero inferred relations) */}
                <div className="border border-[#1c1f24] rounded bg-[#0e0f12] flex flex-col min-h-0">
                  <div className="flex items-center justify-between px-2 py-1.5 border-b border-[#1c1f24] bg-[#14161a] font-mono text-zinc-200">
                    <span className="flex items-center gap-1.5">
                      <GitBranch className="w-3 h-3 text-zinc-400" aria-hidden="true" />
                      <span>
                        Grafo ({activeDossier.graph.nodes.length} nós /{' '}
                        {activeDossier.graph.edges.length} arestas)
                      </span>
                    </span>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        data-testid="toggle-lineage-panel-btn"
                        onClick={() => setLineagePanelOpen((prev) => !prev)}
                        className="px-1.5 py-0.5 text-[8.5px] border border-[#2d333d] text-zinc-200 bg-[#181b21] hover:bg-[#232730] rounded cursor-pointer"
                      >
                        {lineagePanelOpen ? 'Fechar linhagem' : 'Linhagem'}
                      </button>
                      <button
                        type="button"
                        data-testid="toggle-graph-explorer-btn"
                        onClick={() => setGraphExplorerOpen((prev) => !prev)}
                        className="px-1.5 py-0.5 text-[8.5px] border border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10 hover:bg-[#c9a24b]/20 rounded cursor-pointer"
                      >
                        {graphExplorerOpen ? 'Fechar explorador' : 'Explorar'}
                      </button>
                    </div>
                  </div>
                  <div className="p-2 space-y-2 max-h-[260px] overflow-auto sinse-scroll">
                    {activeDossier.graph.nodes.length > 0 && (
                      <svg
                        viewBox="0 0 360 124"
                        className="w-full h-[110px] border border-[#1c1f24] bg-[#0b0c0f] rounded"
                        role="img"
                        aria-label="Visualização esquemática do grafo de relações verificadas"
                      >
                        {activeDossier.graph.edges.map((edge) => {
                          const from = nodePositions.get(edge.source_node_id);
                          const to = nodePositions.get(edge.target_node_id);
                          if (!from || !to) return null;
                          return (
                            <line
                              key={edge.edge_id}
                              x1={from.x}
                              y1={from.y}
                              x2={to.x}
                              y2={to.y}
                              stroke="#c9a24b"
                              strokeOpacity={0.75}
                              strokeWidth={1.5}
                            />
                          );
                        })}
                        {activeDossier.graph.nodes.map((node) => {
                          const pos = nodePositions.get(node.node_id);
                          if (!pos) return null;
                          const isSelected = selectedNodeId === node.node_id;
                          return (
                            <g
                              key={node.node_id}
                              onClick={() => handleSelectNode(node.node_id)}
                              className="cursor-pointer"
                            >
                              <circle
                                cx={pos.x}
                                cy={pos.y}
                                r={isSelected ? 10 : 7}
                                fill={isSelected ? '#c9a24b' : '#27272a'}
                                stroke={isSelected ? '#f4e1a6' : '#52525b'}
                                strokeWidth={1.5}
                              />
                              <text
                                x={pos.x}
                                y={pos.y + 18}
                                textAnchor="middle"
                                fill={isSelected ? '#f4f4f5' : '#a1a1aa'}
                                fontSize="8"
                                fontFamily="monospace"
                              >
                                {node.label.slice(0, 14)}
                              </text>
                            </g>
                          );
                        })}
                      </svg>
                    )}

                    <div className="space-y-1">
                      {activeDossier.graph.nodes.map((node) => {
                        const isSelected = selectedNodeId === node.node_id;
                        return (
                          <button
                            key={node.node_id}
                            type="button"
                            onClick={() => handleSelectNode(node.node_id)}
                            className={`w-full text-left p-1.5 border rounded font-mono transition-colors cursor-pointer ${
                              isSelected
                                ? 'border-[#c9a24b]/80 bg-[#c9a24b]/10 text-zinc-100'
                                : 'border-[#23262c] bg-[#121418] text-zinc-300 hover:bg-zinc-800/40'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1">
                              <span className="text-zinc-100 truncate">{node.label}</span>
                              {provenanceBadge(node.is_synthetic)}
                            </div>
                            <div className="text-[8px] text-zinc-500 flex flex-wrap gap-x-2 mt-0.5">
                              <span>{node.node_id}</span>
                              <span>{node.node_type}</span>
                              <span>artefactos: {node.artifact_ids.length}</span>
                            </div>
                          </button>
                        );
                      })}
                    </div>

                    {activeDossier.graph.edges.length === 0 ? (
                      <p className="text-[9px] font-mono text-zinc-500 border border-dashed border-[#2c3038] rounded p-1.5">
                        Sem arestas verificadas. Coincidências e relações inferidas não são
                        projectadas como factos.
                      </p>
                    ) : (
                      <div className="space-y-1">
                        {activeDossier.graph.edges.map((edge) => (
                          <div
                            key={edge.edge_id}
                            className="p-1.5 border border-[#23262c] bg-[#121418] rounded font-mono text-[9px] text-zinc-300"
                          >
                            <div className="flex flex-wrap items-center gap-1">
                              <span className="text-zinc-100">{edge.relation_type}</span>
                              {provenanceBadge(edge.is_synthetic)}
                            </div>
                            <p className="text-zinc-500">
                              {edge.source_node_id} → {edge.target_node_id}
                            </p>
                            <p className="text-zinc-400">
                              base: {edge.explicit_basis} (ev: {edge.evidence_artifact_id})
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* Lens 3: Timeline (chronological order, undated explicitly labeled) */}
                <div className="border border-[#1c1f24] rounded bg-[#0e0f12] flex flex-col min-h-0">
                  <div className="flex items-center gap-1.5 px-2 py-1.5 border-b border-[#1c1f24] bg-[#14161a] font-mono text-zinc-200">
                    <Clock className="w-3 h-3 text-zinc-400" aria-hidden="true" />
                    <span>Linha Temporal ({activeDossier.timeline.length})</span>
                  </div>
                  <div className="p-2 space-y-1.5 max-h-[260px] overflow-auto sinse-scroll">
                    {activeDossier.timeline.length === 0 ? (
                      <p className="text-zinc-500 font-mono text-[9px]">Sem eventos temporais.</p>
                    ) : (
                      activeDossier.timeline.map((ev) => {
                        const isSelected = selectedEventId === ev.event_id;
                        return (
                          <button
                            key={ev.event_id}
                            type="button"
                            onClick={() => handleSelectEvent(ev.event_id)}
                            className={`w-full text-left p-1.5 border rounded font-mono transition-colors cursor-pointer ${
                              isSelected
                                ? 'border-[#c9a24b]/80 bg-[#c9a24b]/10 text-zinc-100'
                                : 'border-[#23262c] bg-[#121418] text-zinc-300 hover:bg-zinc-800/40'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-1 mb-0.5">
                              <span className="text-[9px] text-zinc-400 tabular-nums">
                                {ev.occurred_at_utc ?? 'sem data comprovada'}
                              </span>
                              <span
                                className={`px-1 py-0.5 text-[8px] border rounded ${validationBadgeClass(ev.validation_state)}`}
                              >
                                {VALIDATION_BADGE_LABELS[ev.validation_state]}
                              </span>
                            </div>
                            <p className="text-zinc-100 break-words">{ev.label}</p>
                            <div className="mt-0.5 text-[8px] text-zinc-500 flex flex-wrap gap-x-2">
                              <span>{ev.event_id}</span>
                              <span>{BUCKET_LABELS[ev.bucket]}</span>
                              <span>fonte: {ev.source}</span>
                            </div>
                          </button>
                        );
                      })
                    )}
                  </div>
                </div>
              </div>

              {graphExplorerOpen && (
                <GraphExplorerPanel
                  dossier={activeDossier}
                  selectedNodeId={selectedNodeId}
                  onSelectNode={handleSelectNode}
                  onSelectArtifact={handleSelectArtifact}
                />
              )}

              {lineagePanelOpen && (
                <LineageProvenancePanel
                  dossier={activeDossier}
                  viewerClearanceLevel={activeDossier.clearance_ceiling}
                  onSelectNode={handleSelectNode}
                  onSelectArtifact={handleSelectArtifact}
                />
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
