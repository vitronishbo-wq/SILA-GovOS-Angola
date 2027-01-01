import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  ClipboardList,
  Folder,
  GitBranch,
  Lock,
  MapPin,
  RefreshCw,
  Search,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  ApiError,
  apiClient,
  DOSSIERS_TRIAGE_PAGE_DEFAULT,
  type CorrelationResponse,
} from '../api/client';
import {
  DEMO_DATA_BADGE,
  DEMO_FALLBACK_DOSSIERS,
  DEMO_FALLBACK_TRIAGE,
  canRenderDemoFallback,
} from '../api/demoFallback';
import { fetchBackendRuntime, resolveRouteSupport } from '../api/runtime';
import {
  OFFICIAL_COMMUNES_SEED,
  OFFICIAL_MUNICIPALITIES_SEED,
  OFFICIAL_PROVINCES_SEED,
  TERRITORIAL_DATASET_VERSION,
} from '../geo/domain/angolaGeography';
import {
  ANGOLA_MAP_GEOMETRY_STATUS,
  ANGOLA_PROJECTED_PROVINCES,
  ANGOLA_VIEWBOX_HEIGHT,
  ANGOLA_VIEWBOX_WIDTH,
} from '../geo/domain/angolaVectorMapData';
import type { OfficialProvinceId } from '../geo/domain/geography';
import {
  getProvinceBounds,
  resolveObservationVisualPositions,
} from '../geo/domain/provinceGeometry';
import {
  classifyAnchorKind,
  extractExplicitCoordinateSample,
  extractProvinceMentions,
  groupRecordsByProvince,
  type SituationalAnchorKind,
  type SituationalOriginClass,
  type SituationalRecord,
} from '../geo/situational';
import {
  buildTimelineHistogram,
  filterRecordsByTimelineWindow,
  type TimelineWindowState,
} from '../geo/timeline';
import { useAccessControl } from './AccessControl';
import { GeoTimelineBar } from './GeoTimelineBar';
import type {
  DossierWorkspaceRecord,
  FastApiDossierSummary,
  GeoCatalogResponse,
  MetadataRecord,
  OperationalWindow,
  WindowType,
} from '../types/sinse';

export interface GeoSituationalPanelProps {
  onOpenWindow?: (type: WindowType, payload?: OperationalWindow['payload']) => void;
}

interface SourceHealthNote {
  label: string;
  state: 'live' | 'preview' | 'demo-fallback' | 'unavailable' | 'denied' | 'blocked';
  detail: string;
}

function asText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  return '';
}

function resolveOriginClass(
  isSynthetic: boolean,
  runtimeKind: 'fastapi-live' | 'node-preview' | 'demo-fallback',
): SituationalOriginClass {
  if (isSynthetic || runtimeKind === 'demo-fallback') return 'SYNTHETIC';
  if (runtimeKind === 'fastapi-live') return 'PERSISTED';
  return 'DERIVED_PROVISIONAL';
}

function originBadgeMeta(originClass: SituationalOriginClass): { label: string; className: string } {
  switch (originClass) {
    case 'PERSISTED':
      return {
        label: 'PERSISTIDO',
        className: 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30',
      };
    case 'SYNTHETIC':
      return {
        label: DEMO_DATA_BADGE,
        className: 'border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10',
      };
    case 'DERIVED_PROVISIONAL':
      return {
        label: 'PREVIEW / DERIVADO',
        className: 'border-sky-800/70 text-sky-300 bg-sky-950/30',
      };
    case 'UNAVAILABLE':
      return {
        label: 'INDISPONÍVEL',
        className: 'border-zinc-700 text-zinc-400 bg-zinc-900/60',
      };
  }
}

function anchorBadgeMeta(anchorKind: SituationalAnchorKind): { label: string; className: string } {
  switch (anchorKind) {
    case 'EXPLICIT_COORDINATE':
      return {
        label: 'COORD. EXPLÍCITA',
        className: 'border-sky-700/70 text-sky-300 bg-sky-950/30',
      };
    case 'INFERRED_TERRITORIAL_TEXT':
      return {
        label: 'INFERÊNCIA TEXTUAL',
        className: 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10',
      };
    case 'UNANCHORED':
      return {
        label: 'SEM ANCORAGEM',
        className: 'border-zinc-700 text-zinc-400 bg-zinc-900/60',
      };
  }
}

function buildRecordFromTriageRaw(
  item: Record<string, unknown>,
  idx: number,
  runtimeKind: 'fastapi-live' | 'node-preview' | 'demo-fallback',
  batchSynthetic = false,
): SituationalRecord {
  const id = asText(item.id ?? item.item_id ?? `triage-${idx}`);
  const title = asText(item.title ?? item.summary ?? item.query ?? id) || `Item de triagem ${id}`;
  const summary = asText(item.summary ?? item.detail ?? item.payload_excerpt ?? item.provenance ?? '');
  const sourceLabel = asText(item.source_id ?? item.provenance ?? 'TRIAGEM');
  const timestamp = asText(item.fetched_at_utc ?? item.created_at_utc ?? item.createdAt) || null;
  const isSynthetic =
    batchSynthetic || item.is_synthetic === true || runtimeKind === 'demo-fallback';
  const searchText = [title, summary, sourceLabel, asText(item.status), asText(item.region)].join(' ');
  const matchedProvinceIds = extractProvinceMentions(searchText);
  const coordinateSample = extractExplicitCoordinateSample(item, {
    isSynthetic,
    fallbackTimestamp: timestamp,
  });
  return {
    id,
    kind: 'triage',
    originClass: resolveOriginClass(isSynthetic, runtimeKind),
    title,
    summary: summary || 'Registo em quarentena / triagem.',
    sourceLabel,
    timestamp,
    isSynthetic,
    validationState: asText(item.status) || null,
    classificationLevel: asText(item.classification_level) || null,
    searchText,
    matchedProvinceIds,
    coordinateSample,
    anchorKind: classifyAnchorKind(coordinateSample, matchedProvinceIds),
    targetWindow: 'connectors',
    targetQuery: title,
  };
}

function buildRecordFromDossier(
  dossier: DossierWorkspaceRecord | FastApiDossierSummary,
  runtimeKind: 'fastapi-live' | 'node-preview' | 'demo-fallback',
  batchSynthetic = false,
): SituationalRecord {
  const isWorkspace = 'artifacts' in dossier;
  const artifactText = isWorkspace
    ? dossier.artifacts.map((a) => `${a.summary} ${a.source}`).join(' ')
    : '';
  const graphText = isWorkspace
    ? dossier.graph.nodes.map((n) => `${n.label} ${n.node_type}`).join(' ')
    : '';
  const searchText = [dossier.title, dossier.correlation_id, artifactText, graphText].join(' ');
  const isSynthetic =
    batchSynthetic || dossier.is_synthetic === true || runtimeKind === 'demo-fallback';
  const timestamp = isWorkspace
    ? (dossier.timeline[0]?.occurred_at_utc ?? null)
    : (dossier.updated_at_utc ?? dossier.created_at_utc ?? null);
  const matchedProvinceIds = extractProvinceMentions(searchText);
  return {
    id: dossier.dossier_id,
    kind: 'dossier',
    originClass: resolveOriginClass(isSynthetic, runtimeKind),
    title: dossier.title,
    summary: isWorkspace
      ? `${dossier.artifacts.length} artefacto(s) · ${dossier.graph.nodes.length} nó(s) · ${dossier.timeline.length} evento(s)`
      : `Classificação ${dossier.classification_level} · ${dossier.validation_state}`,
    sourceLabel: isSynthetic ? 'DOSSIER-SINTÉTICO' : 'DOSSIER-OPERACIONAL',
    timestamp,
    isSynthetic,
    validationState: dossier.validation_state,
    classificationLevel: dossier.classification_level,
    searchText,
    matchedProvinceIds,
    coordinateSample: null,
    anchorKind: classifyAnchorKind(null, matchedProvinceIds),
    targetWindow: 'workspace',
    targetDossierId: dossier.dossier_id,
  };
}

function buildRecordFromMetadata(
  meta: MetadataRecord,
  runtimeKind: 'fastapi-live' | 'node-preview',
): SituationalRecord {
  const attrsRecord = (meta.attributes ?? {}) as Record<string, unknown>;
  const attrs = Object.entries(attrsRecord)
    .map(([k, v]) => `${k} ${v ?? ''}`)
    .join(' ');
  const searchText = [
    meta.recordKey,
    meta.entityType,
    meta.entityRef,
    meta.provenance,
    meta.sourceRef,
    (meta.tags ?? []).join(' '),
    attrs,
  ].join(' ');
  const matchedProvinceIds = extractProvinceMentions(searchText);
  // Note: core.v1.json intentionally denies PII/GPS keys inside MetadataRecord attributes;
  // coordinateSample stays null unless explicit WGS84 fields are genuinely present.
  const coordinateSample = extractExplicitCoordinateSample(attrsRecord, {
    isSynthetic: false,
    fallbackTimestamp: meta.updatedAt ?? meta.createdAt ?? null,
  });
  return {
    id: meta.id,
    kind: 'metadata',
    originClass: resolveOriginClass(false, runtimeKind),
    title: `${meta.entityRef} (${meta.entityType})`,
    summary: `${meta.recordKey} · fonte ${meta.sourceRef} · v${meta.version}`,
    sourceLabel: meta.provenance || meta.sourceRef || 'METADADOS',
    timestamp: meta.updatedAt ?? meta.createdAt ?? null,
    isSynthetic: false,
    validationState: meta.archived ? 'ARQUIVADO' : 'METADADO',
    classificationLevel: null,
    searchText,
    matchedProvinceIds,
    coordinateSample,
    anchorKind: classifyAnchorKind(coordinateSample, matchedProvinceIds),
    targetWindow: 'search',
    targetQuery: meta.entityRef,
  };
}

function sourceStateTone(state: SourceHealthNote['state']): string {
  switch (state) {
    case 'live':
      return 'border-emerald-800/60 text-emerald-300 bg-emerald-950/30';
    case 'preview':
      return 'border-sky-800/60 text-sky-300 bg-sky-950/30';
    case 'demo-fallback':
      return 'border-[#c9a24b]/45 text-[#e0bd6d] bg-[#c9a24b]/10';
    case 'denied':
    case 'blocked':
      return 'border-red-900/70 text-red-300 bg-red-950/30';
    default:
      return 'border-zinc-700 text-zinc-300 bg-zinc-900/60';
  }
}

export function GeoSituationalPanel({ onOpenWindow }: GeoSituationalPanelProps) {
  const { authenticated, hasPermission } = useAccessControl();
  const canSearch = authenticated && hasPermission('search:execute');
  const canReadMetadata = authenticated && hasPermission('metadata:read');
  const canCrossLink = authenticated && hasPermission('crosslink:execute');

  const [loading, setLoading] = useState(false);
  const [loadedOnce, setLoadedOnce] = useState(false);
  const [records, setRecords] = useState<SituationalRecord[]>([]);
  const [sourceNotes, setSourceNotes] = useState<SourceHealthNote[]>([]);
  const [catalogStatus, setCatalogStatus] = useState<GeoCatalogResponse['data'] | null>(null);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const [usingDemoData, setUsingDemoData] = useState(false);
  const [selectedProvinceId, setSelectedProvinceId] = useState<OfficialProvinceId | null>(null);
  const [zoomSelected, setZoomSelected] = useState(false);
  const [showMunicipalities, setShowMunicipalities] = useState(false);
  const [showUnmatched, setShowUnmatched] = useState(false);
  const [kindFilter, setKindFilter] = useState<'all' | 'triage' | 'dossier' | 'metadata'>('all');
  const [timelineWindow, setTimelineWindow] = useState<TimelineWindowState>({
    startIndex: 0,
    endIndex: 0,
    includeUndated: true,
  });
  const [corrLoading, setCorrLoading] = useState(false);
  const [corrResult, setCorrResult] = useState<CorrelationResponse | null>(null);
  const [corrError, setCorrError] = useState<string | null>(null);

  const seqRef = useRef(0);
  const corrSeqRef = useRef(0);

  const loadSituationalData = useCallback(async () => {
    const seq = ++seqRef.current;
    corrSeqRef.current += 1;
    setCorrResult(null);
    setCorrError(null);

    if (!canSearch) {
      setRecords([]);
      setSourceNotes([]);
      setCatalogStatus(null);
      setCatalogError(null);
      setUsingDemoData(false);
      setSelectedProvinceId(null);
      setZoomSelected(false);
      setShowMunicipalities(false);
      setShowUnmatched(false);
      setKindFilter('all');
      setLoadedOnce(false);
      setLoading(false);
      return;
    }

    setLoading(true);
    setUsingDemoData(false);
    setCatalogError(null);
    const activeRuntime = await fetchBackendRuntime();
    if (seq !== seqRef.current) return;

    const support = resolveRouteSupport(activeRuntime);
    const nextRecords: SituationalRecord[] = [];
    const nextNotes: SourceHealthNote[] = [];
    let anyDemo = false;

    // 1. Server GEO catalog (strictly FastAPI-only; never simulated in node-preview)
    if (support.fastapiGeoCatalog) {
      try {
        const res = await apiClient.getGeoCatalog();
        if (seq !== seqRef.current) return;
        setCatalogStatus(res.data);
        nextNotes.push({
          label: 'Catálogo /api/geo/catalog',
          state: 'live',
          detail: `${res.data.geometryStatus} · ${res.data.counts.provinces} prov.`,
        });
      } catch (err) {
        if (seq !== seqRef.current) return;
        setCatalogStatus(null);
        const status = err instanceof ApiError ? err.status : 0;
        const code = err instanceof ApiError ? (err.code ?? `HTTP_${status}`) : 'NETWORK_ERROR';
        setCatalogError(`${code}${status ? ` (HTTP ${status})` : ''}`);
        nextNotes.push({
          label: 'Catálogo /api/geo/catalog',
          state: status === 401 || status === 403 ? 'denied' : 'unavailable',
          detail: `Fail-closed (${code})`,
        });
      }
    } else {
      setCatalogStatus(null);
      setCatalogError(activeRuntime === 'node-preview' ? 'Sem ligação' : 'Sem ligação');
      nextNotes.push({
        label: 'Catálogo',
        state: 'unavailable',
        detail: 'Sem ligação',
      });
    }

    // 2. Triagem
    if (support.fastapiOsintAndTriage) {
      try {
        const res = await apiClient.getTriage({ limit: DOSSIERS_TRIAGE_PAGE_DEFAULT, offset: 0 });
        if (seq !== seqRef.current) return;
        const items = Array.isArray(res.items) ? res.items : [];
        const batchSynthetic = res.is_synthetic === true;
        items.forEach((it, idx) =>
          nextRecords.push(buildRecordFromTriageRaw(it, idx, 'fastapi-live', batchSynthetic)),
        );
        nextNotes.push({
          label: 'Triagem',
          state: batchSynthetic ? 'demo-fallback' : 'live',
          detail: `${items.length} item(ns)`,
        });
        if (batchSynthetic) anyDemo = true;
      } catch (err) {
        if (seq !== seqRef.current) return;
        const status = err instanceof ApiError ? err.status : undefined;
        const code = err instanceof ApiError ? err.code : undefined;
        if (canRenderDemoFallback(status, code)) {
          DEMO_FALLBACK_TRIAGE.forEach((it, idx) =>
            nextRecords.push(
              buildRecordFromTriageRaw(
                it as unknown as Record<string, unknown>,
                idx,
                'demo-fallback',
              ),
            ),
          );
          anyDemo = true;
          nextNotes.push({
            label: 'Triagem',
            state: 'demo-fallback',
            detail: `${DEMO_DATA_BADGE} (${DEMO_FALLBACK_TRIAGE.length})`,
          });
        } else {
          nextNotes.push({
            label: 'Triagem',
            state: status === 401 || status === 403 ? 'denied' : 'unavailable',
            detail: code ?? `HTTP ${status ?? 0}`,
          });
        }
      }
    } else if (support.expressPreviewOsint) {
      try {
        const res = await apiClient.getOsintPreviewTriage();
        if (seq !== seqRef.current) return;
        const items = Array.isArray(res.items) ? res.items : [];
        const batchSynthetic = res.is_synthetic === true;
        items.forEach((it, idx) =>
          nextRecords.push(buildRecordFromTriageRaw(it, idx, 'node-preview', batchSynthetic)),
        );
        if (batchSynthetic) anyDemo = true;
        nextNotes.push({
          label: 'Triagem (preview)',
          state: batchSynthetic ? 'demo-fallback' : 'preview',
          detail: `${items.length} item(ns)`,
        });
      } catch (err) {
        if (seq !== seqRef.current) return;
        const status = err instanceof ApiError ? err.status : undefined;
        const code = err instanceof ApiError ? err.code : undefined;
        if (canRenderDemoFallback(status, code)) {
          DEMO_FALLBACK_TRIAGE.forEach((it, idx) =>
            nextRecords.push(
              buildRecordFromTriageRaw(
                it as unknown as Record<string, unknown>,
                idx,
                'demo-fallback',
              ),
            ),
          );
          anyDemo = true;
          nextNotes.push({
            label: 'Triagem',
            state: 'demo-fallback',
            detail: `${DEMO_DATA_BADGE} (${DEMO_FALLBACK_TRIAGE.length})`,
          });
        } else {
          nextNotes.push({
            label: 'Triagem',
            state: status === 401 || status === 403 ? 'denied' : 'unavailable',
            detail: code ?? `HTTP ${status ?? 0}`,
          });
        }
      }
    } else {
      nextNotes.push({
        label: 'Triagem',
        state: 'unavailable',
        detail: 'Runtime desconhecido',
      });
    }

    // 3. Dossiers
    if (support.fastapiDossiers) {
      try {
        const res = await apiClient.listDossiers({ limit: DOSSIERS_TRIAGE_PAGE_DEFAULT, offset: 0 });
        if (seq !== seqRef.current) return;
        const batchSynthetic = res.is_synthetic === true;
        res.items.forEach((d) =>
          nextRecords.push(buildRecordFromDossier(d, 'fastapi-live', batchSynthetic)),
        );
        if (batchSynthetic) anyDemo = true;
        nextNotes.push({
          label: 'Dossiers',
          state: batchSynthetic ? 'demo-fallback' : 'live',
          detail: `${res.items.length} registo(s)`,
        });
      } catch (err) {
        if (seq !== seqRef.current) return;
        const status = err instanceof ApiError ? err.status : undefined;
        const code = err instanceof ApiError ? err.code : undefined;
        if (canRenderDemoFallback(status, code)) {
          DEMO_FALLBACK_DOSSIERS.forEach((d) =>
            nextRecords.push(buildRecordFromDossier(d, 'demo-fallback')),
          );
          anyDemo = true;
          nextNotes.push({
            label: 'Dossiers',
            state: 'demo-fallback',
            detail: `${DEMO_DATA_BADGE} (${DEMO_FALLBACK_DOSSIERS.length})`,
          });
        } else {
          nextNotes.push({
            label: 'Dossiers',
            state: status === 401 || status === 403 ? 'denied' : 'unavailable',
            detail: code ?? `HTTP ${status ?? 0}`,
          });
        }
      }
    } else if (support.expressPreviewDossiers) {
      try {
        const res = await apiClient.getDossiersPreview();
        if (seq !== seqRef.current) return;
        const batchSynthetic = res.is_synthetic === true;
        res.items.forEach((d) =>
          nextRecords.push(buildRecordFromDossier(d, 'node-preview', batchSynthetic)),
        );
        if (batchSynthetic) anyDemo = true;
        nextNotes.push({
          label: 'Dossiers (preview)',
          state: batchSynthetic ? 'demo-fallback' : 'preview',
          detail: `${res.items.length} registo(s)`,
        });
      } catch (err) {
        if (seq !== seqRef.current) return;
        const status = err instanceof ApiError ? err.status : undefined;
        const code = err instanceof ApiError ? err.code : undefined;
        if (canRenderDemoFallback(status, code)) {
          DEMO_FALLBACK_DOSSIERS.forEach((d) =>
            nextRecords.push(buildRecordFromDossier(d, 'demo-fallback')),
          );
          anyDemo = true;
          nextNotes.push({
            label: 'Dossiers',
            state: 'demo-fallback',
            detail: `${DEMO_DATA_BADGE} (${DEMO_FALLBACK_DOSSIERS.length})`,
          });
        } else {
          nextNotes.push({
            label: 'Dossiers',
            state: status === 401 || status === 403 ? 'denied' : 'unavailable',
            detail: code ?? `HTTP ${status ?? 0}`,
          });
        }
      }
    } else {
      nextNotes.push({
        label: 'Dossiers',
        state: 'unavailable',
        detail: 'Runtime desconhecido',
      });
    }

    // 4. Metadados (base para correlação cruzada)
    if (canReadMetadata) {
      try {
        const res = await apiClient.listMetadata();
        if (seq !== seqRef.current) return;
        const metaItems = Array.isArray(res.data) ? res.data : [];
        const metaRuntime =
          activeRuntime === 'fastapi-postgresql' ? 'fastapi-live' : 'node-preview';
        metaItems.forEach((m) => nextRecords.push(buildRecordFromMetadata(m, metaRuntime)));
        nextNotes.push({
          label: 'Metadados',
          state: activeRuntime === 'fastapi-postgresql' ? 'live' : 'preview',
          detail: `${metaItems.length} registo(s)`,
        });
      } catch (err) {
        if (seq !== seqRef.current) return;
        const status = err instanceof ApiError ? err.status : undefined;
        const code = err instanceof ApiError ? err.code : undefined;
        nextNotes.push({
          label: 'Metadados',
          state: status === 401 || status === 403 ? 'denied' : 'unavailable',
          detail: code ?? `HTTP ${status ?? 0}`,
        });
      }
    } else {
      nextNotes.push({
        label: 'Metadados',
        state: 'denied',
        detail: 'Requer metadata:read',
      });
    }

    if (seq !== seqRef.current) return;
    setRecords(nextRecords);
    setSourceNotes(nextNotes);
    setUsingDemoData(anyDemo);
    setLoadedOnce(true);
    setLoading(false);
  }, [canSearch, canReadMetadata]);

  useEffect(() => {
    void loadSituationalData();
    return () => {
      seqRef.current += 1;
      corrSeqRef.current += 1;
    };
  }, [loadSituationalData]);

  useEffect(() => {
    if (!canCrossLink) {
      corrSeqRef.current += 1;
      setCorrResult(null);
      setCorrError(null);
      setCorrLoading(false);
    }
  }, [canCrossLink]);

  const runProvinceCorrelation = useCallback(
    async (provinceName: string, provinceCode: string) => {
      if (!canCrossLink) return;
      const seq = ++corrSeqRef.current;
      setCorrLoading(true);
      setCorrError(null);
      setCorrResult(null);
      try {
        const res = await apiClient.correlateMetadata({
          keys: [provinceName, provinceCode],
          ruleVersion: 'correlate.v1',
          maxResults: 10,
        });
        if (seq !== corrSeqRef.current) return;
        setCorrResult(res.data);
      } catch (err) {
        if (seq !== corrSeqRef.current) return;
        const status = err instanceof ApiError ? err.status : 0;
        const code = err instanceof ApiError ? (err.code ?? `HTTP_${status}`) : 'ERROR';
        const message = err instanceof Error ? err.message : 'Falha na correlação territorial.';
        setCorrError(`${code}${status ? ` (HTTP ${status})` : ''}: ${message}`);
      } finally {
        if (seq === corrSeqRef.current) {
          setCorrLoading(false);
        }
      }
    },
    [canCrossLink],
  );

  const filteredByKind = useMemo(() => {
    if (kindFilter === 'all') return records;
    return records.filter((r) => r.kind === kindFilter);
  }, [records, kindFilter]);

  const timelineHistogram = useMemo(
    () => buildTimelineHistogram(filteredByKind),
    [filteredByKind],
  );

  // Reset timeline range to the full span whenever the underlying dataset/kind changes.
  useEffect(() => {
    const lastIdx = Math.max(0, timelineHistogram.buckets.length - 1);
    setTimelineWindow((prev) => ({
      startIndex: 0,
      endIndex: lastIdx,
      includeUndated: prev.includeUndated,
    }));
  }, [records, kindFilter, timelineHistogram.buckets.length]);

  const resetTimelineWindow = useCallback(() => {
    const lastIdx = Math.max(0, timelineHistogram.buckets.length - 1);
    setTimelineWindow({
      startIndex: 0,
      endIndex: lastIdx,
      includeUndated: true,
    });
  }, [timelineHistogram.buckets.length]);

  const filteredRecords = useMemo(
    () => filterRecordsByTimelineWindow(filteredByKind, timelineHistogram, timelineWindow),
    [filteredByKind, timelineHistogram, timelineWindow],
  );

  const grouped = useMemo(() => groupRecordsByProvince(filteredRecords), [filteredRecords]);

  const visualMarkersByProvince = useMemo(() => {
    const out = new Map<OfficialProvinceId, ReturnType<typeof resolveObservationVisualPositions>>();
    for (const prov of OFFICIAL_PROVINCES_SEED) {
      const bucket = grouped.byProvince.get(prov.id);
      if (bucket && bucket.observations.length > 0) {
        out.set(prov.id, resolveObservationVisualPositions(bucket.observations, prov.id));
      }
    }
    return out;
  }, [grouped.byProvince]);

  const municipalitiesByProvince = useMemo(() => {
    const map = new Map<OfficialProvinceId, typeof OFFICIAL_MUNICIPALITIES_SEED>();
    for (const m of OFFICIAL_MUNICIPALITIES_SEED) {
      const list = map.get(m.provinceId) ?? [];
      map.set(m.provinceId, [...list, m]);
    }
    return map;
  }, []);

  const communeCountByProvince = useMemo(() => {
    const map = new Map<OfficialProvinceId, number>();
    for (const c of OFFICIAL_COMMUNES_SEED) {
      map.set(c.provinceId, (map.get(c.provinceId) ?? 0) + 1);
    }
    return map;
  }, []);

  const selectedProvince = selectedProvinceId
    ? OFFICIAL_PROVINCES_SEED.find((p) => p.id === selectedProvinceId) ?? null
    : null;
  const selectedBucket = selectedProvinceId
    ? grouped.byProvince.get(selectedProvinceId) ?? null
    : null;
  const selectedMunicipalities = selectedProvinceId
    ? municipalitiesByProvince.get(selectedProvinceId) ?? []
    : [];
  const selectedCommuneCount = selectedProvinceId
    ? communeCountByProvince.get(selectedProvinceId) ?? 0
    : 0;

  const activeViewBox = useMemo(() => {
    if (zoomSelected && selectedProvinceId) {
      return getProvinceBounds(selectedProvinceId).viewBox;
    }
    return `0 0 ${ANGOLA_VIEWBOX_WIDTH} ${ANGOLA_VIEWBOX_HEIGHT}`;
  }, [zoomSelected, selectedProvinceId]);

  const totalAnchored = grouped.observations.length;
  const operationalSourceNotes = useMemo(
    () => sourceNotes.filter((n) => !n.label.includes('/api/geo/catalog')),
    [sourceNotes],
  );
  const failedOperationalSources = useMemo(
    () =>
      operationalSourceNotes.filter(
        (n) => n.state === 'denied' || n.state === 'unavailable' || n.state === 'blocked',
      ),
    [operationalSourceNotes],
  );
  const allOperationalSourcesFailed =
    loadedOnce &&
    !loading &&
    records.length === 0 &&
    operationalSourceNotes.length > 0 &&
    failedOperationalSources.length === operationalSourceNotes.length;

  const provincesWithSignals = useMemo(
    () =>
      OFFICIAL_PROVINCES_SEED.filter(
        (p) => (grouped.byProvince.get(p.id)?.records.length ?? 0) > 0,
      ).length,
    [grouped.byProvince],
  );

  const toggleProvince = (provinceId: OfficialProvinceId) => {
    corrSeqRef.current += 1;
    setCorrResult(null);
    setCorrError(null);
    setSelectedProvinceId((prev) => {
      if (prev === provinceId) {
        setZoomSelected(false);
        return null;
      }
      return provinceId;
    });
  };

  if (!canSearch) {
    return (
      <div className="h-full flex items-center justify-center p-6">
        <div className="inline-flex items-center gap-2 px-3 py-2 border border-[#2b303a] bg-[#14161a] rounded text-xs font-mono text-zinc-300">
          <Lock className="w-3.5 h-3.5 text-zinc-400" aria-hidden="true" />
          <span>Sem permissão · search:execute</span>
        </div>
      </div>
    );
  }

  return (
    <div
      className="h-full flex flex-col overflow-hidden bg-[#101216] text-zinc-200"
      data-geo-status={ANGOLA_MAP_GEOMETRY_STATUS}
      data-jurisdiction-status="BLOCKED"
    >
      {/* Compact Header with short honest badges only */}
      <div className="shrink-0 px-3 py-2 border-b border-[#23262c] bg-[#121419] space-y-1.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5 min-w-0">
            <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-zinc-100">
              <MapPin className="w-3.5 h-3.5 text-[#c9a24b] shrink-0" aria-hidden="true" />
              <span>GEO Angola</span>
            </span>
            <span
              data-testid="geo-provenance-badge"
              className="px-1.5 py-0.5 text-[10px] font-mono border border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10 rounded whitespace-nowrap"
            >
              {ANGOLA_MAP_GEOMETRY_STATUS}
            </span>
            <span
              data-testid="geo-jurisdiction-blocked-badge"
              className="px-1.5 py-0.5 text-[10px] font-mono border border-red-800/70 text-red-300 bg-red-950/35 rounded whitespace-nowrap"
            >
              Aguarda API oficial IGCA
            </span>
            {catalogError && (
              <span
                data-testid="geo-catalog-unavailable-note"
                className="px-1.5 py-0.5 text-[10px] font-mono border border-zinc-700 text-zinc-300 bg-zinc-900/60 rounded whitespace-nowrap"
              >
                {catalogError}
              </span>
            )}
            {usingDemoData && (
              <span className="px-1.5 py-0.5 text-[10px] font-mono border border-[#c9a24b]/45 text-[#e0bd6d] bg-[#c9a24b]/10 rounded whitespace-nowrap">
                {DEMO_DATA_BADGE}
              </span>
            )}
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => void loadSituationalData()}
            className="min-h-[28px] inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-zinc-200 bg-[#17191f] hover:bg-zinc-800 disabled:opacity-50 border border-[#2c3038] rounded cursor-pointer"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{loading ? 'A carregar…' : 'Actualizar'}</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {sourceNotes.map((note) => (
            <span
              key={note.label}
              className={`px-1.5 py-0.5 text-[10px] font-mono border rounded ${sourceStateTone(note.state)}`}
            >
              {note.label}: {note.detail}
            </span>
          ))}
        </div>
      </div>

      {/* Synchronized Timeline Bar (preserves PROVISIONAL_DERIVED provenance) */}
      <GeoTimelineBar
        histogram={timelineHistogram}
        windowState={timelineWindow}
        onChangeWindow={setTimelineWindow}
        onResetWindow={resetTimelineWindow}
        visibleCount={filteredRecords.length}
        totalCount={filteredByKind.length}
      />

      {/* Main Split Workspace */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] overflow-hidden">
        {/* Left: Vector Map (21 Provinces, PROVISIONAL_DERIVED) */}
        <section
          aria-label="Mapa situacional de Angola (21 províncias provisórias)"
          className="relative flex flex-col min-h-[280px] border-b lg:border-b-0 lg:border-r border-[#23262c] bg-[#0c0e12] overflow-hidden"
        >
          <div className="shrink-0 px-3 py-2 flex flex-wrap items-center justify-between gap-2 border-b border-[#1c1f26] bg-[#111318]">
            <div className="flex flex-wrap items-center gap-1">
              {(
                [
                  ['all', 'Todos'],
                  ['triage', 'Triagem'],
                  ['dossier', 'Dossiers'],
                  ['metadata', 'Metadados'],
                ] as const
              ).map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setKindFilter(value)}
                  className={`px-2 py-1 text-[11px] rounded border transition-colors cursor-pointer ${
                    kindFilter === value
                      ? 'border-[#c9a24b]/60 bg-[#c9a24b]/15 text-[#f0d592]'
                      : 'border-[#272b34] bg-[#15181f] text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1.5">
              {selectedProvinceId && (
                <button
                  type="button"
                  onClick={() => setZoomSelected((prev) => !prev)}
                  className="inline-flex items-center gap-1 px-2 py-1 text-[10px] font-mono border border-[#2d323d] bg-[#161920] hover:bg-zinc-800 text-zinc-200 rounded cursor-pointer"
                >
                  {zoomSelected ? (
                    <>
                      <ZoomOut className="w-3 h-3" aria-hidden="true" />
                      <span>Ver Angola</span>
                    </>
                  ) : (
                    <>
                      <ZoomIn className="w-3 h-3" aria-hidden="true" />
                      <span>Focar província</span>
                    </>
                  )}
                </button>
              )}
              <span className="text-[10px] font-mono text-zinc-400 tabular-nums">
                {provincesWithSignals}/21 prov. · {totalAnchored} obs.
              </span>
            </div>
          </div>

          <div className="relative flex-1 min-h-0 flex items-center justify-center p-2 overflow-hidden">
            <svg
              viewBox={activeViewBox}
              className="w-full h-full max-h-[520px] select-none"
              role="img"
              aria-label="Projecção visual provisória das 21 províncias de Angola (PROVISIONAL_DERIVED)"
            >
              <rect
                x="0"
                y="0"
                width={ANGOLA_VIEWBOX_WIDTH}
                height={ANGOLA_VIEWBOX_HEIGHT}
                fill="#0c0e12"
              />
              {ANGOLA_PROJECTED_PROVINCES.map((prov) => {
                const bucket = grouped.byProvince.get(prov.provinceId);
                const count = bucket?.records.length ?? 0;
                const isSelected = selectedProvinceId === prov.provinceId;
                const fill = isSelected
                  ? 'rgba(201, 162, 75, 0.30)'
                  : count >= 3
                    ? 'rgba(201, 162, 75, 0.22)'
                    : count > 0
                      ? 'rgba(56, 189, 248, 0.18)'
                      : '#141820';
                const stroke = isSelected
                  ? '#e0bd6d'
                  : count > 0
                    ? '#64748b'
                    : '#2a303b';

                return (
                  <g
                    key={prov.provinceId}
                    role="button"
                    tabIndex={0}
                    aria-label={`${prov.name} (${prov.code}) — ${count} registo(s) situacional(ais) provisório(s)`}
                    aria-pressed={isSelected}
                    onClick={() => toggleProvince(prov.provinceId)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        toggleProvince(prov.provinceId);
                      }
                    }}
                    className="cursor-pointer focus:outline-none"
                  >
                    <path
                      d={prov.pathD}
                      fill={fill}
                      stroke={stroke}
                      strokeWidth={isSelected ? 1.8 : 0.85}
                      className="transition-colors duration-150 hover:brightness-125"
                    />
                    <text
                      x={prov.center[0]}
                      y={prov.center[1]}
                      textAnchor="middle"
                      dominantBaseline="central"
                      fontSize={zoomSelected && isSelected ? 7.5 : 8}
                      fill={isSelected ? '#f8e6b4' : count > 0 ? '#e4e4e7' : '#8b95a5'}
                      className="pointer-events-none font-mono"
                    >
                      {prov.code}
                    </text>
                  </g>
                );
              })}

              {/* Deterministic visual-only SpatialObservation markers */}
              {Array.from(visualMarkersByProvince.entries()).map(([provinceId, slots]) =>
                slots.map((slot, idx) => (
                  <g key={`${provinceId}-slot-${idx}`} className="pointer-events-none">
                    <circle
                      cx={slot.x}
                      cy={slot.y}
                      r={slot.source === 'CLUSTER_AGGREGATE' ? 8 : 4.5}
                      fill={
                        slot.source === 'CLUSTER_AGGREGATE'
                          ? '#c9a24b'
                          : slot.source === 'GPS_PROVISIONAL' || slot.source === 'GPS_VERIFIED'
                            ? '#34d399'
                            : '#38bdf8'
                      }
                      fillOpacity={0.9}
                      stroke="#0c0e12"
                      strokeWidth={1}
                    />
                    {slot.weight > 1 && (
                      <text
                        x={slot.x}
                        y={slot.y}
                        textAnchor="middle"
                        dominantBaseline="central"
                        fontSize={7.5}
                        fontWeight={700}
                        fill="#0c0e12"
                        className="font-mono"
                      >
                        {slot.weight}
                      </text>
                    )}
                  </g>
                )),
              )}
            </svg>
          </div>

          <div className="shrink-0 px-3 py-1.5 border-t border-[#1c1f26] bg-[#111318] flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-zinc-400">
            <span className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[#34d399]" aria-hidden="true" />
                <span>Coord. explícita ({grouped.summary.byAnchor.EXPLICIT_COORDINATE})</span>
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[#38bdf8]" aria-hidden="true" />
                <span>Inferência textual ({grouped.summary.byAnchor.INFERRED_TERRITORIAL_TEXT})</span>
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-full bg-[#c9a24b]" aria-hidden="true" />
                <span>Cluster</span>
              </span>
            </span>
            <span>Sem ancoragem: {grouped.summary.byAnchor.UNANCHORED}</span>
          </div>
        </section>

        {/* Right: Situational Inspector, Province Drill-Down & Cross-Module Actions */}
        <aside
          aria-label="Painel situacional e filtro territorial"
          className="flex flex-col min-h-0 overflow-y-auto sinse-scroll p-3 space-y-3"
        >
          {/* Origin isolation summary */}
          <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
            <span className="px-1.5 py-0.5 border border-emerald-800/60 bg-emerald-950/30 text-emerald-300 rounded">
              Persistidos: {grouped.summary.byOrigin.PERSISTED}
            </span>
            <span className="px-1.5 py-0.5 border border-sky-800/60 bg-sky-950/30 text-sky-300 rounded">
              Preview/Derivados: {grouped.summary.byOrigin.DERIVED_PROVISIONAL}
            </span>
            <span className="px-1.5 py-0.5 border border-[#c9a24b]/45 bg-[#c9a24b]/10 text-[#e0bd6d] rounded">
              Sintéticos: {grouped.summary.byOrigin.SYNTHETIC}
            </span>
          </div>

          {/* Compact state badges (no prose banners) */}
          {(loading ||
            allOperationalSourcesFailed ||
            (loadedOnce && !loading && failedOperationalSources.length > 0) ||
            (loadedOnce && !loading && records.length === 0 && failedOperationalSources.length === 0)) && (
            <div className="flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
              {loading && records.length === 0 && (
                <span
                  data-testid="geo-loading-state"
                  className="px-1.5 py-0.5 border border-[#2c313c] bg-[#14171d] text-zinc-400 rounded"
                >
                  A carregar…
                </span>
              )}
              {allOperationalSourcesFailed && (
                <span
                  role="alert"
                  data-testid="geo-error-state"
                  className="px-1.5 py-0.5 border border-red-900/70 bg-red-950/35 text-red-300 rounded"
                >
                  Sem ligação
                </span>
              )}
              {loadedOnce && !loading && !allOperationalSourcesFailed && failedOperationalSources.length > 0 && (
                <span
                  role="alert"
                  data-testid="geo-partial-error-state"
                  className="px-1.5 py-0.5 border border-amber-800/70 bg-[#1a1610] text-amber-300 rounded"
                >
                  Falha parcial ({failedOperationalSources.map((n) => `${n.label} ${n.detail}`).join(' · ')})
                </span>
              )}
              {loadedOnce &&
                !loading &&
                records.length === 0 &&
                !allOperationalSourcesFailed &&
                failedOperationalSources.length === 0 && (
                  <span
                    data-testid="geo-empty-state"
                    className="px-1.5 py-0.5 border border-[#2c313c] bg-[#14171d] text-zinc-300 rounded"
                  >
                    Sem registos
                  </span>
                )}
            </div>
          )}

          {/* Selected Province Detail OR Overview */}
          {selectedProvince && selectedBucket ? (
            <div className="border border-[#2b303a] bg-[#14171d] rounded p-3 space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="font-mono text-[10px] text-[#e0bd6d]">
                    {selectedProvince.code} · {selectedProvince.region}
                  </div>
                  <h3 className="text-sm font-semibold text-zinc-100">{selectedProvince.name}</h3>
                  <p className="text-[11px] text-zinc-400">
                    Capital: {selectedProvince.capital} · {selectedMunicipalities.length} município(s) ·{' '}
                    {selectedCommuneCount} comuna(s)
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedProvinceId(null);
                    setZoomSelected(false);
                    setCorrResult(null);
                    setCorrError(null);
                  }}
                  className="px-2 py-1 text-[10px] font-mono text-zinc-300 border border-[#2c313c] hover:bg-zinc-800 rounded cursor-pointer shrink-0"
                >
                  Limpar
                </button>
              </div>

              <div className="flex flex-wrap gap-1.5 text-[10px] font-mono">
                <span className="px-1.5 py-0.5 border border-[#2c313c] bg-[#101216] rounded text-zinc-200">
                  Triagem: {selectedBucket.triageCount}
                </span>
                <span className="px-1.5 py-0.5 border border-[#2c313c] bg-[#101216] rounded text-zinc-200">
                  Dossiers: {selectedBucket.dossierCount}
                </span>
                <span className="px-1.5 py-0.5 border border-[#2c313c] bg-[#101216] rounded text-zinc-200">
                  Metadados: {selectedBucket.metadataCount}
                </span>
                <span className="px-1.5 py-0.5 border border-[#c9a24b]/40 bg-[#c9a24b]/10 rounded text-[#e0bd6d]">
                  Obs.: {selectedBucket.observations.length}
                </span>
              </div>

              {onOpenWindow && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <button
                    type="button"
                    onClick={() =>
                      onOpenWindow('search', {
                        initialQuery: selectedProvince.name,
                        initialSearchTab: 'search',
                      })
                    }
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-zinc-100 bg-[#1a1f28] hover:bg-zinc-800 border border-[#2f3644] rounded cursor-pointer"
                  >
                    <Search className="w-3 h-3" aria-hidden="true" />
                    <span>Pesquisar</span>
                  </button>
                  <button
                    type="button"
                    disabled={!canCrossLink}
                    title={
                      canCrossLink
                        ? 'Abrir separador de correlação com o contexto territorial'
                        : 'Requer permissão crosslink:execute'
                    }
                    onClick={() =>
                      onOpenWindow('search', {
                        initialSearchTab: 'crosslink',
                        initialCorrelationKeys: [selectedProvince.name, selectedProvince.code],
                        initialEntityRef: selectedProvince.code,
                      })
                    }
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-zinc-100 bg-[#1a1f28] hover:bg-zinc-800 disabled:opacity-45 disabled:cursor-not-allowed border border-[#2f3644] rounded cursor-pointer"
                  >
                    {canCrossLink ? (
                      <GitBranch className="w-3 h-3" aria-hidden="true" />
                    ) : (
                      <Lock className="w-3 h-3" aria-hidden="true" />
                    )}
                    <span>Correlacionar</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onOpenWindow('connectors')}
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-zinc-100 bg-[#1a1f28] hover:bg-zinc-800 border border-[#2f3644] rounded cursor-pointer"
                  >
                    <ClipboardList className="w-3 h-3" aria-hidden="true" />
                    <span>Abrir Triagem</span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      onOpenWindow('workspace', {
                        correlationContext: {
                          ruleVersion: corrResult?.rule_version ?? 'correlate.v1',
                          keys: [selectedProvince.name, selectedProvince.code],
                          entityType: '',
                          entityRef: selectedProvince.code,
                          evaluatedRecords: corrResult?.evaluated_records ?? selectedBucket.records.length,
                          totalMatches: corrResult?.total_matches ?? selectedBucket.records.length,
                          matches: corrResult?.matches ?? [],
                          sourceIds: Array.from(
                            new Set<string>(selectedBucket.records.map((r) => r.sourceLabel)),
                          ).slice(0, 8),
                          provenance: [
                            ANGOLA_MAP_GEOMETRY_STATUS,
                            catalogStatus?.datasetVersion ?? TERRITORIAL_DATASET_VERSION,
                          ],
                          persisted: false,
                          handoffAtUtc: new Date().toISOString(),
                        },
                      })
                    }
                    className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-zinc-100 bg-[#1a1f28] hover:bg-zinc-800 border border-[#2f3644] rounded cursor-pointer"
                  >
                    <Folder className="w-3 h-3" aria-hidden="true" />
                    <span>Dossiers &amp; Grafo</span>
                  </button>
                </div>
              )}

              {/* Read-only server correlation probe reusing POST /api/metadata/correlate */}
              <div className="border-t border-[#23262c] pt-2 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-mono uppercase tracking-[0.08em] text-zinc-400">
                    Correlação territorial (somente leitura)
                  </span>
                  <button
                    type="button"
                    disabled={!canCrossLink || corrLoading}
                    onClick={() =>
                      void runProvinceCorrelation(selectedProvince.name, selectedProvince.code)
                    }
                    className="px-2 py-0.5 text-[10px] font-mono border border-[#2f3644] bg-[#1a1f28] hover:bg-zinc-800 disabled:opacity-45 disabled:cursor-not-allowed text-zinc-200 rounded cursor-pointer"
                  >
                    {corrLoading
                      ? 'A correlacionar…'
                      : canCrossLink
                        ? 'Executar correlate.v1'
                        : 'Requer crosslink:execute'}
                  </button>
                </div>
                {corrError && (
                  <p role="alert" className="text-[10px] font-mono text-red-300">
                    {corrError}
                  </p>
                )}
                {corrResult && (
                  <p className="text-[10px] font-mono text-emerald-300">
                    Avaliados: {corrResult.evaluated_records} · Correspondências:{' '}
                    {corrResult.total_matches} (sem persistência).
                  </p>
                )}
              </div>

              {/* Municipalities drill-down */}
              <div className="border-t border-[#23262c] pt-2">
                <button
                  type="button"
                  onClick={() => setShowMunicipalities((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-zinc-300 hover:text-zinc-100 cursor-pointer"
                >
                  {showMunicipalities ? (
                    <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                  ) : (
                    <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                  <span>Municípios Lei n.º 14/24 ({selectedMunicipalities.length})</span>
                </button>
                {showMunicipalities && (
                  <div className="mt-2 flex flex-wrap gap-1 max-h-28 overflow-y-auto sinse-scroll">
                    {selectedMunicipalities.map((m) => (
                      <span
                        key={m.id}
                        className={`px-1.5 py-0.5 text-[10px] font-mono border rounded ${
                          m.isProvincialSeat
                            ? 'border-[#c9a24b]/50 text-[#e0bd6d] bg-[#c9a24b]/10'
                            : 'border-[#252a33] text-zinc-300 bg-[#101216]'
                        }`}
                      >
                        {m.name}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              {/* Matching operational records with explicit origin & anchor badges */}
              <div className="border-t border-[#23262c] pt-2 space-y-1.5">
                <div className="text-[10px] font-mono uppercase tracking-[0.08em] text-zinc-400">
                  Registos associados a {selectedProvince.name} ({selectedBucket.records.length})
                </div>
                {selectedBucket.records.length === 0 ? (
                  <span className="inline-block px-1.5 py-0.5 text-[10px] font-mono border border-[#2c313c] text-zinc-400 rounded">
                    Sem registos
                  </span>
                ) : (
                  <ul className="divide-y divide-[#1e222a]">
                    {selectedBucket.records.map((rec) => {
                      const originMeta = originBadgeMeta(rec.originClass);
                      const anchorMeta = anchorBadgeMeta(rec.anchorKind);
                      return (
                        <li key={`${rec.kind}-${rec.id}`} className="py-2 space-y-1">
                          <div className="flex items-start justify-between gap-2">
                            <span className="text-xs font-medium text-zinc-100 leading-snug">
                              {rec.title}
                            </span>
                            <span className="px-1 py-0.5 text-[9px] font-mono border border-[#2c313c] text-zinc-300 rounded shrink-0">
                              {rec.kind.toUpperCase()}
                            </span>
                          </div>
                          <div className="flex flex-wrap gap-1 text-[9px] font-mono">
                            <span className={`px-1 py-0.5 border rounded ${originMeta.className}`}>
                              {originMeta.label}
                            </span>
                            <span className={`px-1 py-0.5 border rounded ${anchorMeta.className}`}>
                              {anchorMeta.label}
                            </span>
                            {rec.classificationLevel && (
                              <span className="px-1 py-0.5 border border-zinc-700 bg-zinc-900/60 text-zinc-300 rounded">
                                {rec.classificationLevel}
                              </span>
                            )}
                          </div>
                          <p className="text-[11px] text-zinc-400">{rec.summary}</p>
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                            <span className="text-zinc-500">{rec.sourceLabel}</span>
                            {onOpenWindow && (
                              <button
                                type="button"
                                onClick={() =>
                                  onOpenWindow(
                                    rec.targetWindow,
                                    rec.targetWindow === 'workspace' && rec.targetDossierId
                                      ? { initialDossierId: rec.targetDossierId }
                                      : rec.targetWindow === 'search' && rec.targetQuery
                                        ? {
                                            initialQuery: rec.targetQuery,
                                            initialSearchTab: 'search',
                                          }
                                        : undefined,
                                  )
                                }
                                className="text-[#e0bd6d] hover:underline cursor-pointer"
                              >
                                Abrir módulo →
                              </button>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          ) : (
            <div className="border border-[#2b303a] bg-[#14171d] rounded p-3 space-y-2">
              <h3 className="text-xs font-semibold text-zinc-100">21 Províncias</h3>
              <div className="flex flex-wrap gap-1 max-h-40 overflow-y-auto sinse-scroll">
                {OFFICIAL_PROVINCES_SEED.map((prov) => {
                  const count = grouped.byProvince.get(prov.id)?.records.length ?? 0;
                  return (
                    <button
                      key={prov.id}
                      type="button"
                      onClick={() => toggleProvince(prov.id)}
                      className={`px-2 py-1 text-[10px] font-mono border rounded cursor-pointer transition-colors ${
                        count > 0
                          ? 'border-[#c9a24b]/50 bg-[#c9a24b]/10 text-[#f0d592]'
                          : 'border-[#262b34] bg-[#101216] text-zinc-300 hover:bg-zinc-800/80'
                      }`}
                    >
                      {prov.name}
                      {count > 0 ? ` (${count})` : ''}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Honestly unanchored records (NEVER silently mapped to Luanda) */}
          <div className="border border-[#23262c] bg-[#121419] rounded p-2.5 space-y-1.5">
            <button
              type="button"
              onClick={() => setShowUnmatched((prev) => !prev)}
              className="w-full flex items-center justify-between gap-2 text-left text-[11px] font-medium text-zinc-300 hover:text-zinc-100 cursor-pointer"
            >
              <span className="inline-flex items-center gap-1">
                {showUnmatched ? (
                  <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                )}
                <span>Sem ancoragem territorial explícita</span>
              </span>
              <span className="font-mono text-[10px] text-zinc-400 tabular-nums">
                {grouped.unmatched.length}
              </span>
            </button>
            {showUnmatched && (
              <div className="space-y-1 pt-1 border-t border-[#1e222a]">
                {grouped.unmatched.slice(0, 12).map((rec) => {
                  const originMeta = originBadgeMeta(rec.originClass);
                  return (
                    <div
                      key={`unm-${rec.kind}-${rec.id}`}
                      className="py-1 border-t border-[#1a1d24] text-[11px] flex items-start justify-between gap-2"
                    >
                      <span className="text-zinc-300 truncate">{rec.title}</span>
                      <span className="flex items-center gap-1 shrink-0 font-mono text-[9px]">
                        <span className={`px-1 py-0.5 border rounded ${originMeta.className}`}>
                          {originMeta.label}
                        </span>
                        <span className="text-zinc-500">{rec.kind.toUpperCase()}</span>
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </aside>
      </div>
    </div>
  );
}
