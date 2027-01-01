import { useCallback, useMemo, useRef, useState, type PointerEvent, type WheelEvent } from 'react';
import {
  Filter,
  GitBranch,
  Lock,
  Maximize2,
  Minimize2,
  RotateCcw,
  Route,
  Search,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import {
  CLEARANCE_LABEL_BY_RANK,
  computeDegreeCentrality,
  computeDeterministicGraphLayout,
  computeNeighborhood,
  computeShortestAuthorizedPath,
  filterAuthorizedGraph,
  parseClearanceRank,
} from '../services/graphExplorer';
import type {
  DossierGraphEdgeItem,
  DossierGraphNodeItem,
  DossierValidationState,
  DossierWorkspaceRecord,
} from '../types/sinse';

const CANVAS_WIDTH = 580;
const CANVAS_HEIGHT = 280;
const MIN_ZOOM = 0.6;
const MAX_ZOOM = 2.6;

const VALIDATION_STATE_OPTIONS: Array<{ value: DossierValidationState; label: string }> = [
  { value: 'VERIFIED', label: 'Verificado' },
  { value: 'UNVERIFIED', label: 'Não verificado' },
  { value: 'DISPUTED', label: 'Contestado' },
  { value: 'UNAVAILABLE', label: 'Indisponível' },
];

const VALIDATION_LABEL: Record<DossierValidationState, string> = {
  VERIFIED: 'VERIFICADO',
  UNVERIFIED: 'NÃO VERIFICADO',
  DISPUTED: 'CONTESTADO',
  UNAVAILABLE: 'INDISPONÍVEL',
};

function edgeStroke(state: DossierValidationState, highlighted: boolean): string {
  if (highlighted) return '#f4e1a6';
  switch (state) {
    case 'VERIFIED':
      return '#10b981';
    case 'DISPUTED':
      return '#f59e0b';
    case 'UNAVAILABLE':
      return '#52525b';
    default:
      return '#c9a24b';
  }
}

function nodeAccentFill(nodeType: string, selected: boolean, inPath: boolean): string {
  if (selected || inPath) return '#c9a24b';
  const norm = nodeType.toLowerCase();
  if (norm.includes('entidade') || norm.includes('organiz')) return '#1f2937';
  if (norm.includes('documento') || norm.includes('processo')) return '#27231a';
  if (norm.includes('infra') || norm.includes('local')) return '#172622';
  return '#27272a';
}

function validationPillClass(state: DossierValidationState): string {
  switch (state) {
    case 'VERIFIED':
      return 'border-emerald-800/70 text-emerald-300 bg-emerald-950/30';
    case 'DISPUTED':
      return 'border-amber-700/70 text-amber-300 bg-amber-950/30';
    case 'UNAVAILABLE':
      return 'border-zinc-700 text-zinc-400 bg-zinc-900/60';
    default:
      return 'border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10';
  }
}

export interface GraphExplorerPanelProps {
  dossier: DossierWorkspaceRecord;
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string) => void;
  onSelectArtifact: (artifactId: string) => void;
}

export function GraphExplorerPanel({
  dossier,
  selectedNodeId,
  onSelectNode,
  onSelectArtifact,
}: GraphExplorerPanelProps) {
  const ceilingRank = parseClearanceRank(dossier.clearance_ceiling) || 1;
  const clearanceLocked = Boolean(dossier.clearance_locked_reason);

  const [expandedView, setExpandedView] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedNodeType, setSelectedNodeType] = useState<string>('');
  const [selectedRelationType, setSelectedRelationType] = useState<string>('');
  const [selectedState, setSelectedState] = useState<string>('');
  const [requestedMaxRank, setRequestedMaxRank] = useState<number>(ceilingRank);
  const [hideIsolated, setHideIsolated] = useState(false);

  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [pathSourceId, setPathSourceId] = useState<string>('');
  const [pathTargetId, setPathTargetId] = useState<string>('');
  const [maxHops, setMaxHops] = useState<number>(4);
  const [neighborhoodHops, setNeighborhoodHops] = useState<number>(0);

  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const dragRef = useRef<{ startX: number; startY: number; originX: number; originY: number } | null>(null);

  const effectiveRequestedRank = Math.min(requestedMaxRank, ceilingRank);

  const filtered = useMemo(
    () =>
      filterAuthorizedGraph(dossier.graph.nodes, dossier.graph.edges, dossier.artifacts, {
        clearanceCeiling: dossier.clearance_ceiling,
        requestedMaxRank: effectiveRequestedRank,
        dossierIsSynthetic: dossier.is_synthetic,
        nodeTypes: selectedNodeType ? [selectedNodeType] : undefined,
        relationTypes: selectedRelationType ? [selectedRelationType] : undefined,
        validationStates: selectedState ? [selectedState as DossierValidationState] : undefined,
        searchQuery,
        hideIsolated,
      }),
    [
      dossier.graph.nodes,
      dossier.graph.edges,
      dossier.artifacts,
      dossier.clearance_ceiling,
      dossier.is_synthetic,
      effectiveRequestedRank,
      selectedNodeType,
      selectedRelationType,
      selectedState,
      searchQuery,
      hideIsolated,
    ],
  );

  const layout = useMemo(
    () => computeDeterministicGraphLayout(filtered.nodes, filtered.edges, CANVAS_WIDTH, CANVAS_HEIGHT),
    [filtered.nodes, filtered.edges],
  );

  const centrality = useMemo(
    () => computeDegreeCentrality(filtered.nodes, filtered.edges),
    [filtered.nodes, filtered.edges],
  );

  const centralityById = useMemo(() => {
    const map = new Map<string, (typeof centrality)[number]>();
    centrality.forEach((m) => map.set(m.nodeId, m));
    return map;
  }, [centrality]);

  const shortestPath = useMemo(() => {
    if (!pathSourceId || !pathTargetId) return null;
    return computeShortestAuthorizedPath(filtered.nodes, filtered.edges, pathSourceId, pathTargetId, maxHops);
  }, [filtered.nodes, filtered.edges, pathSourceId, pathTargetId, maxHops]);

  const pathNodeSet = useMemo(() => new Set(shortestPath?.nodeIds ?? []), [shortestPath]);
  const pathEdgeSet = useMemo(() => new Set(shortestPath?.edgeIds ?? []), [shortestPath]);

  const neighborhood = useMemo(() => {
    if (neighborhoodHops <= 0 || !selectedNodeId) return null;
    return computeNeighborhood(filtered.nodes, filtered.edges, selectedNodeId, neighborhoodHops);
  }, [filtered.nodes, filtered.edges, selectedNodeId, neighborhoodHops]);

  const inspectedNode: DossierGraphNodeItem | null = useMemo(
    () => (selectedNodeId ? (filtered.nodes.find((n) => n.node_id === selectedNodeId) ?? null) : null),
    [filtered.nodes, selectedNodeId],
  );

  const inspectedEdge: DossierGraphEdgeItem | null = useMemo(
    () => (selectedEdgeId ? (filtered.edges.find((e) => e.edge_id === selectedEdgeId) ?? null) : null),
    [filtered.edges, selectedEdgeId],
  );

  const totalWithheld = dossier.withheld_classified_items + filtered.locallyWithheldCount;

  const handleResetView = useCallback(() => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  }, []);

  const handleWheel = useCallback((event: WheelEvent<SVGSVGElement>) => {
    event.preventDefault();
    const delta = event.deltaY < 0 ? 0.15 : -0.15;
    setZoom((prev) => Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, Number((prev + delta).toFixed(2)))));
  }, []);

  const handlePointerDown = useCallback(
    (event: PointerEvent<SVGSVGElement>) => {
      if ((event.target as Element).closest('[data-graph-interactive="true"]')) return;
      event.currentTarget.setPointerCapture(event.pointerId);
      dragRef.current = {
        startX: event.clientX,
        startY: event.clientY,
        originX: pan.x,
        originY: pan.y,
      };
    },
    [pan.x, pan.y],
  );

  const handlePointerMove = useCallback((event: PointerEvent<SVGSVGElement>) => {
    if (!dragRef.current) return;
    setPan({
      x: dragRef.current.originX + (event.clientX - dragRef.current.startX),
      y: dragRef.current.originY + (event.clientY - dragRef.current.startY),
    });
  }, []);

  const handlePointerUp = useCallback(() => {
    dragRef.current = null;
  }, []);

  const clearFilters = useCallback(() => {
    setSearchQuery('');
    setSelectedNodeType('');
    setSelectedRelationType('');
    setSelectedState('');
    setRequestedMaxRank(ceilingRank);
    setHideIsolated(false);
    setPathSourceId('');
    setPathTargetId('');
    setNeighborhoodHops(0);
    setSelectedEdgeId(null);
  }, [ceilingRank]);

  const edgeById = useMemo(() => {
    const map = new Map<string, DossierGraphEdgeItem>();
    filtered.edges.forEach((e) => map.set(e.edge_id, e));
    return map;
  }, [filtered.edges]);

  const topHubs = centrality.filter((c) => c.totalDegree > 0).slice(0, 4);

  return (
    <div
      data-testid="graph-explorer-panel"
      className="border border-[#1c1f24] rounded bg-[#0c0e11] font-mono text-[10px] overflow-hidden"
    >
      {/* Explorer Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 border-b border-[#1c1f24] bg-[#14161a]">
        <div className="flex flex-wrap items-center gap-2 text-zinc-200">
          <GitBranch className="w-3.5 h-3.5 text-[#c9a24b]" aria-hidden="true" />
          <span className="font-medium">Explorador de Grafo de Vínculos</span>
          <span className="text-zinc-500">
            {filtered.nodes.length} nós · {filtered.edges.length} arestas
          </span>
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[9px] border border-zinc-700 bg-zinc-900/60 text-zinc-300 rounded">
            <Lock className="w-2.5 h-2.5 text-[#c9a24b]" aria-hidden="true" />
            <span>tecto: {CLEARANCE_LABEL_BY_RANK[filtered.effectiveMaxRank]}</span>
          </span>
          {totalWithheld > 0 && (
            <span
              data-testid="graph-withheld-count"
              className="px-1.5 py-0.5 text-[9px] border border-[#c9a24b]/40 text-[#e0bd6d] bg-[#c9a24b]/10 rounded"
            >
              retidos: {totalWithheld}
            </span>
          )}
        </div>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(MIN_ZOOM, Number((z - 0.2).toFixed(2))))}
            title="Reduzir zoom"
            aria-label="Reduzir zoom"
            className="h-6 w-6 inline-flex items-center justify-center border border-[#2c3038] rounded text-zinc-300 hover:text-white hover:bg-zinc-800/60 cursor-pointer"
          >
            <ZoomOut className="w-3 h-3" aria-hidden="true" />
          </button>
          <span className="w-10 text-center text-[9px] text-zinc-400 tabular-nums">
            {Math.round(zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(MAX_ZOOM, Number((z + 0.2).toFixed(2))))}
            title="Aumentar zoom"
            aria-label="Aumentar zoom"
            className="h-6 w-6 inline-flex items-center justify-center border border-[#2c3038] rounded text-zinc-300 hover:text-white hover:bg-zinc-800/60 cursor-pointer"
          >
            <ZoomIn className="w-3 h-3" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={handleResetView}
            title="Repor vista"
            aria-label="Repor vista"
            className="h-6 w-6 inline-flex items-center justify-center border border-[#2c3038] rounded text-zinc-300 hover:text-white hover:bg-zinc-800/60 cursor-pointer"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => setExpandedView((prev) => !prev)}
            title={expandedView ? 'Compactar explorador' : 'Expandir explorador'}
            aria-label={expandedView ? 'Compactar explorador' : 'Expandir explorador'}
            className="h-6 w-6 inline-flex items-center justify-center border border-[#2c3038] rounded text-zinc-300 hover:text-white hover:bg-zinc-800/60 cursor-pointer"
          >
            {expandedView ? (
              <Minimize2 className="w-3 h-3" aria-hidden="true" />
            ) : (
              <Maximize2 className="w-3 h-3" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      {/* Filters Toolbar */}
      <div className="px-2.5 py-1.5 border-b border-[#1c1f24] bg-[#101216] flex flex-wrap items-center gap-1.5">
        <Filter className="w-3 h-3 text-zinc-500 shrink-0" aria-hidden="true" />
        <label className="relative flex items-center">
          <Search className="w-2.5 h-2.5 text-zinc-500 absolute left-1.5 pointer-events-none" aria-hidden="true" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filtrar nó/origem…"
            aria-label="Filtrar nós do grafo"
            className="h-6 pl-5 pr-1.5 w-[135px] bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-100 placeholder:text-zinc-600"
          />
        </label>

        <select
          aria-label="Filtrar por tipo de nó"
          value={selectedNodeType}
          onChange={(e) => setSelectedNodeType(e.target.value)}
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value="">Todos os tipos</option>
          {filtered.availableNodeTypes.map((nt) => (
            <option key={nt} value={nt}>
              {nt}
            </option>
          ))}
        </select>

        <select
          aria-label="Filtrar por relação"
          value={selectedRelationType}
          onChange={(e) => setSelectedRelationType(e.target.value)}
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value="">Todas as relações</option>
          {filtered.availableRelationTypes.map((rt) => (
            <option key={rt} value={rt}>
              {rt}
            </option>
          ))}
        </select>

        <select
          aria-label="Filtrar por estado de validação"
          value={selectedState}
          onChange={(e) => setSelectedState(e.target.value)}
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value="">Todos os estados</option>
          {VALIDATION_STATE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          aria-label="Filtrar por nível máximo de classificação"
          value={effectiveRequestedRank}
          disabled={clearanceLocked || ceilingRank <= 1}
          onChange={(e) => setRequestedMaxRank(Math.min(ceilingRank, Number(e.target.value)))}
          title={
            clearanceLocked
              ? `${dossier.clearance_locked_reason} — bloqueado em ${dossier.clearance_ceiling}.`
              : 'Limitado ao tecto autorizado pelo PEP.'
          }
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200 disabled:opacity-60"
        >
          {[1, 2, 3, 4]
            .filter((rank) => rank <= ceilingRank)
            .map((rank) => (
              <option key={rank} value={rank}>
                ≤ {CLEARANCE_LABEL_BY_RANK[rank]}
              </option>
            ))}
        </select>

        <label className="inline-flex items-center gap-1 text-[9px] text-zinc-400 cursor-pointer px-1">
          <input
            type="checkbox"
            checked={hideIsolated}
            onChange={(e) => setHideIsolated(e.target.checked)}
            className="accent-[#c9a24b]"
          />
          <span>Ocultar isolados</span>
        </label>

        <button
          type="button"
          onClick={clearFilters}
          className="h-6 px-1.5 text-[9px] border border-[#2c3038] text-zinc-400 hover:text-zinc-100 rounded cursor-pointer"
        >
          Limpar
        </button>
      </div>

      {/* Shortest Path & Neighborhood Controls */}
      <div className="px-2.5 py-1.5 border-b border-[#1c1f24] bg-[#0e1013] flex flex-wrap items-center gap-1.5">
        <Route className="w-3 h-3 text-[#c9a24b] shrink-0" aria-hidden="true" />
        <span className="text-[9px] text-zinc-400">Caminho mínimo:</span>
        <select
          aria-label="Nó de origem do caminho mínimo"
          value={pathSourceId}
          onChange={(e) => setPathSourceId(e.target.value)}
          className="h-6 px-1 max-w-[130px] bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value="">Origem…</option>
          {filtered.nodes.map((n) => (
            <option key={n.node_id} value={n.node_id}>
              {n.label}
            </option>
          ))}
        </select>
        <span className="text-zinc-600">→</span>
        <select
          aria-label="Nó de destino do caminho mínimo"
          value={pathTargetId}
          onChange={(e) => setPathTargetId(e.target.value)}
          className="h-6 px-1 max-w-[130px] bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value="">Destino…</option>
          {filtered.nodes.map((n) => (
            <option key={n.node_id} value={n.node_id}>
              {n.label}
            </option>
          ))}
        </select>
        <select
          aria-label="Profundidade máxima de saltos"
          value={maxHops}
          onChange={(e) => setMaxHops(Number(e.target.value))}
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          {[1, 2, 3, 4, 5, 6].map((h) => (
            <option key={h} value={h}>
              máx {h} {h === 1 ? 'salto' : 'saltos'}
            </option>
          ))}
        </select>

        <span className="text-zinc-700 px-1">|</span>
        <span className="text-[9px] text-zinc-400">Vizinhança:</span>
        <select
          aria-label="Raio de vizinhança do nó seleccionado"
          value={neighborhoodHops}
          onChange={(e) => setNeighborhoodHops(Number(e.target.value))}
          className="h-6 px-1 bg-[#14161a] border border-[#2c3038] rounded text-[9px] text-zinc-200"
        >
          <option value={0}>Tudo</option>
          <option value={1}>1 salto</option>
          <option value={2}>2 saltos</option>
          <option value={3}>3 saltos</option>
        </select>
      </div>

      {/* Shortest Path Status Banner */}
      {shortestPath && (
        <div
          data-testid="graph-shortest-path-status"
          className={`px-2.5 py-1 border-b border-[#1c1f24] text-[9px] flex flex-wrap items-center justify-between gap-2 ${
            shortestPath.found
              ? 'bg-[#1a160f] text-[#e0bd6d]'
              : 'bg-[#141519] text-zinc-400'
          }`}
        >
          {shortestPath.found ? (
            <span>
              Caminho autorizado ({shortestPath.hops} {shortestPath.hops === 1 ? 'salto' : 'saltos'}):{' '}
              {shortestPath.nodeIds.join(' → ')}
            </span>
          ) : (
            <span>
              Sem caminho autorizado entre os nós seleccionados (tecto{' '}
              {CLEARANCE_LABEL_BY_RANK[filtered.effectiveMaxRank]}, zero travessia de nós retidos).
            </span>
          )}
          <button
            type="button"
            onClick={() => {
              setPathSourceId('');
              setPathTargetId('');
            }}
            className="underline text-zinc-300 hover:text-white cursor-pointer"
          >
            Limpar caminho
          </button>
        </div>
      )}

      {/* Main Split: Interactive Canvas + Side Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-3 divide-y xl:divide-y-0 xl:divide-x divide-[#1c1f24]">
        <div className="xl:col-span-2 bg-[#090a0d] relative">
          {filtered.nodes.length === 0 ? (
            <div className="p-6 text-center text-zinc-500 text-[10px]">
              Sem nós autorizados para os filtros seleccionados.
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${CANVAS_WIDTH} ${CANVAS_HEIGHT}`}
              className={`w-full ${expandedView ? 'h-[400px]' : 'h-[260px]'} select-none cursor-grab active:cursor-grabbing`}
              role="img"
              aria-label="Explorador visual interactivo do grafo de vínculos autorizados"
              onWheel={handleWheel}
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerUp}
              onPointerCancel={handlePointerUp}
            >
              <g transform={`translate(${pan.x} ${pan.y}) translate(${CANVAS_WIDTH / 2} ${CANVAS_HEIGHT / 2}) scale(${zoom}) translate(${-CANVAS_WIDTH / 2} ${-CANVAS_HEIGHT / 2})`}>
                {/* Edges */}
                {filtered.edges.map((edge) => {
                  const from = layout.get(edge.source_node_id);
                  const to = layout.get(edge.target_node_id);
                  if (!from || !to) return null;
                  const inPath = pathEdgeSet.has(edge.edge_id);
                  const isEdgeSelected = selectedEdgeId === edge.edge_id;
                  const inNeighborhood =
                    !neighborhood ||
                    (neighborhood.has(edge.source_node_id) && neighborhood.has(edge.target_node_id));
                  const dimmed = (pathEdgeSet.size > 0 && !inPath) || !inNeighborhood;
                  const mx = (from.x + to.x) / 2;
                  const my = (from.y + to.y) / 2;

                  return (
                    <g
                      key={edge.edge_id}
                      data-graph-interactive="true"
                      onClick={() => setSelectedEdgeId(edge.edge_id)}
                      className="cursor-pointer"
                      opacity={dimmed ? 0.18 : 1}
                    >
                      <line
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        stroke="transparent"
                        strokeWidth={10}
                      />
                      <line
                        x1={from.x}
                        y1={from.y}
                        x2={to.x}
                        y2={to.y}
                        stroke={edgeStroke(edge.validation_state, inPath || isEdgeSelected)}
                        strokeWidth={inPath || isEdgeSelected ? 2.6 : 1.4}
                        strokeDasharray={edge.validation_state === 'DISPUTED' ? '4 3' : undefined}
                      />
                      <text
                        x={mx}
                        y={my - 4}
                        textAnchor="middle"
                        fill={inPath || isEdgeSelected ? '#f4e1a6' : '#71717a'}
                        fontSize="7"
                      >
                        {edge.relation_type.slice(0, 18)}
                      </text>
                    </g>
                  );
                })}

                {/* Nodes */}
                {filtered.nodes.map((node) => {
                  const pos = layout.get(node.node_id);
                  if (!pos) return null;
                  const isSelected = selectedNodeId === node.node_id;
                  const inPath = pathNodeSet.has(node.node_id);
                  const hopDist = neighborhood?.get(node.node_id);
                  const dimmed =
                    (pathNodeSet.size > 0 && !inPath) ||
                    (neighborhood !== null && hopDist === undefined);
                  const deg = centralityById.get(node.node_id)?.totalDegree ?? 0;
                  const radius = Math.min(16, (isSelected ? 12 : 9) + Math.min(deg, 4));

                  return (
                    <g
                      key={node.node_id}
                      data-graph-interactive="true"
                      onClick={() => {
                        setSelectedEdgeId(null);
                        onSelectNode(node.node_id);
                      }}
                      className="cursor-pointer"
                      opacity={dimmed ? 0.22 : 1}
                    >
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={radius}
                        fill={nodeAccentFill(node.node_type, isSelected, inPath)}
                        stroke={
                          isSelected || inPath
                            ? '#f4e1a6'
                            : node.validation_state === 'DISPUTED'
                              ? '#f59e0b'
                              : '#71717a'
                        }
                        strokeWidth={isSelected || inPath ? 2.2 : 1.3}
                      />
                      {deg > 0 && (
                        <text
                          x={pos.x}
                          y={pos.y + 3}
                          textAnchor="middle"
                          fill={isSelected || inPath ? '#090a0d' : '#e4e4e7'}
                          fontSize="7.5"
                          fontWeight="600"
                        >
                          {deg}
                        </text>
                      )}
                      <text
                        x={pos.x}
                        y={pos.y + radius + 11}
                        textAnchor="middle"
                        fill={isSelected || inPath ? '#f4f4f5' : '#a1a1aa'}
                        fontSize="8"
                      >
                        {node.label.slice(0, 18)}
                      </text>
                      {hopDist !== undefined && hopDist > 0 && (
                        <text
                          x={pos.x}
                          y={pos.y - radius - 4}
                          textAnchor="middle"
                          fill="#e0bd6d"
                          fontSize="7"
                        >
                          +{hopDist}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            </svg>
          )}

          {/* Legend & Centrality Summary Strip */}
          <div className="px-2.5 py-1 border-t border-[#1c1f24] bg-[#0d0f12] flex flex-wrap items-center justify-between gap-2 text-[8.5px] text-zinc-500">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-0.5 bg-emerald-500 inline-block" /> Verificado
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-0.5 bg-[#c9a24b] inline-block" /> Não verificado
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2.5 h-0.5 border-b border-dashed border-amber-500 inline-block" /> Contestado
              </span>
            </div>
            {topHubs.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-zinc-600">centralidade (grau):</span>
                {topHubs.map((hub) => (
                  <button
                    key={hub.nodeId}
                    type="button"
                    onClick={() => {
                      setSelectedEdgeId(null);
                      onSelectNode(hub.nodeId);
                    }}
                    className="text-zinc-300 hover:text-[#f4e1a6] cursor-pointer"
                  >
                    {hub.label.slice(0, 12)}({hub.totalDegree})
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Lateral Inspector (RBAC & tear-line safe: renders strictly authorized fields) */}
        <aside
          data-testid="graph-side-inspector"
          className="p-2.5 bg-[#0e1013] space-y-2 max-h-[300px] xl:max-h-[420px] overflow-auto sinse-scroll"
        >
          <div className="text-[9px] uppercase tracking-wider text-zinc-500 border-b border-[#1c1f24] pb-1">
            Inspecção Lateral
          </div>

          {inspectedEdge ? (
            <div className="space-y-1.5 text-[9px]">
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-zinc-100 font-medium">{inspectedEdge.relation_type}</span>
                <span className={`px-1 py-0.5 text-[8px] border rounded ${validationPillClass(inspectedEdge.validation_state)}`}>
                  {VALIDATION_LABEL[inspectedEdge.validation_state]}
                </span>
              </div>
              <p className="text-zinc-400">
                {inspectedEdge.source_node_id} → {inspectedEdge.target_node_id}
              </p>
              <dl className="space-y-1 text-zinc-400">
                <div>
                  <dt className="text-zinc-600">edge_id</dt>
                  <dd className="text-zinc-300 break-all">{inspectedEdge.edge_id}</dd>
                </div>
                <div>
                  <dt className="text-zinc-600">base explícita</dt>
                  <dd className="text-zinc-200">{inspectedEdge.explicit_basis}</dd>
                </div>
                <div>
                  <dt className="text-zinc-600">classificação</dt>
                  <dd className="text-zinc-300">{inspectedEdge.classification_level}</dd>
                </div>
                <div>
                  <dt className="text-zinc-600">fonte / proveniência</dt>
                  <dd className="text-zinc-300">
                    {inspectedEdge.source} · {inspectedEdge.is_synthetic ? 'SINTÉTICO' : 'REAL'}
                  </dd>
                </div>
                <div>
                  <dt className="text-zinc-600">artefacto de evidência</dt>
                  <dd>
                    <button
                      type="button"
                      onClick={() => onSelectArtifact(inspectedEdge.evidence_artifact_id)}
                      className="text-[#e0bd6d] underline cursor-pointer break-all"
                    >
                      {inspectedEdge.evidence_artifact_id}
                    </button>
                  </dd>
                </div>
              </dl>
              <button
                type="button"
                onClick={() => setSelectedEdgeId(null)}
                className="h-5 px-1.5 text-[8.5px] border border-[#2c3038] text-zinc-400 hover:text-white rounded cursor-pointer"
              >
                Voltar ao nó
              </button>
            </div>
          ) : inspectedNode ? (
            <div className="space-y-1.5 text-[9px]">
              <div className="flex flex-wrap items-center gap-1">
                <span className="text-zinc-100 font-medium break-words">{inspectedNode.label}</span>
                <span className={`px-1 py-0.5 text-[8px] border rounded ${validationPillClass(inspectedNode.validation_state)}`}>
                  {VALIDATION_LABEL[inspectedNode.validation_state]}
                </span>
              </div>
              <dl className="space-y-1 text-zinc-400">
                <div>
                  <dt className="text-zinc-600">node_id / tipo</dt>
                  <dd className="text-zinc-300 break-all">
                    {inspectedNode.node_id} · {inspectedNode.node_type}
                  </dd>
                </div>
                <div>
                  <dt className="text-zinc-600">classificação / origem</dt>
                  <dd className="text-zinc-300">
                    {inspectedNode.classification_level} · {inspectedNode.is_synthetic ? 'SINTÉTICO' : 'REAL'}
                  </dd>
                </div>
                <div>
                  <dt className="text-zinc-600">fonte / data comprovada</dt>
                  <dd className="text-zinc-300 break-words">
                    {inspectedNode.source} · {inspectedNode.provenance_date ?? 'sem data comprovada'}
                  </dd>
                </div>
                <div>
                  <dt className="text-zinc-600">correlation_id</dt>
                  <dd className="text-zinc-300 break-all">{inspectedNode.correlation_id}</dd>
                </div>
                <div>
                  <dt className="text-zinc-600">centralidade (grau autorizado)</dt>
                  <dd className="text-zinc-200 tabular-nums">
                    {(() => {
                      const m = centralityById.get(inspectedNode.node_id);
                      return m
                        ? `total ${m.totalDegree} (entrada ${m.inDegree} / saída ${m.outDegree})`
                        : '0';
                    })()}
                  </dd>
                </div>
              </dl>

              <div className="pt-1 border-t border-[#1c1f24] space-y-1">
                <div className="text-zinc-500">
                  Artefactos ligados ({inspectedNode.artifact_ids.filter((id) => filtered.artifactsById.has(id)).length})
                </div>
                {inspectedNode.artifact_ids
                  .filter((id) => filtered.artifactsById.has(id))
                  .map((artId) => (
                    <button
                      key={artId}
                      type="button"
                      onClick={() => onSelectArtifact(artId)}
                      className="block w-full text-left px-1.5 py-1 border border-[#23262c] bg-[#121418] hover:border-[#c9a24b]/60 rounded text-[#e0bd6d] truncate cursor-pointer"
                    >
                      {artId}
                    </button>
                  ))}
              </div>

              <div className="pt-1 border-t border-[#1c1f24] flex flex-wrap gap-1">
                <button
                  type="button"
                  onClick={() => setPathSourceId(inspectedNode.node_id)}
                  className="h-5 px-1.5 text-[8.5px] border border-[#2c3038] text-zinc-300 hover:text-white rounded cursor-pointer"
                >
                  Definir origem
                </button>
                <button
                  type="button"
                  onClick={() => setPathTargetId(inspectedNode.node_id)}
                  className="h-5 px-1.5 text-[8.5px] border border-[#2c3038] text-zinc-300 hover:text-white rounded cursor-pointer"
                >
                  Definir destino
                </button>
              </div>
            </div>
          ) : shortestPath?.found && shortestPath.edgeIds.length > 0 ? (
            <div className="space-y-1 text-[9px] text-zinc-400">
              <p className="text-[#e0bd6d]">Arestas do caminho autorizado:</p>
              {shortestPath.edgeIds.map((edgeId) => {
                const e = edgeById.get(edgeId);
                if (!e) return null;
                return (
                  <button
                    key={edgeId}
                    type="button"
                    onClick={() => setSelectedEdgeId(edgeId)}
                    className="block w-full text-left p-1.5 border border-[#23262c] bg-[#121418] hover:border-[#c9a24b]/60 rounded cursor-pointer"
                  >
                    <div className="text-zinc-200">{e.relation_type}</div>
                    <div className="text-zinc-500 text-[8px]">
                      {e.source_node_id} → {e.target_node_id}
                    </div>
                  </button>
                );
              })}
            </div>
          ) : (
            <p className="text-[9px] text-zinc-500">
              Seleccione um nó ou aresta no grafo para inspeccionar proveniência, classificação,
              base explícita e evidências.
            </p>
          )}
        </aside>
      </div>
    </div>
  );
}
