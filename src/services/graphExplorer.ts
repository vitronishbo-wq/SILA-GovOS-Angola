import type {
  DossierArtifactItem,
  DossierGraphEdgeItem,
  DossierGraphNodeItem,
  DossierValidationState,
} from '../types/sinse';

export type ClearanceLabel = 'PUBLICO' | 'RESERVADO' | 'SECRETO' | 'ULTRASSECRETO';

const CLEARANCE_RANK_BY_LABEL: Record<string, number> = {
  PUBLICO: 1,
  RESERVADO: 2,
  SECRETO: 3,
  ULTRASSECRETO: 4,
};

export const CLEARANCE_LABEL_BY_RANK: Record<number, ClearanceLabel> = {
  1: 'PUBLICO',
  2: 'RESERVADO',
  3: 'SECRETO',
  4: 'ULTRASSECRETO',
};

const FORBIDDEN_INFERRED_RELATIONS = new Set([
  'coincidencia',
  'coincidence',
  'inferred',
  'inferred_association',
  'possiveis_lacos',
  'possible_link',
  'rumour',
  'rumor',
  'same_person_guess',
  'suspeita',
  'suspicion',
  'unverified_link',
]);

export function parseClearanceRank(raw: string | number | null | undefined): number {
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= 4) {
    return raw;
  }
  if (typeof raw === 'string') {
    const normalized = raw.trim().toUpperCase();
    return CLEARANCE_RANK_BY_LABEL[normalized] ?? 0; // fail-closed
  }
  return 0;
}

export function normalizeRelationType(raw: string): string {
  return raw.trim().toLowerCase().replace(/[\s-]+/g, '_');
}

export interface GraphFilterOptions {
  /** Authoritative ceiling provided by server/PEP (never exceeded by UI controls). */
  clearanceCeiling: string;
  /** Optional user-selected upper filter (strictly clamped to clearanceCeiling). */
  requestedMaxRank?: number;
  /** Expected synthetic isolation flag from parent dossier. */
  dossierIsSynthetic: boolean;
  /** Optional allowlist of node types (empty = all authorized types). */
  nodeTypes?: string[];
  /** Optional allowlist of relation types (empty = all non-forbidden relations). */
  relationTypes?: string[];
  /** Optional allowlist of validation states (empty = all states). */
  validationStates?: DossierValidationState[];
  /** Optional case-insensitive text search across node label, ID, type, and source. */
  searchQuery?: string;
  /** When true, hides nodes with zero authorized edges in the filtered subgraph. */
  hideIsolated?: boolean;
}

export interface FilteredAuthorizedGraph {
  effectiveMaxRank: number;
  nodes: DossierGraphNodeItem[];
  edges: DossierGraphEdgeItem[];
  artifactsById: Map<string, DossierArtifactItem>;
  /** Count of items withheld locally strictly by classification/isolation (no metadata leaked). */
  locallyWithheldCount: number;
  availableNodeTypes: string[];
  availableRelationTypes: string[];
}

/**
 * Pure client-side mirror of backend zero-leak graph filtering.
 *
 * Security invariants:
 * - User filter rank is strictly clamped to the server's authoritative clearanceCeiling.
 * - Unrecognized/missing classification labels fail closed (rank 0 -> withheld).
 * - Edges are retained ONLY when both endpoint nodes AND their evidence artifact are
 *   authorized, within synthetic isolation, and not a forbidden inferred relation.
 */
export function filterAuthorizedGraph(
  nodes: readonly DossierGraphNodeItem[],
  edges: readonly DossierGraphEdgeItem[],
  artifacts: readonly DossierArtifactItem[],
  options: GraphFilterOptions,
): FilteredAuthorizedGraph {
  const ceilingRank = parseClearanceRank(options.clearanceCeiling) || 1;
  const requestedRank =
    options.requestedMaxRank !== undefined
      ? parseClearanceRank(options.requestedMaxRank) || ceilingRank
      : ceilingRank;
  const effectiveMaxRank = Math.min(ceilingRank, requestedRank);

  let locallyWithheldCount = 0;

  // Authorize artifacts strictly before checking edge evidence.
  const artifactsById = new Map<string, DossierArtifactItem>();
  for (const art of artifacts) {
    const rank = parseClearanceRank(art.classification_level);
    if (rank === 0 || rank > effectiveMaxRank || art.is_synthetic !== options.dossierIsSynthetic) {
      locallyWithheldCount += 1;
      continue;
    }
    artifactsById.set(art.artifact_id, art);
  }

  // First authorize nodes strictly by clearance & synthetic isolation.
  const clearanceNodes: DossierGraphNodeItem[] = [];
  const availableNodeTypesSet = new Set<string>();
  for (const node of nodes) {
    const rank = parseClearanceRank(node.classification_level);
    if (rank === 0 || rank > effectiveMaxRank || node.is_synthetic !== options.dossierIsSynthetic) {
      locallyWithheldCount += 1;
      continue;
    }
    clearanceNodes.push(node);
    availableNodeTypesSet.add(node.node_type);
  }

  const clearanceNodeIds = new Set(clearanceNodes.map((n) => n.node_id));
  const availableRelationTypesSet = new Set<string>();
  const clearanceEdges: DossierGraphEdgeItem[] = [];
  for (const edge of edges) {
    const rank = parseClearanceRank(edge.classification_level);
    const normRel = normalizeRelationType(edge.relation_type);
    if (
      rank === 0 ||
      rank > effectiveMaxRank ||
      edge.is_synthetic !== options.dossierIsSynthetic ||
      FORBIDDEN_INFERRED_RELATIONS.has(normRel) ||
      edge.source_node_id === edge.target_node_id ||
      !clearanceNodeIds.has(edge.source_node_id) ||
      !clearanceNodeIds.has(edge.target_node_id) ||
      !artifactsById.has(edge.evidence_artifact_id)
    ) {
      if (rank === 0 || rank > effectiveMaxRank || edge.is_synthetic !== options.dossierIsSynthetic) {
        locallyWithheldCount += 1;
      }
      continue;
    }
    availableRelationTypesSet.add(normRel);
    clearanceEdges.push(edge);
  }

  // Apply user-facing analytical filters over the authorized set only.
  const nodeTypeSet =
    options.nodeTypes && options.nodeTypes.length > 0 ? new Set(options.nodeTypes) : null;
  const relTypeSet =
    options.relationTypes && options.relationTypes.length > 0
      ? new Set(options.relationTypes.map(normalizeRelationType))
      : null;
  const stateSet =
    options.validationStates && options.validationStates.length > 0
      ? new Set(options.validationStates)
      : null;
  const query = (options.searchQuery ?? '').trim().toLowerCase();

  let visibleNodes = clearanceNodes.filter((node) => {
    if (nodeTypeSet && !nodeTypeSet.has(node.node_type)) return false;
    if (stateSet && !stateSet.has(node.validation_state)) return false;
    if (query) {
      const hay = `${node.node_id} ${node.label} ${node.node_type} ${node.source}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  const visibleNodeIdSet = new Set(visibleNodes.map((n) => n.node_id));
  const visibleEdges = clearanceEdges
    .filter((edge) => {
      const normRel = normalizeRelationType(edge.relation_type);
      if (relTypeSet && !relTypeSet.has(normRel)) return false;
      if (stateSet && !stateSet.has(edge.validation_state)) return false;
      return visibleNodeIdSet.has(edge.source_node_id) && visibleNodeIdSet.has(edge.target_node_id);
    })
    .sort((a, b) => a.edge_id.localeCompare(b.edge_id));

  if (options.hideIsolated) {
    const connected = new Set<string>();
    for (const edge of visibleEdges) {
      connected.add(edge.source_node_id);
      connected.add(edge.target_node_id);
    }
    visibleNodes = visibleNodes.filter((node) => connected.has(node.node_id));
  }

  visibleNodes.sort((a, b) => a.node_id.localeCompare(b.node_id));

  return {
    effectiveMaxRank,
    nodes: visibleNodes,
    edges: visibleEdges,
    artifactsById,
    locallyWithheldCount,
    availableNodeTypes: Array.from(availableNodeTypesSet).sort(),
    availableRelationTypes: Array.from(availableRelationTypesSet).sort(),
  };
}

function buildAdjacency(edges: readonly DossierGraphEdgeItem[]): Map<string, Array<{ neighbor: string; edge: DossierGraphEdgeItem }>> {
  const adj = new Map<string, Array<{ neighbor: string; edge: DossierGraphEdgeItem }>>();
  for (const edge of edges) {
    const fromList = adj.get(edge.source_node_id) ?? [];
    fromList.push({ neighbor: edge.target_node_id, edge });
    adj.set(edge.source_node_id, fromList);

    const toList = adj.get(edge.target_node_id) ?? [];
    toList.push({ neighbor: edge.source_node_id, edge });
    adj.set(edge.target_node_id, toList);
  }
  for (const list of adj.values()) {
    list.sort((a, b) => {
      const cmp = a.neighbor.localeCompare(b.neighbor);
      return cmp !== 0 ? cmp : a.edge.edge_id.localeCompare(b.edge.edge_id);
    });
  }
  return adj;
}

export interface ShortestPathResult {
  found: boolean;
  nodeIds: string[];
  edgeIds: string[];
  hops: number | null;
}

/**
 * Deterministic BFS shortest path strictly within the provided authorized subgraph.
 * Callers must pass nodes/edges produced by filterAuthorizedGraph.
 */
export function computeShortestAuthorizedPath(
  nodes: readonly DossierGraphNodeItem[],
  edges: readonly DossierGraphEdgeItem[],
  sourceNodeId: string,
  targetNodeId: string,
  maxDepth = 6,
): ShortestPathResult {
  const boundedDepth = Math.max(1, Math.min(6, Math.floor(maxDepth)));
  const nodeSet = new Set(nodes.map((n) => n.node_id));
  if (!nodeSet.has(sourceNodeId) || !nodeSet.has(targetNodeId)) {
    return { found: false, nodeIds: [], edgeIds: [], hops: null };
  }
  if (sourceNodeId === targetNodeId) {
    return { found: true, nodeIds: [sourceNodeId], edgeIds: [], hops: 0 };
  }

  const adj = buildAdjacency(edges);
  const visited = new Map<string, { parent: string | null; viaEdgeId: string | null; depth: number }>();
  visited.set(sourceNodeId, { parent: null, viaEdgeId: null, depth: 0 });
  const queue: string[] = [sourceNodeId];

  while (queue.length > 0) {
    const current = queue.shift()!;
    const meta = visited.get(current)!;
    if (meta.depth >= boundedDepth) continue;

    for (const { neighbor, edge } of adj.get(current) ?? []) {
      if (!nodeSet.has(neighbor) || visited.has(neighbor)) continue;
      visited.set(neighbor, { parent: current, viaEdgeId: edge.edge_id, depth: meta.depth + 1 });
      if (neighbor === targetNodeId) {
        const nodeIds: string[] = [];
        const edgeIds: string[] = [];
        let cursor: string | null = targetNodeId;
        while (cursor !== null) {
          nodeIds.push(cursor);
          const step = visited.get(cursor)!;
          if (step.viaEdgeId) edgeIds.push(step.viaEdgeId);
          cursor = step.parent;
        }
        nodeIds.reverse();
        edgeIds.reverse();
        return { found: true, nodeIds, edgeIds, hops: edgeIds.length };
      }
      queue.push(neighbor);
    }
  }

  return { found: false, nodeIds: [], edgeIds: [], hops: null };
}

/**
 * Computes BFS hop distances from seedNodeId over the authorized subgraph.
 */
export function computeNeighborhood(
  nodes: readonly DossierGraphNodeItem[],
  edges: readonly DossierGraphEdgeItem[],
  seedNodeId: string,
  maxHops = 2,
): Map<string, number> {
  const distances = new Map<string, number>();
  const nodeSet = new Set(nodes.map((n) => n.node_id));
  if (!nodeSet.has(seedNodeId)) return distances;
  const boundedHops = Math.max(0, Math.min(6, Math.floor(maxHops)));
  const adj = buildAdjacency(edges);

  distances.set(seedNodeId, 0);
  const queue: string[] = [seedNodeId];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const curDepth = distances.get(current)!;
    if (curDepth >= boundedHops) continue;
    for (const { neighbor } of adj.get(current) ?? []) {
      if (!nodeSet.has(neighbor) || distances.has(neighbor)) continue;
      distances.set(neighbor, curDepth + 1);
      queue.push(neighbor);
    }
  }
  return distances;
}

export interface NodeDegreeMetric {
  nodeId: string;
  label: string;
  nodeType: string;
  inDegree: number;
  outDegree: number;
  totalDegree: number;
}

export function computeDegreeCentrality(
  nodes: readonly DossierGraphNodeItem[],
  edges: readonly DossierGraphEdgeItem[],
): NodeDegreeMetric[] {
  const nodeIds = new Set(nodes.map((n) => n.node_id));
  const inDeg = new Map<string, number>();
  const outDeg = new Map<string, number>();
  for (const edge of edges) {
    if (!nodeIds.has(edge.source_node_id) || !nodeIds.has(edge.target_node_id)) continue;
    outDeg.set(edge.source_node_id, (outDeg.get(edge.source_node_id) ?? 0) + 1);
    inDeg.set(edge.target_node_id, (inDeg.get(edge.target_node_id) ?? 0) + 1);
  }
  return nodes
    .map((node) => {
      const i = inDeg.get(node.node_id) ?? 0;
      const o = outDeg.get(node.node_id) ?? 0;
      return {
        nodeId: node.node_id,
        label: node.label,
        nodeType: node.node_type,
        inDegree: i,
        outDegree: o,
        totalDegree: i + o,
      };
    })
    .sort((a, b) => (b.totalDegree !== a.totalDegree ? b.totalDegree - a.totalDegree : a.nodeId.localeCompare(b.nodeId)));
}

export interface GraphLayoutPoint {
  x: number;
  y: number;
}

/**
 * Force-free deterministic concentric radial layout grouped by degree centrality.
 * Highest-degree hubs sit on the inner ring; peripheral/isolated nodes on the outer ring.
 */
export function computeDeterministicGraphLayout(
  nodes: readonly DossierGraphNodeItem[],
  edges: readonly DossierGraphEdgeItem[],
  width = 560,
  height = 290,
): Map<string, GraphLayoutPoint> {
  const positions = new Map<string, GraphLayoutPoint>();
  const count = nodes.length;
  if (count === 0) return positions;

  const cx = width / 2;
  const cy = height / 2;
  if (count === 1) {
    positions.set(nodes[0].node_id, { x: Math.round(cx), y: Math.round(cy) });
    return positions;
  }

  const metrics = computeDegreeCentrality(nodes, edges);
  const maxRx = Math.max(80, width * 0.41);
  const maxRy = Math.max(60, height * 0.39);

  if (count <= 6) {
    metrics.forEach((m, idx) => {
      const angle = (2 * Math.PI * idx) / count - Math.PI / 2;
      positions.set(m.nodeId, {
        x: Math.round(cx + maxRx * 0.72 * Math.cos(angle)),
        y: Math.round(cy + maxRy * 0.72 * Math.sin(angle)),
      });
    });
    return positions;
  }

  const innerCount = Math.min(Math.max(1, Math.ceil(count * 0.28)), 6);
  const inner = metrics.slice(0, innerCount);
  const outer = metrics.slice(innerCount);

  inner.forEach((m, idx) => {
    const angle = (2 * Math.PI * idx) / inner.length - Math.PI / 2;
    const rx = inner.length === 1 ? 0 : maxRx * 0.42;
    const ry = inner.length === 1 ? 0 : maxRy * 0.42;
    positions.set(m.nodeId, {
      x: Math.round(cx + rx * Math.cos(angle)),
      y: Math.round(cy + ry * Math.sin(angle)),
    });
  });

  outer.forEach((m, idx) => {
    const angle = (2 * Math.PI * idx) / outer.length - Math.PI / 2 + Math.PI / Math.max(outer.length, 4);
    positions.set(m.nodeId, {
      x: Math.round(cx + maxRx * 0.94 * Math.cos(angle)),
      y: Math.round(cy + maxRy * 0.92 * Math.sin(angle)),
    });
  });

  return positions;
}
