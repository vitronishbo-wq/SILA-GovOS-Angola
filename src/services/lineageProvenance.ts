/**
 * Pure, deterministic TypeScript mirror of `backend/app/lineage/domain.py` (TD-14.L1 / TD-14.L2).
 *
 * Strictly zero external dependencies and zero network/storage I/O.
 * Detects revocation, discard, quarantine, superseding, version drift, missing provenance,
 * synthetic contamination, cycles, dangling references, and classification high-water marks.
 */
import type { DossierValidationState, DossierWorkspaceRecord } from '../types/sinse';

export const LINEAGE_NODE_TYPES = [
  'SOURCE_RECORD',
  'DOCUMENT',
  'TRANSFORM',
  'ASSERTION',
  'CONCLUSION',
] as const;
export type LineageNodeType = (typeof LINEAGE_NODE_TYPES)[number];

export const LINEAGE_NODE_STATUSES = [
  'ACTIVE',
  'SUPERSEDED',
  'REVOKED',
  'DISCARDED',
  'QUARANTINED',
] as const;
export type LineageNodeStatus = (typeof LINEAGE_NODE_STATUSES)[number];

export const LINEAGE_RELATIONS = [
  'DERIVED_FROM',
  'CITED_BY',
  'CORROBORATES',
  'SUPERSEDES',
] as const;
export type LineageRelation = (typeof LINEAGE_RELATIONS)[number];

export type LineageIntegrityStatus = 'CURRENT' | 'STALE' | 'COMPROMISED';
export type StalenessSeverity = 'COMPROMISED' | 'STALE';

const NODE_TYPE_SET = new Set<string>(LINEAGE_NODE_TYPES);
const NODE_STATUS_SET = new Set<string>(LINEAGE_NODE_STATUSES);
const RELATION_SET = new Set<string>(LINEAGE_RELATIONS);
const SYNTHETIC_ORIGINS = new Set<string>(['SYNTHETIC', 'DEMO']);
const SHA256_RE = /^[0-9a-fA-F]{64}$/;

const COMPROMISED_STATUSES: Readonly<Record<string, string>> = {
  REVOKED: 'STALE_REVOKED_SOURCE',
  DISCARDED: 'STALE_DISCARDED_SOURCE',
  QUARANTINED: 'STALE_QUARANTINED_SOURCE',
};

const STALE_STATUSES: Readonly<Record<string, string>> = {
  SUPERSEDED: 'STALE_SUPERSEDED_SOURCE',
};

const SEVERITY_ORDER: Readonly<Record<string, number>> = {
  COMPROMISED: 0,
  STALE: 1,
};

export const CLASSIFICATION_LABELS: Readonly<Record<number, string>> = {
  1: 'PÚBLICO',
  2: 'RESERVADO',
  3: 'CONFIDENCIAL',
  4: 'SECRETO',
};

export class LineageDomainError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LineageDomainError';
  }
}

export interface LineageNode {
  nodeId: string;
  nodeType: LineageNodeType;
  label?: string;
  version?: number;
  status?: LineageNodeStatus;
  origin?: string;
  sourceRef?: string;
  classificationRank?: number;
  sha256Checksum?: string | null;
  supersededBy?: string | null;
  provenanceDate?: string | null;
  linkedArtifactId?: string | null;
  linkedNodeId?: string | null;
}

export interface NormalizedLineageNode {
  nodeId: string;
  nodeType: LineageNodeType;
  label: string;
  version: number;
  status: LineageNodeStatus;
  origin: string;
  sourceRef: string;
  classificationRank: number;
  sha256Checksum: string | null;
  supersededBy: string | null;
  provenanceDate: string | null;
  linkedArtifactId: string | null;
  linkedNodeId: string | null;
}

export interface LineageEdge {
  parentId: string;
  childId: string;
  relation?: LineageRelation;
  recordedVersion?: number | null;
}

export interface NormalizedLineageEdge {
  parentId: string;
  childId: string;
  relation: LineageRelation;
  recordedVersion: number | null;
}

export interface StalenessFinding {
  code: string;
  severity: StalenessSeverity;
  culpritNodeId: string;
  detail: string;
  path: string[];
}

export interface LineageChainReport {
  targetId: string;
  integrityStatus: LineageIntegrityStatus;
  isStale: boolean;
  effectiveClassificationRank: number;
  upstreamIds: string[];
  maxDepth: number;
  origins: string[];
  sourceRefs: string[];
  findings: StalenessFinding[];
  digestSha256: string;
}

export interface LineageLayerGroup {
  depth: number;
  nodeIds: string[];
}

export interface RedactedLineageChainReport {
  targetId: string;
  integrityStatus: LineageIntegrityStatus;
  isStale: boolean;
  effectiveClassificationRank: number;
  maxAllowedRank: number;
  redactedNodeCount: number;
  upstreamIds: string[];
  maxDepth: number;
  origins: string[];
  sourceRefs: string[];
  findings: StalenessFinding[];
  digestSha256: string;
}

export interface DossierLineageGraph {
  targetId: string;
  nodes: NormalizedLineageNode[];
  edges: NormalizedLineageEdge[];
}

function normalizeClassificationRank(level: string | null | undefined): number {
  const norm = (level ?? '').trim().toUpperCase();
  if (norm === 'PUBLICO' || norm === 'PÚBLICO') return 1;
  if (norm === 'RESERVADO') return 2;
  if (norm === 'CONFIDENCIAL') return 3;
  if (norm === 'SECRETO' || norm === 'MUITO_SECRETO' || norm === 'ULTRA_SECRETO') return 4;
  // Fail-closed: unknown or missing classification defaults to highest ceiling.
  return 4;
}

function mapValidationToLineageStatus(state: DossierValidationState): LineageNodeStatus {
  switch (state) {
    case 'VERIFIED':
    case 'UNVERIFIED':
      return 'ACTIVE';
    case 'DISPUTED':
      return 'SUPERSEDED';
    case 'UNAVAILABLE':
      return 'QUARANTINED';
  }
}

export function normalizeNode(raw: LineageNode): NormalizedLineageNode {
  if (typeof raw.nodeId !== 'string' || !raw.nodeId.trim()) {
    throw new LineageDomainError('node_id obrigatório.');
  }
  const nodeId = raw.nodeId.trim();
  if (!NODE_TYPE_SET.has(raw.nodeType)) {
    throw new LineageDomainError(`node_type inválido: ${String(raw.nodeType)}.`);
  }
  const status: LineageNodeStatus = raw.status ?? 'ACTIVE';
  if (!NODE_STATUS_SET.has(status)) {
    throw new LineageDomainError(`status inválido para '${nodeId}': ${String(status)}.`);
  }
  const version = raw.version ?? 1;
  if (typeof version !== 'number' || !Number.isInteger(version) || version < 1) {
    throw new LineageDomainError(`version inválida para '${nodeId}': ${String(version)}.`);
  }
  const classificationRank = raw.classificationRank ?? 1;
  if (
    typeof classificationRank !== 'number' ||
    !Number.isInteger(classificationRank) ||
    classificationRank < 1 ||
    classificationRank > 4
  ) {
    throw new LineageDomainError(`classification_rank inválido para '${nodeId}'.`);
  }
  const origin = raw.origin ?? 'OFFICIAL';
  if (typeof origin !== 'string' || !origin.trim()) {
    throw new LineageDomainError(`origin obrigatório para '${nodeId}'.`);
  }
  const sha256Checksum = raw.sha256Checksum ?? null;
  if (sha256Checksum !== null && !SHA256_RE.test(sha256Checksum)) {
    throw new LineageDomainError(`sha256_checksum inválido para '${nodeId}'.`);
  }
  return {
    nodeId,
    nodeType: raw.nodeType,
    label: raw.label?.trim() || nodeId,
    version,
    status,
    origin: origin.trim(),
    sourceRef: (raw.sourceRef ?? '').trim(),
    classificationRank,
    sha256Checksum,
    supersededBy: raw.supersededBy?.trim() || null,
    provenanceDate: raw.provenanceDate ?? null,
    linkedArtifactId: raw.linkedArtifactId ?? null,
    linkedNodeId: raw.linkedNodeId ?? null,
  };
}

export function normalizeEdge(raw: LineageEdge): NormalizedLineageEdge {
  if (typeof raw.parentId !== 'string' || !raw.parentId.trim()) {
    throw new LineageDomainError('parent_id obrigatório.');
  }
  if (typeof raw.childId !== 'string' || !raw.childId.trim()) {
    throw new LineageDomainError('child_id obrigatório.');
  }
  const parentId = raw.parentId.trim();
  const childId = raw.childId.trim();
  if (parentId === childId) {
    throw new LineageDomainError(`Auto-ciclo proibido na linhagem: '${parentId}'.`);
  }
  const relation: LineageRelation = raw.relation ?? 'DERIVED_FROM';
  if (!RELATION_SET.has(relation)) {
    throw new LineageDomainError(`relation inválida: ${String(relation)}.`);
  }
  const recordedVersion = raw.recordedVersion ?? null;
  if (
    recordedVersion !== null &&
    (typeof recordedVersion !== 'number' || !Number.isInteger(recordedVersion) || recordedVersion < 1)
  ) {
    throw new LineageDomainError('recorded_version deve ser inteiro >= 1.');
  }
  return { parentId, childId, relation, recordedVersion };
}

/**
 * Pure synchronous SHA-256 (FIPS 180-4) over UTF-8 strings — zero runtime dependencies.
 * Guarantees bit-for-bit parity with `hashlib.sha256` in `backend/app/lineage/domain.py`.
 */
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function utf8Bytes(input: string): Uint8Array {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i += 1) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i += 1;
      }
    }
    if (code <= 0x7f) {
      bytes.push(code);
    } else if (code <= 0x7ff) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code <= 0xffff) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

export function sha256Hex(input: string): string {
  const raw = utf8Bytes(input);
  const bitLen = raw.length * 8;
  const paddedLen = Math.ceil((raw.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(raw);
  padded[raw.length] = 0x80;
  const view = new DataView(padded.buffer);
  const highBits = Math.floor(bitLen / 0x100000000);
  const lowBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, highBits, false);
  view.setUint32(paddedLen - 4, lowBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((val) => val.toString(16).padStart(8, '0'))
    .join('');
}

function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonStringify(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonStringify(record[k])}`).join(',')}}`;
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function compareStringArrays(a: string[], b: string[]): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const cmp = compareStrings(a[i], b[i]);
    if (cmp !== 0) return cmp;
  }
  return a.length - b.length;
}

export function validateLineageGraph(
  nodes: readonly LineageNode[],
  edges: readonly LineageEdge[],
): { nodeMap: Map<string, NormalizedLineageNode>; edgeList: NormalizedLineageEdge[] } {
  const nodeMap = new Map<string, NormalizedLineageNode>();
  for (const rawNode of nodes) {
    const norm = normalizeNode(rawNode);
    if (nodeMap.has(norm.nodeId)) {
      throw new LineageDomainError(`Nó de linhagem duplicado: '${norm.nodeId}'.`);
    }
    nodeMap.set(norm.nodeId, norm);
  }

  const edgeList: NormalizedLineageEdge[] = edges.map(normalizeEdge);
  const childrenByParent = new Map<string, string[]>();
  const inDegree = new Map<string, number>();
  for (const nid of nodeMap.keys()) {
    childrenByParent.set(nid, []);
    inDegree.set(nid, 0);
  }

  for (const edge of edgeList) {
    if (!nodeMap.has(edge.parentId)) {
      throw new LineageDomainError(`Aresta referencia parent_id inexistente: '${edge.parentId}'.`);
    }
    if (!nodeMap.has(edge.childId)) {
      throw new LineageDomainError(`Aresta referencia child_id inexistente: '${edge.childId}'.`);
    }
    childrenByParent.get(edge.parentId)!.push(edge.childId);
    inDegree.set(edge.childId, (inDegree.get(edge.childId) ?? 0) + 1);
  }

  const queue: string[] = Array.from(inDegree.entries())
    .filter(([, deg]) => deg === 0)
    .map(([nid]) => nid)
    .sort(compareStrings);
  let visited = 0;
  while (queue.length > 0) {
    const current = queue.shift()!;
    visited += 1;
    const nexts = (childrenByParent.get(current) ?? []).slice().sort(compareStrings);
    for (const nxt of nexts) {
      const updated = (inDegree.get(nxt) ?? 0) - 1;
      inDegree.set(nxt, updated);
      if (updated === 0) {
        queue.push(nxt);
      }
    }
  }

  if (visited !== nodeMap.size) {
    throw new LineageDomainError('Ciclo detectado no grafo de linhagem.');
  }

  return { nodeMap, edgeList };
}

export function traceLineageChain(
  targetId: string,
  nodes: readonly LineageNode[],
  edges: readonly LineageEdge[],
): LineageChainReport {
  const { nodeMap, edgeList } = validateLineageGraph(nodes, edges);
  const cleanTarget = targetId.trim();
  if (!nodeMap.has(cleanTarget)) {
    throw new LineageDomainError(`Nó alvo inexistente na linhagem: '${cleanTarget}'.`);
  }

  const incomingByChild = new Map<string, NormalizedLineageEdge[]>();
  for (const nid of nodeMap.keys()) {
    incomingByChild.set(nid, []);
  }
  for (const edge of edgeList) {
    incomingByChild.get(edge.childId)!.push(edge);
  }
  for (const list of incomingByChild.values()) {
    list.sort(
      (a, b) =>
        compareStrings(a.parentId, b.parentId) ||
        compareStrings(a.relation, b.relation) ||
        (a.recordedVersion ?? 0) - (b.recordedVersion ?? 0),
    );
  }

  const targetNode = nodeMap.get(cleanTarget)!;
  const targetIsSynthetic = SYNTHETIC_ORIGINS.has(targetNode.origin.toUpperCase());

  const upstreamSet = new Set<string>();
  let maxDepth = 0;
  const findingsByKey = new Map<string, StalenessFinding>();

  const addFinding = (
    code: string,
    severity: StalenessSeverity,
    culpritNodeId: string,
    detail: string,
    path: string[],
  ) => {
    const key = `${code}|${culpritNodeId}|${path.join('->')}`;
    if (!findingsByKey.has(key)) {
      findingsByKey.set(key, { code, severity, culpritNodeId, detail, path });
    }
  };

  const evaluateNode = (node: NormalizedLineageNode, path: string[]) => {
    if (node.status in COMPROMISED_STATUSES) {
      addFinding(
        COMPROMISED_STATUSES[node.status],
        'COMPROMISED',
        node.nodeId,
        `Nó '${node.nodeId}' em estado ${node.status}.`,
        path,
      );
    } else if (node.status in STALE_STATUSES) {
      const replacement = node.supersededBy ? ` (substituído por ${node.supersededBy})` : '';
      addFinding(
        STALE_STATUSES[node.status],
        'STALE',
        node.nodeId,
        `Nó '${node.nodeId}' está obsoleto (SUPERSEDED)${replacement}.`,
        path,
      );
    }
    if ((node.nodeType === 'SOURCE_RECORD' || node.nodeType === 'DOCUMENT') && !node.sourceRef) {
      addFinding(
        'MISSING_PROVENANCE',
        'COMPROMISED',
        node.nodeId,
        `Fonte '${node.nodeId}' sem source_ref verificável.`,
        path,
      );
    }
    if (!targetIsSynthetic && SYNTHETIC_ORIGINS.has(node.origin.toUpperCase())) {
      addFinding(
        'SYNTHETIC_CONTAMINATION',
        'COMPROMISED',
        node.nodeId,
        `Conclusão não-sintética depende de nó ${node.origin} ('${node.nodeId}').`,
        path,
      );
    }
  };

  evaluateNode(targetNode, [cleanTarget]);

  const stack: Array<{ currentId: string; path: string[] }> = [
    { currentId: cleanTarget, path: [cleanTarget] },
  ];
  while (stack.length > 0) {
    const { currentId, path } = stack.pop()!;
    const incoming = incomingByChild.get(currentId) ?? [];
    for (const edge of incoming) {
      const parent = nodeMap.get(edge.parentId)!;
      const nextPath = [...path, edge.parentId];
      upstreamSet.add(edge.parentId);
      const depth = nextPath.length - 1;
      if (depth > maxDepth) maxDepth = depth;

      if (edge.recordedVersion !== null && edge.recordedVersion < parent.version) {
        addFinding(
          'STALE_VERSION_DRIFT',
          'STALE',
          edge.parentId,
          `Derivação de '${currentId}' usou v${edge.recordedVersion} de '${edge.parentId}', mas a versão vigente é v${parent.version}.`,
          nextPath,
        );
      }
      evaluateNode(parent, nextPath);
      stack.push({ currentId: edge.parentId, path: nextPath });
    }
  }

  const upstreamIds = Array.from(upstreamSet).sort(compareStrings);
  const involvedNodes = [targetNode, ...upstreamIds.map((uid) => nodeMap.get(uid)!)];
  const effectiveClassificationRank = Math.max(...involvedNodes.map((n) => n.classificationRank));
  const origins = Array.from(new Set(involvedNodes.map((n) => n.origin.toUpperCase()))).sort(
    compareStrings,
  );
  const sourceRefs = Array.from(
    new Set(involvedNodes.map((n) => n.sourceRef).filter((ref) => ref.length > 0)),
  ).sort(compareStrings);

  const findings = Array.from(findingsByKey.values()).sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99) ||
      compareStrings(a.code, b.code) ||
      compareStrings(a.culpritNodeId, b.culpritNodeId) ||
      compareStringArrays(a.path, b.path),
  );

  let integrityStatus: LineageIntegrityStatus = 'CURRENT';
  if (findings.some((f) => f.severity === 'COMPROMISED')) {
    integrityStatus = 'COMPROMISED';
  } else if (findings.some((f) => f.severity === 'STALE')) {
    integrityStatus = 'STALE';
  }

  const digestPayload = {
    targetId: cleanTarget,
    integrityStatus,
    effectiveClassificationRank,
    upstreamIds,
    maxDepth,
    origins,
    sourceRefs,
    findings,
  };
  return {
    targetId: cleanTarget,
    integrityStatus,
    isStale: integrityStatus !== 'CURRENT',
    effectiveClassificationRank,
    upstreamIds,
    maxDepth,
    origins,
    sourceRefs,
    findings,
    digestSha256: sha256Hex(canonicalJsonStringify(digestPayload)),
  };
}

export function findImpactedConclusions(
  changedNodeId: string,
  nodes: readonly LineageNode[],
  edges: readonly LineageEdge[],
): string[] {
  const { nodeMap, edgeList } = validateLineageGraph(nodes, edges);
  const cleanId = changedNodeId.trim();
  if (!nodeMap.has(cleanId)) {
    throw new LineageDomainError(`Nó inexistente na linhagem: '${cleanId}'.`);
  }
  const childrenByParent = new Map<string, string[]>();
  for (const nid of nodeMap.keys()) {
    childrenByParent.set(nid, []);
  }
  for (const edge of edgeList) {
    childrenByParent.get(edge.parentId)!.push(edge.childId);
  }

  const visited = new Set<string>();
  const impacted = new Set<string>();
  const queue: string[] = [cleanId];
  while (queue.length > 0) {
    const current = queue.shift()!;
    const children = (childrenByParent.get(current) ?? []).slice().sort(compareStrings);
    for (const childId of children) {
      if (visited.has(childId)) continue;
      visited.add(childId);
      const childNode = nodeMap.get(childId)!;
      if (childNode.nodeType === 'ASSERTION' || childNode.nodeType === 'CONCLUSION') {
        impacted.add(childId);
      }
      queue.push(childId);
    }
  }
  return Array.from(impacted).sort(compareStrings);
}

export function computeUpstreamLayers(
  targetId: string,
  nodes: readonly LineageNode[],
  edges: readonly LineageEdge[],
): LineageLayerGroup[] {
  const { nodeMap, edgeList } = validateLineageGraph(nodes, edges);
  const cleanTarget = targetId.trim();
  if (!nodeMap.has(cleanTarget)) return [];

  const parentsByChild = new Map<string, string[]>();
  for (const nid of nodeMap.keys()) {
    parentsByChild.set(nid, []);
  }
  for (const edge of edgeList) {
    parentsByChild.get(edge.childId)!.push(edge.parentId);
  }

  const maxDepthByNode = new Map<string, number>([[cleanTarget, 0]]);
  const stack: Array<{ id: string; depth: number }> = [{ id: cleanTarget, depth: 0 }];
  while (stack.length > 0) {
    const { id, depth } = stack.pop()!;
    const parents = parentsByChild.get(id) ?? [];
    for (const pid of parents) {
      const nextDepth = depth + 1;
      const prev = maxDepthByNode.get(pid);
      if (prev === undefined || nextDepth > prev) {
        maxDepthByNode.set(pid, nextDepth);
        stack.push({ id: pid, depth: nextDepth });
      }
    }
  }

  const groups = new Map<number, string[]>();
  for (const [nid, depth] of maxDepthByNode.entries()) {
    const list = groups.get(depth) ?? [];
    list.push(nid);
    groups.set(depth, list);
  }

  return Array.from(groups.entries())
    .sort(([a], [b]) => a - b)
    .map(([depth, ids]) => ({ depth, nodeIds: ids.sort(compareStrings) }));
}

/**
 * Redacts upstream identifiers and source references above the viewer's clearance ceiling
 * while preserving the high-water-mark status and exact redacted count (fail-closed).
 */
export function redactLineageReportForClearance(
  report: LineageChainReport,
  nodes: readonly LineageNode[],
  maxAllowedRank: number,
): RedactedLineageChainReport {
  const clampedCeiling = Math.max(1, Math.min(4, Math.floor(maxAllowedRank)));
  const rankById = new Map<string, number>();
  const sourceRefById = new Map<string, string>();
  for (const n of nodes) {
    const norm = normalizeNode(n);
    rankById.set(norm.nodeId, norm.classificationRank);
    sourceRefById.set(norm.nodeId, norm.sourceRef);
  }

  const hiddenIds = new Set<string>();
  const visibleUpstreamIds: string[] = [];
  for (const uid of report.upstreamIds) {
    const rank = rankById.get(uid) ?? 4;
    if (rank > clampedCeiling) {
      hiddenIds.add(uid);
    } else {
      visibleUpstreamIds.push(uid);
    }
  }
  const targetRank = rankById.get(report.targetId) ?? 4;
  if (targetRank > clampedCeiling) {
    hiddenIds.add(report.targetId);
  }

  const visibleSourceRefs = Array.from(
    new Set(
      [report.targetId, ...visibleUpstreamIds]
        .filter((id) => !hiddenIds.has(id))
        .map((id) => sourceRefById.get(id) ?? '')
        .filter((ref) => ref.length > 0),
    ),
  ).sort(compareStrings);

  const findings = report.findings.map((finding) => {
    const culpritHidden = hiddenIds.has(finding.culpritNodeId);
    const pathRedacted = finding.path.map((id) => (hiddenIds.has(id) ? '[REDACTADO]' : id));
    return {
      code: finding.code,
      severity: finding.severity,
      culpritNodeId: culpritHidden ? '[REDACTADO]' : finding.culpritNodeId,
      detail: culpritHidden
        ? `Dependência acima do nível de credenciação em estado ${finding.severity}.`
        : finding.detail,
      path: pathRedacted,
    };
  });

  return {
    targetId: hiddenIds.has(report.targetId) ? '[REDACTADO]' : report.targetId,
    integrityStatus: report.integrityStatus,
    isStale: report.isStale,
    effectiveClassificationRank: report.effectiveClassificationRank,
    maxAllowedRank: clampedCeiling,
    redactedNodeCount: hiddenIds.size,
    upstreamIds: visibleUpstreamIds,
    maxDepth: report.maxDepth,
    origins: report.origins,
    sourceRefs: visibleSourceRefs,
    findings,
    digestSha256: report.digestSha256,
  };
}

/**
 * Builds an acyclic, strictly non-fabricated lineage DAG from an active dossier workspace.
 * Artifact -> Graph Node -> Dossier Conclusion layering prevents accidental cycles even when
 * entity relationships are bidirectional.
 */
export function buildLineageFromDossier(dossier: DossierWorkspaceRecord): DossierLineageGraph {
  const nodes: LineageNode[] = [];
  const edges: LineageEdge[] = [];
  const edgeKeys = new Set<string>();

  const pushEdge = (edge: LineageEdge) => {
    const key = `${edge.parentId}|${edge.childId}|${edge.relation ?? 'DERIVED_FROM'}`;
    if (edgeKeys.has(key)) return;
    edgeKeys.add(key);
    edges.push(edge);
  };

  const artifactNodeIds = new Map<string, string>();
  for (const art of dossier.artifacts) {
    const lid = `art:${art.artifact_id}`;
    artifactNodeIds.set(art.artifact_id, lid);
    nodes.push({
      nodeId: lid,
      nodeType: art.type.toLowerCase().includes('doc') ? 'DOCUMENT' : 'SOURCE_RECORD',
      label: art.summary || art.artifact_id,
      version: 1,
      status: mapValidationToLineageStatus(art.validation_state),
      origin: art.is_synthetic ? 'DEMO' : 'OFFICIAL',
      sourceRef: art.source ?? '',
      classificationRank: normalizeClassificationRank(art.classification_level),
      provenanceDate: art.provenance_date,
      linkedArtifactId: art.artifact_id,
    });
  }

  const graphNodeIds = new Map<string, string>();
  for (const gNode of dossier.graph.nodes) {
    const lid = `node:${gNode.node_id}`;
    graphNodeIds.set(gNode.node_id, lid);
    nodes.push({
      nodeId: lid,
      nodeType: 'ASSERTION',
      label: gNode.label || gNode.node_id,
      version: 1,
      status: mapValidationToLineageStatus(gNode.validation_state),
      origin: gNode.is_synthetic ? 'DEMO' : 'OFFICIAL',
      sourceRef: gNode.source ?? '',
      classificationRank: normalizeClassificationRank(gNode.classification_level),
      provenanceDate: gNode.provenance_date,
      linkedNodeId: gNode.node_id,
    });

    for (const artId of gNode.artifact_ids) {
      const artLid = artifactNodeIds.get(artId);
      if (artLid) {
        pushEdge({ parentId: artLid, childId: lid, relation: 'DERIVED_FROM', recordedVersion: 1 });
      }
    }
  }

  for (const gEdge of dossier.graph.edges) {
    const artLid = artifactNodeIds.get(gEdge.evidence_artifact_id);
    const srcLid = graphNodeIds.get(gEdge.source_node_id);
    const dstLid = graphNodeIds.get(gEdge.target_node_id);
    if (artLid && srcLid) {
      pushEdge({ parentId: artLid, childId: srcLid, relation: 'CORROBORATES', recordedVersion: 1 });
    }
    if (artLid && dstLid) {
      pushEdge({ parentId: artLid, childId: dstLid, relation: 'CORROBORATES', recordedVersion: 1 });
    }
  }

  const dossierTargetId = `dossier:${dossier.dossier_id}`;
  nodes.push({
    nodeId: dossierTargetId,
    nodeType: 'CONCLUSION',
    label: dossier.title || dossier.dossier_id,
    version: 1,
    status: mapValidationToLineageStatus(dossier.validation_state),
    origin: dossier.is_synthetic ? 'DEMO' : 'OFFICIAL',
    sourceRef: dossier.correlation_id || dossier.dossier_id,
    classificationRank: normalizeClassificationRank(dossier.classification_level),
    provenanceDate: null,
  });

  if (graphNodeIds.size > 0) {
    for (const gLid of graphNodeIds.values()) {
      pushEdge({ parentId: gLid, childId: dossierTargetId, relation: 'CITED_BY', recordedVersion: 1 });
    }
  } else {
    for (const aLid of artifactNodeIds.values()) {
      pushEdge({ parentId: aLid, childId: dossierTargetId, relation: 'CITED_BY', recordedVersion: 1 });
    }
  }

  const validated = validateLineageGraph(nodes, edges);
  return {
    targetId: dossierTargetId,
    nodes: Array.from(validated.nodeMap.values()),
    edges: validated.edgeList,
  };
}
