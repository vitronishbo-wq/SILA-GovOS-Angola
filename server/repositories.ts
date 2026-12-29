import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export interface CoreContractMeta {
  contractVersion: string;
  defaultRuleVersion: string;
  piiDeniedKeys: string[];
  jobStatuses: Array<'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'partial' | 'unavailable'>;
  jobTerminalStatuses: Array<'completed' | 'failed' | 'cancelled' | 'partial' | 'unavailable'>;
  correlation?: {
    ruleVersion?: string;
    defaultMaxResults?: number;
    maxResults?: number;
    maxSourceRecords?: number;
    ruleIds?: string[];
  };
  entityAttributeSchemas?: Record<string, unknown>;
}

const CONTRACT_FILE_PATH = path.resolve(process.cwd(), 'schemas', 'contracts', 'core.v1.json');

export function loadCoreContract(): { raw: Record<string, unknown>; meta: CoreContractMeta } {
  const text = fs.readFileSync(CONTRACT_FILE_PATH, 'utf-8');
  const parsed = JSON.parse(text) as Record<string, unknown>;
  const meta = parsed['x-sinse-meta'] as CoreContractMeta;
  return { raw: parsed, meta };
}

export const CORE_CONTRACT = loadCoreContract();
const PII_DENIED_SET = new Set(CORE_CONTRACT.meta.piiDeniedKeys.map((k) => k.toLowerCase()));
const ALLOWED_JOB_STATUSES = new Set<string>(CORE_CONTRACT.meta.jobStatuses);
const TERMINAL_JOB_STATUSES = new Set<string>(CORE_CONTRACT.meta.jobTerminalStatuses);

export class PersistenceConfigError extends Error {
  public readonly code = 'PERSISTENCE_NOT_CONFIGURED';
  constructor(message: string) {
    super(message);
    this.name = 'PersistenceConfigError';
  }
}

export class DomainValidationError extends Error {
  public readonly code = 'DOMAIN_VALIDATION_ERROR';
  constructor(message: string) {
    super(message);
    this.name = 'DomainValidationError';
  }
}

export type JobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'partial'
  | 'unavailable';

export interface MetadataRecord {
  id: string;
  recordKey: string;
  version: number;
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  windowStart: string | null;
  windowEnd: string | null;
  tags: string[];
  attributes: Record<string, string | number | boolean | null>;
  archived: boolean;
  createdBy: string;
  createdAt: string;
  updatedBy: string;
  updatedAt: string;
}

export interface MetadataVersionEntry {
  id: string;
  recordId: string;
  version: number;
  changeType: 'created' | 'updated' | 'archived';
  snapshot: MetadataRecord;
  changedBy: string;
  changedAt: string;
}

export interface MetadataInput {
  recordKey: string;
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  windowStart?: string | null;
  windowEnd?: string | null;
  tags?: string[];
  attributes?: Record<string, string | number | boolean | null>;
}

export interface CrossLinkQuery {
  keys?: string[];
  entityType?: string | null;
  entityRef?: string | null;
  windowStart?: string | null;
  windowEnd?: string | null;
  ruleVersion: string;
  minScore?: number;
}

export type CrossLinkResolutionState =
  | 'EXACT_CORROBORATED'
  | 'DUPLICATE_SOURCE'
  | 'AMBIGUOUS'
  | 'CONTESTED';

export interface CrossLinkMatch {
  sourceId: string;
  targetId: string;
  sourceKey: string;
  targetKey: string;
  score: number;
  ruleVersion: string;
  reasons: string[];
  provenance: string[];
  sourceRefs: string[];
  resolutionState: CrossLinkResolutionState;
  contradictions: string[];
}

export interface CrossLinkGraphProjectionPartition {
  is_synthetic: boolean;
  validationState: 'UNVERIFIED' | 'DISPUTED';
  nodeCount: number;
  edgeCount: number;
  timelineEventCount: number;
  contestedEdgeCount: number;
  autoPromotedConfirmedCount: 0;
  edges: Array<{
    sourceNodeId: string;
    targetNodeId: string;
    relationType: string;
    validationState: 'UNVERIFIED' | 'DISPUTED';
    bucket: 'METADATA' | 'UNVERIFIED_CONTENT';
    provenance: string[];
    contradictions: string[];
    score: number;
  }>;
}

export interface CrossLinkGraphProjection {
  persisted: false;
  autoPromotedConfirmedCount: 0;
  contestedCount: number;
  ambiguousCount: number;
  duplicateSourceCount: number;
  validationState: 'UNVERIFIED' | 'DISPUTED';
  partitions: CrossLinkGraphProjectionPartition[];
}

export interface CrossLinkResult {
  ruleVersion: string;
  evaluatedRecords: number;
  matchCount: number;
  matches: CrossLinkMatch[];
  graphProjection?: CrossLinkGraphProjection;
}

export interface CorrelationCriteria {
  keys?: string[];
  entityType?: string | null;
  entityRef?: string | null;
  windowStart?: string | null;
  windowEnd?: string | null;
  ruleVersion?: string;
  maxResults?: number;
}

export interface CorrelationMatchEntry {
  rule_id: string;
  rule_version: string;
  source_ids: string[];
  provenance: string[];
  reason: string;
  score: number;
}

export interface CorrelationResponse {
  rule_version: string;
  evaluated_records: number;
  total_matches: number;
  truncated: boolean;
  matches: CorrelationMatchEntry[];
}

export interface TaskJob {
  id: string;
  type: string;
  status: JobStatus;
  progress: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  error: string | null;
  result: CrossLinkResult | Record<string, unknown> | null;
}

export interface CoreRepository {
  readonly mode: 'memory-dev' | 'database';
  listMetadata(entityType?: string | null, includeArchived?: boolean): MetadataRecord[];
  getMetadata(id: string): MetadataRecord | null;
  createMetadata(input: MetadataInput, actor: string): MetadataRecord;
  updateMetadata(id: string, input: Partial<MetadataInput>, actor: string): MetadataRecord | null;
  archiveMetadata(id: string, actor: string): MetadataRecord | null;
  listMetadataHistory(id: string): MetadataVersionEntry[];
  createJob(type: string, actor: string): TaskJob;
  updateJob(
    id: string,
    patch: Partial<Pick<TaskJob, 'status' | 'progress' | 'result' | 'error'>>,
  ): TaskJob | null;
  getJob(id: string): TaskJob | null;
  listJobs(limit?: number): TaskJob[];
  cancelJob(id: string): TaskJob | null;
  reconcileStaleJobs?(options?: {
    maxAgeMs?: number;
    jobType?: string;
    nowMs?: number;
    error?: string;
  }): TaskJob[];
}

export function assertNoPiiAttributes(attributes: Record<string, unknown>): void {
  for (const rawKey of Object.keys(attributes)) {
    if (PII_DENIED_SET.has(rawKey.trim().toLowerCase())) {
      throw new DomainValidationError(
        `Campo não permitido por política anti-PII/tracking: ${rawKey}`,
      );
    }
  }
}

export function validateMetadataInput(raw: unknown, partial = false): Partial<MetadataInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new DomainValidationError('Payload de metadados inválido.');
  }
  const obj = raw as Record<string, unknown>;
  const out: Partial<MetadataInput> = {};

  const requireStr = (key: keyof MetadataInput, min: number, max: number) => {
    const val = obj[key];
    if (val === undefined && partial) return;
    if (typeof val !== 'string' || val.trim().length < min || val.trim().length > max) {
      throw new DomainValidationError(`Campo obrigatório inválido: ${key}`);
    }
    (out as Record<string, unknown>)[key] = val.trim();
  };

  requireStr('recordKey', 2, 120);
  requireStr('entityType', 2, 64);
  requireStr('entityRef', 2, 120);
  requireStr('provenance', 2, 160);
  requireStr('sourceRef', 2, 160);

  if (obj.windowStart !== undefined) {
    if (obj.windowStart === null || obj.windowStart === '') out.windowStart = null;
    else if (typeof obj.windowStart === 'string' && !Number.isNaN(Date.parse(obj.windowStart))) {
      out.windowStart = new Date(obj.windowStart).toISOString();
    } else throw new DomainValidationError('windowStart inválido (use ISO-8601).');
  }
  if (obj.windowEnd !== undefined) {
    if (obj.windowEnd === null || obj.windowEnd === '') out.windowEnd = null;
    else if (typeof obj.windowEnd === 'string' && !Number.isNaN(Date.parse(obj.windowEnd))) {
      out.windowEnd = new Date(obj.windowEnd).toISOString();
    } else throw new DomainValidationError('windowEnd inválido (use ISO-8601).');
  }

  if (obj.tags !== undefined) {
    if (!Array.isArray(obj.tags) || obj.tags.length > 24) {
      throw new DomainValidationError('tags deve ser uma lista até 24 itens.');
    }
    out.tags = obj.tags
      .filter((t): t is string => typeof t === 'string' && t.trim().length > 0)
      .map((t) => t.trim().slice(0, 48));
  } else if (!partial) {
    out.tags = [];
  }

  if (obj.attributes !== undefined) {
    if (!obj.attributes || typeof obj.attributes !== 'object' || Array.isArray(obj.attributes)) {
      throw new DomainValidationError('attributes deve ser um objecto chave/valor.');
    }
    const clean: Record<string, string | number | boolean | null> = {};
    for (const [k, v] of Object.entries(obj.attributes as Record<string, unknown>)) {
      if (v !== null && !['string', 'number', 'boolean'].includes(typeof v)) {
        throw new DomainValidationError(`Valor inválido para atributo: ${k}`);
      }
      clean[k.trim()] = v as string | number | boolean | null;
    }
    assertNoPiiAttributes(clean);
    out.attributes = clean;
  } else if (!partial) {
    out.attributes = {};
  }

  return out;
}

function parseTs(value: string | null | undefined): number | null {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

function windowsOverlap(
  sa?: string | null,
  ea?: string | null,
  sb?: string | null,
  eb?: string | null,
): boolean {
  const a1 = parseTs(sa);
  const a2 = parseTs(ea);
  const b1 = parseTs(sb);
  const b2 = parseTs(eb);
  if (a1 === null && a2 === null) return false;
  if (b1 === null && b2 === null) return false;
  const loA = a1 ?? a2!;
  const hiA = a2 ?? a1!;
  const loB = b1 ?? b2!;
  const hiB = b2 ?? b1!;
  return loA <= hiB && loB <= hiA;
}

function normalizeToken(value: unknown): string {
  if (typeof value !== 'string') return '';
  const collapsed = value.trim().replace(/\s+/g, ' ');
  if (!collapsed) return '';
  return collapsed
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');
}

function validWindowBounds(
  startMs: number | null,
  endMs: number | null,
): [number, number] | null {
  if (startMs === null && endMs === null) return null;
  const lo = startMs ?? endMs!;
  const hi = endMs ?? startMs!;
  if (lo > hi) return null;
  return [lo, hi];
}

function boundsOverlap(
  a: [number, number] | null,
  b: [number, number] | null,
): boolean {
  if (!a || !b) return false;
  return a[0] <= b[1] && b[0] <= a[1];
}

function normalizeAttrVal(val: unknown): string {
  if (typeof val === 'boolean') return `bool:${val}`;
  if (typeof val === 'number') return `num:${val}`;
  if (typeof val === 'string') return `str:${normalizeToken(val)}`;
  return `raw:${String(val)}`;
}

function detectAttributeContradictions(a: MetadataRecord, b: MetadataRecord): string[] {
  const attrsA = a.attributes;
  const attrsB = b.attributes;
  if (!attrsA || typeof attrsA !== 'object' || !attrsB || typeof attrsB !== 'object') return [];
  const keysA = Object.keys(attrsA);
  const contradictions: string[] = [];
  for (const key of keysA.filter((k) => Object.prototype.hasOwnProperty.call(attrsB, k)).sort()) {
    const valA = attrsA[key];
    const valB = attrsB[key];
    if (valA === null || valA === undefined || valB === null || valB === undefined) continue;
    if (typeof valA === 'string' && !valA.trim()) continue;
    if (typeof valB === 'string' && !valB.trim()) continue;
    if (normalizeAttrVal(valA) !== normalizeAttrVal(valB)) contradictions.push(key);
  }
  return contradictions;
}

function codepointCompare(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function classifyResolutionState(params: {
  isDuplicate: boolean;
  isAmbiguous: boolean;
  contradictions: string[];
}): CrossLinkResolutionState {
  if (params.contradictions.length > 0) return 'CONTESTED';
  if (params.isAmbiguous) return 'AMBIGUOUS';
  if (params.isDuplicate) return 'DUPLICATE_SOURCE';
  return 'EXACT_CORROBORATED';
}

const CROSSLINK_RESOLUTION_EDGE_MAP: Record<
  CrossLinkResolutionState,
  { relationType: string; bucket: 'METADATA' | 'UNVERIFIED_CONTENT'; validationState: 'UNVERIFIED' | 'DISPUTED' }
> = {
  CONTESTED: {
    relationType: 'conflicting_attribute_signal',
    bucket: 'UNVERIFIED_CONTENT',
    validationState: 'DISPUTED',
  },
  AMBIGUOUS: {
    relationType: 'shared_key_ambiguous_entity',
    bucket: 'METADATA',
    validationState: 'UNVERIFIED',
  },
  DUPLICATE_SOURCE: {
    relationType: 'duplicate_source_echo',
    bucket: 'METADATA',
    validationState: 'UNVERIFIED',
  },
  EXACT_CORROBORATED: {
    relationType: 'corroborated_metadata_link',
    bucket: 'METADATA',
    validationState: 'UNVERIFIED',
  },
};

/** Pure, non-persisted projection of crosslink.v1 matches into isolated graph partitions. */
export function buildCrossLinkGraphProjection(
  records: MetadataRecord[],
  crossLinkResult: CrossLinkResult,
): CrossLinkGraphProjection {
  const byId = new Map<string, MetadataRecord>();
  for (const rec of records) {
    const id = String(rec.id ?? '').trim();
    if (id) byId.set(id, rec);
  }

  const partitionMatches = new Map<boolean, CrossLinkMatch[]>([
    [false, []],
    [true, []],
  ]);
  let contestedCount = 0;
  let ambiguousCount = 0;
  let duplicateSourceCount = 0;

  for (const match of crossLinkResult.matches) {
    const recA = byId.get(match.sourceId);
    const recB = byId.get(match.targetId);
    if (!recA || !recB) continue;
    const synA = Boolean((recA as unknown as { is_synthetic?: unknown }).is_synthetic);
    const synB = Boolean((recB as unknown as { is_synthetic?: unknown }).is_synthetic);
    if (synA !== synB) {
      throw new DomainValidationError('Isolamento sintético violado ao projectar correlação para grafo.');
    }
    if (match.resolutionState === 'CONTESTED') contestedCount += 1;
    else if (match.resolutionState === 'AMBIGUOUS') ambiguousCount += 1;
    else if (match.resolutionState === 'DUPLICATE_SOURCE') duplicateSourceCount += 1;
    partitionMatches.get(synA)!.push(match);
  }

  const partitions: CrossLinkGraphProjectionPartition[] = [];
  for (const isSynthetic of [false, true]) {
    const bucketMatches = partitionMatches.get(isSynthetic) ?? [];
    if (bucketMatches.length === 0) continue;
    const nodeIds = new Set<string>();
    let contestedEdgeCount = 0;
    const edges = bucketMatches.map((m) => {
      nodeIds.add(`node-${m.sourceId}`);
      nodeIds.add(`node-${m.targetId}`);
      const mapped = CROSSLINK_RESOLUTION_EDGE_MAP[m.resolutionState] ?? CROSSLINK_RESOLUTION_EDGE_MAP.EXACT_CORROBORATED;
      if (mapped.validationState === 'DISPUTED') contestedEdgeCount += 1;
      return {
        sourceNodeId: `node-${m.sourceId}`,
        targetNodeId: `node-${m.targetId}`,
        relationType: mapped.relationType,
        validationState: mapped.validationState,
        bucket: mapped.bucket,
        provenance: [...m.provenance],
        contradictions: [...m.contradictions],
        score: m.score,
      };
    });
    partitions.push({
      is_synthetic: isSynthetic,
      validationState: contestedEdgeCount > 0 ? 'DISPUTED' : 'UNVERIFIED',
      nodeCount: nodeIds.size,
      edgeCount: edges.length,
      timelineEventCount: edges.length,
      contestedEdgeCount,
      autoPromotedConfirmedCount: 0,
      edges,
    });
  }

  return {
    persisted: false,
    autoPromotedConfirmedCount: 0,
    contestedCount,
    ambiguousCount,
    duplicateSourceCount,
    validationState: contestedCount > 0 ? 'DISPUTED' : 'UNVERIFIED',
    partitions,
  };
}

function isSameSourceDuplicate(a: MetadataRecord, b: MetadataRecord): boolean {
  const srcA = normalizeToken(a.sourceRef);
  const srcB = normalizeToken(b.sourceRef);
  if (!srcA || srcA !== srcB) return false;
  return (
    normalizeToken(a.recordKey) === normalizeToken(b.recordKey) &&
    normalizeToken(a.entityType) === normalizeToken(b.entityType) &&
    normalizeToken(a.entityRef) === normalizeToken(b.entityRef)
  );
}

function prepareRecord(r: MetadataRecord) {
  const isSynthetic = Boolean((r as unknown as { is_synthetic?: unknown }).is_synthetic);
  return {
    raw: r,
    id: String(r.id ?? ''),
    recordKey: String(r.recordKey ?? ''),
    recordKeyNorm: normalizeToken(r.recordKey),
    entityTypeNorm: normalizeToken(r.entityType),
    entityRef: String(r.entityRef ?? ''),
    entityRefNorm: normalizeToken(r.entityRef),
    provenance: String(r.provenance ?? '').trim(),
    sourceRef: String(r.sourceRef ?? '').trim(),
    tagsNorm: new Set((r.tags ?? []).map((t) => normalizeToken(t)).filter(Boolean)),
    windowBounds: validWindowBounds(parseTs(r.windowStart), parseTs(r.windowEnd)),
    isSynthetic,
  };
}

/** Preview adapter mirroring backend/app/domain.py using core.v1.json constants. */
export function computeCrossLinks(records: MetadataRecord[], query: CrossLinkQuery): CrossLinkResult {
  const ruleVersion = query.ruleVersion || CORE_CONTRACT.meta.defaultRuleVersion;
  if (ruleVersion !== CORE_CONTRACT.meta.defaultRuleVersion) {
    throw new DomainValidationError(`Versão de regra não suportada: ${ruleVersion}`);
  }

  const keys = new Set((query.keys ?? []).map((k) => normalizeToken(k)).filter(Boolean));
  const entityType = normalizeToken(query.entityType) || null;
  const entityRef = normalizeToken(query.entityRef) || null;
  const minScore = typeof query.minScore === 'number' ? query.minScore : 0.35;
  const hasQueryWindow = Boolean(
    (typeof query.windowStart === 'string' && query.windowStart.trim()) ||
      (typeof query.windowEnd === 'string' && query.windowEnd.trim()),
  );
  const queryBounds = validWindowBounds(parseTs(query.windowStart), parseTs(query.windowEnd));

  let prepared = records.filter(isRecordCorrelatable).map(prepareRecord);
  if (entityType) {
    prepared = prepared.filter((p) => p.entityTypeNorm === entityType);
  }
  prepared.sort((x, y) => codepointCompare(x.id, y.id));

  const matches: CrossLinkMatch[] = [];
  for (let i = 0; i < prepared.length; i += 1) {
    const pa = prepared[i];
    for (let j = i + 1; j < prepared.length; j += 1) {
      const pb = prepared[j];
      if (pa.isSynthetic !== pb.isSynthetic) continue;

      let score = 0;
      const reasons: string[] = [];
      const sameKey = Boolean(pa.recordKeyNorm) && pa.recordKeyNorm === pb.recordKeyNorm;
      const sameEntity =
        Boolean(pa.entityRefNorm) &&
        pa.entityTypeNorm === pb.entityTypeNorm &&
        pa.entityRefNorm === pb.entityRefNorm;

      if (keys.size > 0 && (keys.has(pa.recordKeyNorm) || keys.has(pb.recordKeyNorm))) {
        score += 0.25;
        reasons.push('key_match_query');
      }
      if (sameKey) {
        score += 0.4;
        reasons.push('shared_record_key');
      }
      if (sameEntity) {
        score += 0.45;
        reasons.push('shared_entity_ref');
        if (entityRef && pa.entityRefNorm === entityRef) {
          score += 0.1;
          reasons.push('entity_ref_match_query');
        }
      }

      const sharedTags = Array.from(pa.tagsNorm)
        .filter((t) => pb.tagsNorm.has(t))
        .sort();
      if (sharedTags.length > 0) {
        score += Math.min(0.25, 0.1 * sharedTags.length);
        reasons.push(`shared_tags:${sharedTags.join(',')}`);
      }

      if (boundsOverlap(pa.windowBounds, pb.windowBounds)) {
        if (hasQueryWindow) {
          if (
            queryBounds !== null &&
            boundsOverlap(pa.windowBounds, queryBounds) &&
            boundsOverlap(pb.windowBounds, queryBounds)
          ) {
            score += 0.2;
            reasons.push('temporal_window_overlap_query');
          }
        } else {
          score += 0.15;
          reasons.push('temporal_window_overlap');
        }
      }

      if (reasons.length === 0) continue;

      const isDuplicate = isSameSourceDuplicate(pa.raw, pb.raw);
      const isAmbiguous = sameKey && !sameEntity;
      const contradictions =
        sameKey || sameEntity ? detectAttributeContradictions(pa.raw, pb.raw) : [];

      if (isDuplicate) {
        score -= 0.25;
        reasons.push(`duplicate_source:${pa.sourceRef}`);
      }
      if (isAmbiguous) {
        score -= 0.15;
        reasons.push('entity_ambiguity:divergent_entity_ref');
      }
      if (contradictions.length > 0) {
        score -= 0.3;
        reasons.push(`contradiction:${contradictions.join(',')}`);
      }

      const resolutionState = classifyResolutionState({
        isDuplicate,
        isAmbiguous,
        contradictions,
      });
      const finalScore = Math.round(Math.max(0, Math.min(1, score)) * 10000) / 10000;
      if (finalScore >= minScore) {
        const provenance = Array.from(new Set([pa.provenance, pb.provenance].filter(Boolean))).sort(codepointCompare);
        const sourceRefs = Array.from(new Set([pa.sourceRef, pb.sourceRef].filter(Boolean))).sort(codepointCompare);
        matches.push({
          sourceId: pa.id,
          targetId: pb.id,
          sourceKey: pa.recordKey,
          targetKey: pb.recordKey,
          score: finalScore,
          ruleVersion,
          reasons,
          provenance,
          sourceRefs,
          resolutionState,
          contradictions,
        });
      }
    }
  }

  matches.sort(
    (x, y) =>
      y.score - x.score ||
      codepointCompare(x.sourceKey, y.sourceKey) ||
      codepointCompare(x.targetKey, y.targetKey) ||
      codepointCompare(x.sourceId, y.sourceId) ||
      codepointCompare(x.targetId, y.targetId),
  );
  return {
    ruleVersion,
    evaluatedRecords: prepared.length,
    matchCount: matches.length,
    matches,
  };
}

const CORRELATION_RULE_VERSION = CORE_CONTRACT.meta.correlation?.ruleVersion ?? 'correlate.v1';
const CORRELATION_DEFAULT_MAX_RESULTS = CORE_CONTRACT.meta.correlation?.defaultMaxResults ?? 25;
const CORRELATION_MAX_RESULTS = CORE_CONTRACT.meta.correlation?.maxResults ?? 100;
const CORRELATION_MAX_SOURCE_RECORDS = CORE_CONTRACT.meta.correlation?.maxSourceRecords ?? 500;
const ALLOWED_ENTITY_TYPES = new Set(
  Object.keys(CORE_CONTRACT.meta.entityAttributeSchemas ?? {}).map((k) => normalizeToken(k)),
);
const CORRELATION_ALLOWED_CRITERIA = new Set([
  'keys',
  'entityType',
  'entityRef',
  'windowStart',
  'windowEnd',
  'ruleVersion',
  'maxResults',
]);

function isRecordCorrelatable(record: MetadataRecord): boolean {
  if (record.archived) return false;
  const etype = normalizeToken(record.entityType);
  if (!etype || !ALLOWED_ENTITY_TYPES.has(etype)) return false;
  if (record.attributes !== undefined && record.attributes !== null) {
    if (typeof record.attributes !== 'object' || Array.isArray(record.attributes)) return false;
    for (const rawKey of Object.keys(record.attributes)) {
      if (PII_DENIED_SET.has(rawKey.trim().toLowerCase())) return false;
    }
  }
  return true;
}

/** Preview adapter mirroring backend/app/domain.py correlate_metadata (correlate.v1). */
export function correlateMetadata(
  records: MetadataRecord[],
  criteria: Record<string, unknown>,
): CorrelationResponse {
  if (!criteria || typeof criteria !== 'object' || Array.isArray(criteria)) {
    throw new DomainValidationError('Critérios de correlação inválidos.');
  }
  const extraKeys = Object.keys(criteria).filter((k) => !CORRELATION_ALLOWED_CRITERIA.has(k));
  if (extraKeys.length > 0) {
    throw new DomainValidationError(`Critérios não permitidos: ${extraKeys.sort().join(', ')}.`);
  }

  const ruleVersion =
    criteria.ruleVersion === undefined ? CORRELATION_RULE_VERSION : String(criteria.ruleVersion);
  if (ruleVersion !== CORRELATION_RULE_VERSION) {
    throw new DomainValidationError(
      `Versão de regra não suportada: '${ruleVersion}' (esperado '${CORRELATION_RULE_VERSION}').`,
    );
  }

  const maxResultsRaw =
    criteria.maxResults === undefined ? CORRELATION_DEFAULT_MAX_RESULTS : criteria.maxResults;
  if (typeof maxResultsRaw !== 'number' || !Number.isInteger(maxResultsRaw)) {
    throw new DomainValidationError('maxResults deve ser um inteiro.');
  }
  if (maxResultsRaw < 1 || maxResultsRaw > CORRELATION_MAX_RESULTS) {
    throw new DomainValidationError(`maxResults deve estar entre 1 e ${CORRELATION_MAX_RESULTS}.`);
  }

  const rawKeys = criteria.keys ?? [];
  if (!Array.isArray(rawKeys) || rawKeys.length > 32) {
    throw new DomainValidationError('keys deve ser uma lista com no máximo 32 entradas.');
  }
  const keys = new Set(
    rawKeys
      .filter((k): k is string => typeof k === 'string' && normalizeToken(k).length > 0)
      .map((k) => normalizeToken(k)),
  );

  let entityType: string | null = null;
  if (criteria.entityType !== undefined && criteria.entityType !== null && String(criteria.entityType).trim()) {
    entityType = normalizeToken(String(criteria.entityType));
    if (!ALLOWED_ENTITY_TYPES.has(entityType)) {
      const allowed = Array.from(ALLOWED_ENTITY_TYPES).sort().join(', ');
      throw new DomainValidationError(
        `entityType inválido: '${String(criteria.entityType)}'. Permitidos: ${allowed}.`,
      );
    }
  }

  const entityRef =
    typeof criteria.entityRef === 'string' && normalizeToken(criteria.entityRef)
      ? normalizeToken(criteria.entityRef)
      : null;

  const winStart =
    typeof criteria.windowStart === 'string' && criteria.windowStart.trim()
      ? criteria.windowStart.trim()
      : null;
  const winEnd =
    typeof criteria.windowEnd === 'string' && criteria.windowEnd.trim()
      ? criteria.windowEnd.trim()
      : null;
  const parsedStart = parseTs(winStart);
  const parsedEnd = parseTs(winEnd);
  if (winStart && parsedStart === null) {
    throw new DomainValidationError('windowStart inválido (use ISO-8601).');
  }
  if (winEnd && parsedEnd === null) {
    throw new DomainValidationError('windowEnd inválido (use ISO-8601).');
  }
  if (parsedStart !== null && parsedEnd !== null && parsedStart > parsedEnd) {
    throw new DomainValidationError('Janela temporal inválida: windowStart posterior a windowEnd.');
  }
  const queryBounds = validWindowBounds(parsedStart, parsedEnd);

  if (keys.size === 0 && !entityType && !entityRef && !winStart && !winEnd) {
    throw new DomainValidationError(
      'Informe pelo menos um critério explícito (keys, entityType, entityRef ou janela temporal).',
    );
  }

  let prepared = records.filter(isRecordCorrelatable).map(prepareRecord);
  if (entityType) {
    prepared = prepared.filter((p) => p.entityTypeNorm === entityType);
  }
  if (queryBounds !== null) {
    prepared = prepared.filter((p) => boundsOverlap(p.windowBounds, queryBounds));
  }

  prepared.sort((a, b) => codepointCompare(a.id, b.id));
  const candidates = prepared.slice(0, CORRELATION_MAX_SOURCE_RECORDS);

  const matches: CorrelationMatchEntry[] = [];
  for (let i = 0; i < candidates.length; i += 1) {
    const pa = candidates[i];
    for (let j = i + 1; j < candidates.length; j += 1) {
      const pb = candidates[j];
      if (pa.isSynthetic !== pb.isSynthetic) continue;

      if (keys.size > 0 && !keys.has(pa.recordKeyNorm) && !keys.has(pb.recordKeyNorm)) continue;
      if (entityRef && (pa.entityRefNorm !== entityRef || pb.entityRefNorm !== entityRef)) continue;

      const srcIds = [pa.id, pb.id];
      const provenances = Array.from(new Set([pa.provenance, pb.provenance].filter(Boolean))).sort();
      const sameKey = Boolean(pa.recordKeyNorm) && pa.recordKeyNorm === pb.recordKeyNorm;
      const sameEntity =
        Boolean(pa.entityRefNorm) &&
        pa.entityTypeNorm === pb.entityTypeNorm &&
        pa.entityRefNorm === pb.entityRefNorm;
      const isDuplicate = isSameSourceDuplicate(pa.raw, pb.raw);
      const isAmbiguous = sameKey && !sameEntity;
      const contradictions =
        sameKey || sameEntity ? detectAttributeContradictions(pa.raw, pb.raw) : [];

      const suffixParts: string[] = [];
      let penalty = 0;
      if (isDuplicate) {
        suffixParts.push(`[duplicado_mesma_fonte: ${pa.sourceRef}]`);
        penalty += 0.25;
      }
      if (isAmbiguous) {
        suffixParts.push(`[ambiguidade: entidades divergentes ${pa.entityRef} vs ${pb.entityRef}]`);
        penalty += 0.15;
      }
      if (contradictions.length > 0) {
        suffixParts.push(`[CONTRADIÇÃO: ${contradictions.join(',')}]`);
        penalty += 0.3;
      }
      const suffix = suffixParts.length > 0 ? ` ${suffixParts.join(' ')}` : '';

      if (sameKey) {
        matches.push({
          rule_id: 'CORR-KEY-01',
          rule_version: ruleVersion,
          source_ids: srcIds,
          provenance: provenances,
          reason: `Chave partilhada exata: ${pa.recordKey}.${suffix}`,
          score: Math.round(Math.max(0.05, 0.9 - penalty) * 10000) / 10000,
        });
      }

      if (sameEntity) {
        matches.push({
          rule_id: 'CORR-ENTITY-01',
          rule_version: ruleVersion,
          source_ids: srcIds,
          provenance: provenances,
          reason: `Mesmo entityType (${pa.entityTypeNorm}) e entityRef (${pa.entityRef}).${suffix}`,
          score: Math.round(Math.max(0.05, 0.85 - penalty) * 10000) / 10000,
        });
      }

      if (boundsOverlap(pa.windowBounds, pb.windowBounds)) {
        const reason =
          winStart || winEnd
            ? `Sobreposição temporal dentro da janela solicitada (${winStart ?? '*'}..${winEnd ?? '*'}).`
            : `Sobreposição temporal entre registos filtrados (${pa.entityTypeNorm}).`;
        matches.push({
          rule_id: 'CORR-WINDOW-01',
          rule_version: ruleVersion,
          source_ids: srcIds,
          provenance: provenances,
          reason,
          score: Math.round(Math.max(0.05, 0.6 - (isDuplicate ? 0.2 : 0)) * 10000) / 10000,
        });
      }
    }
  }

  matches.sort(
    (x, y) =>
      y.score - x.score ||
      codepointCompare(x.rule_id, y.rule_id) ||
      codepointCompare(x.source_ids[0], y.source_ids[0]) ||
      codepointCompare(x.source_ids[1], y.source_ids[1]),
  );

  const totalMatches = matches.length;
  return {
    rule_version: ruleVersion,
    evaluated_records: candidates.length,
    total_matches: totalMatches,
    truncated: totalMatches > maxResultsRaw,
    matches: matches.slice(0, maxResultsRaw),
  };
}

export class MemoryCoreRepository implements CoreRepository {
  public readonly mode = 'memory-dev' as const;
  private readonly records = new Map<string, MetadataRecord>();
  private readonly history = new Map<string, MetadataVersionEntry[]>();
  private readonly jobs = new Map<string, TaskJob>();

  constructor(options: { nodeEnv?: string; allowMemoryRepo?: boolean }) {
    const env = (options.nodeEnv ?? process.env.NODE_ENV ?? 'development').toLowerCase();
    if (env === 'production' || !options.allowMemoryRepo) {
      throw new PersistenceConfigError(
        'MemoryCoreRepository permitido apenas em DEV/TEST com SINSE_ALLOW_MEMORY_REPO=true.',
      );
    }
  }

  public listMetadata(entityType?: string | null, includeArchived = false): MetadataRecord[] {
    let rows = Array.from(this.records.values());
    if (!includeArchived) rows = rows.filter((r) => !r.archived);
    if (entityType) {
      const et = entityType.trim().toLowerCase();
      rows = rows.filter((r) => r.entityType.toLowerCase() === et);
    }
    return rows
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt))
      .map((r) => structuredClone(r));
  }

  public getMetadata(id: string): MetadataRecord | null {
    const row = this.records.get(id);
    return row ? structuredClone(row) : null;
  }

  public createMetadata(input: MetadataInput, actor: string): MetadataRecord {
    assertNoPiiAttributes(input.attributes ?? {});
    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    const record: MetadataRecord = {
      id,
      recordKey: input.recordKey.trim(),
      version: 1,
      entityType: input.entityType.trim(),
      entityRef: input.entityRef.trim(),
      provenance: input.provenance.trim(),
      sourceRef: input.sourceRef.trim(),
      windowStart: input.windowStart ?? null,
      windowEnd: input.windowEnd ?? null,
      tags: [...(input.tags ?? [])],
      attributes: { ...(input.attributes ?? {}) },
      archived: false,
      createdBy: actor,
      createdAt: now,
      updatedBy: actor,
      updatedAt: now,
    };
    this.records.set(id, record);
    this.history.set(id, [
      {
        id: crypto.randomUUID(),
        recordId: id,
        version: 1,
        changeType: 'created',
        snapshot: structuredClone(record),
        changedBy: actor,
        changedAt: now,
      },
    ]);
    return structuredClone(record);
  }

  public updateMetadata(id: string, input: Partial<MetadataInput>, actor: string): MetadataRecord | null {
    const existing = this.records.get(id);
    if (!existing) return null;
    if (existing.archived) {
      throw new DomainValidationError('Registo arquivado é imutável.');
    }
    const attributes = input.attributes !== undefined ? { ...input.attributes } : { ...existing.attributes };
    assertNoPiiAttributes(attributes);
    const now = new Date().toISOString();
    const updated: MetadataRecord = {
      ...existing,
      recordKey: input.recordKey ?? existing.recordKey,
      entityType: input.entityType ?? existing.entityType,
      entityRef: input.entityRef ?? existing.entityRef,
      provenance: input.provenance ?? existing.provenance,
      sourceRef: input.sourceRef ?? existing.sourceRef,
      windowStart: input.windowStart !== undefined ? input.windowStart : existing.windowStart,
      windowEnd: input.windowEnd !== undefined ? input.windowEnd : existing.windowEnd,
      tags: input.tags !== undefined ? [...input.tags] : [...existing.tags],
      attributes,
      version: existing.version + 1,
      updatedBy: actor,
      updatedAt: now,
    };
    this.records.set(id, updated);
    this.history.get(id)?.push({
      id: crypto.randomUUID(),
      recordId: id,
      version: updated.version,
      changeType: 'updated',
      snapshot: structuredClone(updated),
      changedBy: actor,
      changedAt: now,
    });
    return structuredClone(updated);
  }

  public archiveMetadata(id: string, actor: string): MetadataRecord | null {
    const existing = this.records.get(id);
    if (!existing) return null;
    const now = new Date().toISOString();
    const archived: MetadataRecord = {
      ...existing,
      archived: true,
      version: existing.version + 1,
      updatedBy: actor,
      updatedAt: now,
    };
    this.records.set(id, archived);
    this.history.get(id)?.push({
      id: crypto.randomUUID(),
      recordId: id,
      version: archived.version,
      changeType: 'archived',
      snapshot: structuredClone(archived),
      changedBy: actor,
      changedAt: now,
    });
    return structuredClone(archived);
  }

  public listMetadataHistory(id: string): MetadataVersionEntry[] {
    return (this.history.get(id) ?? []).map((entry) => structuredClone(entry));
  }

  public createJob(type: string, actor: string): TaskJob {
    const now = new Date().toISOString();
    const id = crypto.randomUUID();
    const job: TaskJob = {
      id,
      type,
      status: 'queued',
      progress: 0,
      createdBy: actor,
      createdAt: now,
      updatedAt: now,
      startedAt: null,
      finishedAt: null,
      error: null,
      result: null,
    };
    this.jobs.set(id, job);
    return structuredClone(job);
  }

  public updateJob(
    id: string,
    patch: Partial<Pick<TaskJob, 'status' | 'progress' | 'result' | 'error'>>,
  ): TaskJob | null {
    const job = this.jobs.get(id);
    if (!job) return null;
    if (TERMINAL_JOB_STATUSES.has(job.status)) return structuredClone(job);
    const now = new Date().toISOString();
    if (patch.status) {
      if (!ALLOWED_JOB_STATUSES.has(patch.status)) {
        throw new DomainValidationError(`Estado de tarefa inválido: ${patch.status}`);
      }
      job.status = patch.status;
      if (patch.status === 'running' && !job.startedAt) job.startedAt = now;
      if (TERMINAL_JOB_STATUSES.has(patch.status)) job.finishedAt = now;
    }
    if (patch.progress !== undefined) {
      job.progress = Math.max(0, Math.min(100, Math.round(patch.progress)));
    }
    if (patch.result !== undefined) job.result = patch.result;
    if (patch.error !== undefined) job.error = patch.error;
    job.updatedAt = now;
    return structuredClone(job);
  }

  public getJob(id: string): TaskJob | null {
    const job = this.jobs.get(id);
    return job ? structuredClone(job) : null;
  }

  public listJobs(limit = 50): TaskJob[] {
    return Array.from(this.jobs.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, Math.max(1, Math.min(200, limit)))
      .map((j) => structuredClone(j));
  }

  public cancelJob(id: string): TaskJob | null {
    return this.updateJob(id, { status: 'cancelled', error: 'Cancelado pelo operador.' });
  }

  public reconcileStaleJobs(options?: {
    maxAgeMs?: number;
    jobType?: string;
    nowMs?: number;
    error?: string;
  }): TaskJob[] {
    const maxAgeMs = Math.max(0, Math.floor(options?.maxAgeMs ?? 5 * 60 * 1000));
    const nowMs = options?.nowMs ?? Date.now();
    const filterType = options?.jobType?.trim() || null;
    const errorCode = options?.error?.trim() || 'JOB_STALE_TIMEOUT';
    const recovered: TaskJob[] = [];
    for (const job of this.jobs.values()) {
      if (TERMINAL_JOB_STATUSES.has(job.status)) continue;
      if (job.status !== 'queued' && job.status !== 'running') continue;
      if (filterType && job.type !== filterType) continue;
      const refMs = Date.parse(job.updatedAt || job.startedAt || job.createdAt);
      if (!Number.isFinite(refMs) || nowMs - refMs < maxAgeMs) continue;
      const updated = this.updateJob(job.id, {
        status: 'failed',
        progress: 100,
        error: errorCode,
      });
      if (updated) recovered.push(updated);
    }
    return recovered;
  }
}

export function buildPreviewRepository(options?: {
  nodeEnv?: string;
  databaseUrl?: string;
  allowMemoryRepo?: boolean;
}): CoreRepository {
  const nodeEnv = (options?.nodeEnv ?? process.env.NODE_ENV ?? 'development').toLowerCase();
  const databaseUrl = (options?.databaseUrl ?? process.env.DATABASE_URL ?? '').trim();
  const allowMemoryRepo =
    options?.allowMemoryRepo ??
    String(process.env.SINSE_ALLOW_MEMORY_REPO ?? '').toLowerCase() === 'true';

  if (databaseUrl) {
    throw new PersistenceConfigError(
      'DATABASE_URL definida no preview Node: utilize o backend FastAPI/SQLAlchemy para persistência PostgreSQL.',
    );
  }
  if (nodeEnv === 'production') {
    throw new PersistenceConfigError('DATABASE_URL obrigatória em produção (fail-closed).');
  }
  if (!allowMemoryRepo) {
    throw new PersistenceConfigError(
      'Persistência não configurada: defina SINSE_ALLOW_MEMORY_REPO=true (apenas DEV/TEST) ou use FastAPI + PostgreSQL.',
    );
  }
  return new MemoryCoreRepository({ nodeEnv, allowMemoryRepo: true });
}
