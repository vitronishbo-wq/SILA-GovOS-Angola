import crypto from 'node:crypto';
import type express from 'express';
import {
  getClientIp,
  requirePermission,
  type AuthedRequest,
  type SecurityStore,
} from './core.js';
import { CORE_CONTRACT, type CoreRepository, type MetadataRecord } from './repositories.js';

export const DOSSIER_STORAGE_NOT_CONFIGURED = 'DOSSIER_STORAGE_NOT_CONFIGURED';
export const CLEARANCE_PROVIDER_UNCONFIGURED = 'CLEARANCE_PROVIDER_UNCONFIGURED';
export const AUDIT_LOG_FAILED = 'AUDIT_LOG_FAILED';

export type EvidenceBucket =
  | 'FACT_CONFIRMED'
  | 'METADATA'
  | 'UNVERIFIED_CONTENT'
  | 'SOURCE_UNAVAILABLE';

export type DossierValidationState = 'VERIFIED' | 'UNVERIFIED' | 'UNAVAILABLE' | 'DISPUTED';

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

const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]00:00)$/;

export interface DossierArtifactDto {
  artifact_id: string;
  source: string;
  type: string;
  bucket: EvidenceBucket;
  classification_level: 'PUBLICO';
  provenance_date: string | null;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  summary: string;
}

export interface DossierGraphNodeDto {
  node_id: string;
  label: string;
  node_type: string;
  source: string;
  classification_level: 'PUBLICO';
  provenance_date: string | null;
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  artifact_ids: string[];
}

export interface DossierGraphEdgeDto {
  edge_id: string;
  source_node_id: string;
  target_node_id: string;
  relation_type: string;
  explicit_basis: string;
  evidence_artifact_id: string;
  source: string;
  classification_level: 'PUBLICO';
  validation_state: DossierValidationState;
  is_synthetic: boolean;
}

export interface DossierTimelineEventDto {
  event_id: string;
  node_id: string | null;
  artifact_id: string;
  occurred_at_utc: string | null;
  label: string;
  source: string;
  bucket: EvidenceBucket;
  classification_level: 'PUBLICO';
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
}

export interface DossierWorkspaceDto {
  dossier_id: string;
  title: string;
  classification_level: 'PUBLICO';
  validation_state: DossierValidationState;
  correlation_id: string;
  is_synthetic: boolean;
  clearance_ceiling: 'PUBLICO';
  clearance_locked_reason: string;
  withheld_classified_items: number;
  buckets: Record<EvidenceBucket, DossierArtifactDto[]>;
  artifacts: DossierArtifactDto[];
  graph: {
    nodes: DossierGraphNodeDto[];
    edges: DossierGraphEdgeDto[];
  };
  timeline: DossierTimelineEventDto[];
}

function normalizeUtcIso(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || !UTC_ISO_RE.test(trimmed)) return null;
  return Number.isFinite(Date.parse(trimmed)) ? trimmed : null;
}

export function sortTimelineEvents(events: DossierTimelineEventDto[]): DossierTimelineEventDto[] {
  return [...events].sort((a, b) => {
    const aDated = a.occurred_at_utc !== null ? 0 : 1;
    const bDated = b.occurred_at_utc !== null ? 0 : 1;
    if (aDated !== bDated) return aDated - bDated;
    const cmpDate = (a.occurred_at_utc ?? '').localeCompare(b.occurred_at_utc ?? '');
    if (cmpDate !== 0) return cmpDate;
    return a.event_id.localeCompare(b.event_id);
  });
}

export function validateGraphEdgeIntegrity(
  nodes: DossierGraphNodeDto[],
  edges: DossierGraphEdgeDto[],
  artifacts: DossierArtifactDto[],
  dossierIsSynthetic: boolean,
): { valid: boolean; reason: string | null } {
  const nodeIds = new Set(nodes.map((n) => n.node_id));
  const artifactIds = new Set(artifacts.map((a) => a.artifact_id));
  const edgeIds = new Set<string>();

  for (const edge of edges) {
    if (edgeIds.has(edge.edge_id)) {
      return { valid: false, reason: 'ID de aresta duplicado.' };
    }
    edgeIds.add(edge.edge_id);
    const rel = edge.relation_type.trim().toLowerCase().replace(/[\s-]+/g, '_');
    if (FORBIDDEN_INFERRED_RELATIONS.has(rel)) {
      return { valid: false, reason: `Relação inferida proibida: ${rel}` };
    }
    if (!edge.explicit_basis.trim()) {
      return { valid: false, reason: 'Aresta sem fundamento explícito.' };
    }
    if (!nodeIds.has(edge.source_node_id) || !nodeIds.has(edge.target_node_id)) {
      return { valid: false, reason: 'Aresta referencia nó inexistente.' };
    }
    if (edge.source_node_id === edge.target_node_id) {
      return { valid: false, reason: 'Aresta auto-referenciada não permitida.' };
    }
    if (!artifactIds.has(edge.evidence_artifact_id)) {
      return { valid: false, reason: 'Aresta sem artefacto de evidência válido.' };
    }
    if (edge.is_synthetic !== dossierIsSynthetic) {
      return { valid: false, reason: 'Isolamento sintético violado na aresta.' };
    }
  }
  return { valid: true, reason: null };
}

/**
 * Projects authorized in-memory preview metadata records into a strict Dossier view.
 * - Never invents facts, dates, or inferred edges between entities.
 * - Forces bucket=METADATA, validation_state=UNVERIFIED, classification_level=PUBLICO, is_synthetic=true.
 */
export function buildDossierFromMetadataRecords(
  records: MetadataRecord[],
): DossierWorkspaceDto[] {
  if (records.length === 0) return [];

  const corrId = `dossier-preview-${crypto.createHash('sha256').update(records.map((r) => r.id).join('|')).digest('hex').slice(0, 12)}`;
  const artifacts: DossierArtifactDto[] = [];
  const nodeMap = new Map<string, DossierGraphNodeDto>();
  const timeline: DossierTimelineEventDto[] = [];

  for (const rec of records) {
    const provDate = normalizeUtcIso(rec.windowStart) ?? normalizeUtcIso(rec.updatedAt);
    const artifactId = `art:${rec.id}`;
    const nodeId = `node:${rec.entityType}:${rec.entityRef}`;

    artifacts.push({
      artifact_id: artifactId,
      source: rec.provenance || rec.sourceRef,
      type: rec.entityType,
      bucket: 'METADATA',
      classification_level: 'PUBLICO',
      provenance_date: provDate,
      validation_state: 'UNVERIFIED',
      correlation_id: corrId,
      is_synthetic: true,
      summary: `${rec.recordKey} (${rec.sourceRef}) — registo de metadados preview (não verificado).`,
    });

    const existing = nodeMap.get(nodeId);
    if (existing) {
      existing.artifact_ids.push(artifactId);
    } else {
      nodeMap.set(nodeId, {
        node_id: nodeId,
        label: rec.entityRef,
        node_type: rec.entityType,
        source: rec.provenance || rec.sourceRef,
        classification_level: 'PUBLICO',
        provenance_date: provDate,
        validation_state: 'UNVERIFIED',
        correlation_id: corrId,
        is_synthetic: true,
        artifact_ids: [artifactId],
      });
    }

    timeline.push({
      event_id: `ev:${rec.id}`,
      node_id: nodeId,
      artifact_id: artifactId,
      occurred_at_utc: provDate,
      label: `${rec.recordKey} · ${rec.entityRef}`,
      source: rec.provenance || rec.sourceRef,
      bucket: 'METADATA',
      classification_level: 'PUBLICO',
      validation_state: 'UNVERIFIED',
      correlation_id: corrId,
      is_synthetic: true,
    });
  }

  const nodes = Array.from(nodeMap.values());
  const edges: DossierGraphEdgeDto[] = []; // Zero inferred edges in preview.

  return [
    {
      dossier_id: 'preview-metadata-dossier',
      title: 'Dossier de Metadados (Preview em Memória)',
      classification_level: 'PUBLICO',
      validation_state: 'UNVERIFIED',
      correlation_id: corrId,
      is_synthetic: true,
      clearance_ceiling: 'PUBLICO',
      clearance_locked_reason: CLEARANCE_PROVIDER_UNCONFIGURED,
      withheld_classified_items: 0,
      buckets: {
        FACT_CONFIRMED: [],
        METADATA: artifacts,
        UNVERIFIED_CONTENT: [],
        SOURCE_UNAVAILABLE: [],
      },
      artifacts,
      graph: { nodes, edges },
      timeline: sortTimelineEvents(timeline),
    },
  ];
}

export interface DossierPreviewRouteDeps {
  store: SecurityStore;
  repo: CoreRepository | null;
  now?: () => string;
}

export function registerDossierPreviewRoutes(
  app: express.Express,
  deps: DossierPreviewRouteDeps,
): void {
  const { store, repo } = deps;
  const now = deps.now ?? (() => new Date().toISOString());

  app.get(
    '/api/preview/dossiers',
    requirePermission(store, 'search:execute'),
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const checkedAt = now();

      try {
        store.recordAudit({
          event: 'DOSSIER_PREVIEW_VIEWED',
          actor,
          outcome: repo ? 'ALLOWED' : 'DENIED',
          ip,
          detail: repo
            ? 'Consulta de dossiers preview (storage: in-memory-preview).'
            : `Consulta de dossiers bloqueada (code: ${DOSSIER_STORAGE_NOT_CONFIGURED}).`,
        });
      } catch {
        res.status(503).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: AUDIT_LOG_FAILED,
          error: 'Falha ao registar auditoria obrigatória.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      if (!repo) {
        res.status(503).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          requestId: crypto.randomUUID(),
          code: DOSSIER_STORAGE_NOT_CONFIGURED,
          error: 'Armazenamento persistente de dossiers não configurado neste ambiente.',
          mode: 'unavailable',
          health: 'INDISPONIVEL',
          error_code: DOSSIER_STORAGE_NOT_CONFIGURED,
          storageMode: 'unavailable',
          repositoryAvailable: false,
          is_synthetic: true,
          clearanceCeiling: 'PUBLICO',
          clearanceLockedReason: CLEARANCE_PROVIDER_UNCONFIGURED,
          actionsEnabled: false,
          actionsDisabledReason:
            'Persistência de dossiers bloqueada: sem repositório autorizado neste ambiente.',
          items: [],
          total: 0,
          checkedAt,
        });
        return;
      }

      const metadataRecords = repo.listMetadata(null, false);
      const dossiers = buildDossierFromMetadataRecords(metadataRecords);

      res.json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        storageMode: 'in-memory-preview',
        repositoryAvailable: true,
        is_synthetic: true,
        error_code: null,
        clearanceCeiling: 'PUBLICO',
        clearanceLockedReason: CLEARANCE_PROVIDER_UNCONFIGURED,
        actionsEnabled: false,
        actionsDisabledReason:
          'Escrita persistente de dossiers bloqueada até migração homologada e validação ABAC.',
        items: dossiers,
        total: dossiers.length,
        checkedAt,
      });
    },
  );

  // Writes strictly fail closed with 503 DOSSIER_STORAGE_NOT_CONFIGURED (never fake persistence).
  app.post(
    '/api/preview/dossiers',
    requirePermission(store, 'metadata:write'),
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);

      try {
        store.recordAudit({
          event: 'DOSSIER_WRITE_BLOCKED',
          actor,
          outcome: 'DENIED',
          ip,
          detail: `Escrita de dossier bloqueada (code: ${DOSSIER_STORAGE_NOT_CONFIGURED}).`,
        });
      } catch {
        res.status(503).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: AUDIT_LOG_FAILED,
          error: 'Falha ao registar auditoria obrigatória.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      res.status(503).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        requestId: crypto.randomUUID(),
        code: DOSSIER_STORAGE_NOT_CONFIGURED,
        error: 'Escrita persistente de dossiers bloqueada: armazenamento não configurado/homologado.',
        mode: 'unavailable',
        health: 'INDISPONIVEL',
        error_code: DOSSIER_STORAGE_NOT_CONFIGURED,
        storageMode: repo ? 'in-memory-preview' : 'unavailable',
        is_synthetic: true,
        actionsEnabled: false,
      });
    },
  );
}
