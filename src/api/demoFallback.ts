import type { DossierWorkspaceRecord } from '../types/sinse';

export const DEMO_DATA_BADGE = 'DADOS FICTÍCIOS';
export const DEMO_MODE_BANNER = 'MODO DEMO / DADOS FICTÍCIOS — PERSISTÊNCIA INATIVA';

/**
 * Auth (401) and RBAC/ABAC policy denial (403) errors must NEVER be masked
 * with synthetic demo fallback records.
 */
export function isAuthOrPolicyError(httpStatus?: number): boolean {
  return httpStatus === 401 || httpStatus === 403;
}

/**
 * Returns true only when fallback demo data may be shown (503 or unconfigured
 * storage). Real 401/403/404 and unexpected errors always pass through.
 */
export function canRenderDemoFallback(httpStatus?: number, code?: string): boolean {
  if (isAuthOrPolicyError(httpStatus) || httpStatus === 404) {
    return false;
  }
  return (
    httpStatus === 503 ||
    code === 'DOSSIER_STORAGE_NOT_CONFIGURED' ||
    code === 'PERSISTENCE_NOT_CONFIGURED'
  );
}

export interface DemoFallbackTriageItem {
  id: string;
  source_id: string;
  title: string;
  status: 'PENDING_REVIEW';
  provenance: string;
  fetched_at_utc: string;
  is_synthetic: true;
  source_badge: string;
  summary: string;
}

export const DEMO_FALLBACK_DOSSIERS: DossierWorkspaceRecord[] = [
  {
    dossier_id: 'demo-ao-coord-01',
    title: 'Dossier Sintético — Coordenação Institucional (DEMO-KEY-CORR-01)',
    classification_level: 'PUBLICO',
    validation_state: 'UNVERIFIED',
    correlation_id: 'demo-corr-angola-01',
    is_synthetic: true,
    clearance_ceiling: 'PUBLICO',
    clearance_locked_reason: 'CLEARANCE_PROVIDER_UNCONFIGURED',
    withheld_classified_items: 0,
    artifacts: [
      {
        artifact_id: 'demo-art-rt-001',
        source: 'FONTE-DEMO-RT',
        type: 'processo',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        provenance_date: '2026-12-28T08:00:00Z',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-01',
        is_synthetic: true,
        summary: 'DEMO-RT-2026-001 · ENT-MIN-DEMO-01 · canal interno (DADOS FICTÍCIOS)',
      },
      {
        artifact_id: 'demo-art-ro-002',
        source: 'FONTE-DEMO-RO',
        type: 'processo',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        provenance_date: '2026-12-28T10:00:00Z',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-01',
        is_synthetic: true,
        summary: 'DEMO-RO-2026-002 · ENT-MIN-DEMO-01 · canal interinstitucional (DADOS FICTÍCIOS)',
      },
    ],
    buckets: {
      FACT_CONFIRMED: [],
      METADATA: [
        {
          artifact_id: 'demo-art-rt-001',
          source: 'FONTE-DEMO-RT',
          type: 'processo',
          bucket: 'METADATA',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28T08:00:00Z',
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-01',
          is_synthetic: true,
          summary: 'DEMO-RT-2026-001 · ENT-MIN-DEMO-01 · canal interno (DADOS FICTÍCIOS)',
        },
        {
          artifact_id: 'demo-art-ro-002',
          source: 'FONTE-DEMO-RO',
          type: 'processo',
          bucket: 'METADATA',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28T10:00:00Z',
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-01',
          is_synthetic: true,
          summary: 'DEMO-RO-2026-002 · ENT-MIN-DEMO-01 · canal interinstitucional (DADOS FICTÍCIOS)',
        },
      ],
      UNVERIFIED_CONTENT: [],
      SOURCE_UNAVAILABLE: [],
    },
    graph: {
      nodes: [
        {
          node_id: 'demo-node-ent-01',
          label: 'ENT-MIN-DEMO-01',
          node_type: 'processo',
          source: 'FONTE-DEMO-RT',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28T08:00:00Z',
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-01',
          is_synthetic: true,
          artifact_ids: ['demo-art-rt-001', 'demo-art-ro-002'],
        },
        {
          node_id: 'demo-node-doc-01',
          label: 'DEMO-DOC-2026-001',
          node_type: 'documento',
          source: 'FONTE-DEMO-ARQUIVO',
          classification_level: 'PUBLICO',
          provenance_date: null,
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-01',
          is_synthetic: true,
          artifact_ids: ['demo-art-rt-001'],
        },
      ],
      edges: [],
    },
    timeline: [
      {
        event_id: 'demo-ev-01',
        occurred_at_utc: '2026-12-28T08:00:00Z',
        node_id: 'demo-node-ent-01',
        artifact_id: 'demo-art-rt-001',
        label: 'Registo DEMO-RT-2026-001 (DADOS FICTÍCIOS)',
        source: 'FONTE-DEMO-RT',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-01',
        is_synthetic: true,
      },
      {
        event_id: 'demo-ev-02',
        occurred_at_utc: '2026-12-28T10:00:00Z',
        node_id: 'demo-node-ent-01',
        artifact_id: 'demo-art-ro-002',
        label: 'Registo DEMO-RO-2026-002 (DADOS FICTÍCIOS)',
        source: 'FONTE-DEMO-RO',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-01',
        is_synthetic: true,
      },
    ],
  },
  {
    dossier_id: 'demo-ao-infra-02',
    title: 'Dossier Sintético — Infraestrutura Energia (DEMO-INFRA-K01)',
    classification_level: 'PUBLICO',
    validation_state: 'UNVERIFIED',
    correlation_id: 'demo-corr-angola-02',
    is_synthetic: true,
    clearance_ceiling: 'PUBLICO',
    clearance_locked_reason: 'CLEARANCE_PROVIDER_UNCONFIGURED',
    withheld_classified_items: 0,
    artifacts: [
      {
        artifact_id: 'demo-art-inf-001',
        source: 'FONTE-DEMO-TECNICA',
        type: 'infraestrutura',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        provenance_date: '2026-12-28T09:00:00Z',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-02',
        is_synthetic: true,
        summary: 'DEMO-INF-2026-001 · NO-DEMO-REDE-01 · sector energia (DADOS FICTÍCIOS)',
      },
    ],
    buckets: {
      FACT_CONFIRMED: [],
      METADATA: [
        {
          artifact_id: 'demo-art-inf-001',
          source: 'FONTE-DEMO-TECNICA',
          type: 'infraestrutura',
          bucket: 'METADATA',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28T09:00:00Z',
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-02',
          is_synthetic: true,
          summary: 'DEMO-INF-2026-001 · NO-DEMO-REDE-01 · sector energia (DADOS FICTÍCIOS)',
        },
      ],
      UNVERIFIED_CONTENT: [],
      SOURCE_UNAVAILABLE: [],
    },
    graph: {
      nodes: [
        {
          node_id: 'demo-node-inf-01',
          label: 'NO-DEMO-REDE-01',
          node_type: 'infraestrutura',
          source: 'FONTE-DEMO-TECNICA',
          classification_level: 'PUBLICO',
          provenance_date: '2026-12-28T09:00:00Z',
          validation_state: 'UNVERIFIED',
          correlation_id: 'demo-corr-angola-02',
          is_synthetic: true,
          artifact_ids: ['demo-art-inf-001'],
        },
      ],
      edges: [],
    },
    timeline: [
      {
        event_id: 'demo-ev-inf-01',
        occurred_at_utc: '2026-12-28T09:00:00Z',
        node_id: 'demo-node-inf-01',
        artifact_id: 'demo-art-inf-001',
        label: 'Nota técnica DEMO-INF-2026-001 (DADOS FICTÍCIOS)',
        source: 'FONTE-DEMO-TECNICA',
        bucket: 'METADATA',
        classification_level: 'PUBLICO',
        validation_state: 'UNVERIFIED',
        correlation_id: 'demo-corr-angola-02',
        is_synthetic: true,
      },
    ],
  },
];

export const DEMO_FALLBACK_TRIAGE: DemoFallbackTriageItem[] = [
  {
    id: 'demo-triage-01',
    source_id: 'osint.preview.gleif_entities',
    title: 'Referência institucional sintética — ENT-MIN-DEMO-01',
    status: 'PENDING_REVIEW',
    provenance: 'FONTE-DEMO-RT',
    fetched_at_utc: '2026-12-28T08:00:00Z',
    is_synthetic: true,
    source_badge: DEMO_DATA_BADGE,
    summary: 'Registo demonstrativo em quarentena. Promoção/descarte aguardam DOSSIERS_STORAGE_ENABLED=true.',
  },
  {
    id: 'demo-triage-02',
    source_id: 'osint.preview.gdelt_events',
    title: 'Evento técnico de rotina — EVT-DEMO-NORTE-01',
    status: 'PENDING_REVIEW',
    provenance: 'FONTE-DEMO-REGISTO',
    fetched_at_utc: '2026-12-20T07:00:00Z',
    is_synthetic: true,
    source_badge: DEMO_DATA_BADGE,
    summary: 'Item sintético não sensível para validação visual do fluxo de triagem.',
  },
];
