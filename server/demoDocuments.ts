import fs from 'node:fs';
import path from 'node:path';
import type { MetadataRecord } from './repositories.js';

export const SYNTHETIC_DATA_BADGE = 'DADOS FICTÍCIOS';
export const DOCUMENT_ORIGIN_PERSISTED = 'metadata-persisted' as const;
export const DOCUMENT_ORIGIN_DEMO = 'demo-synthetic' as const;
export const DOCUMENT_ORIGIN_UNAVAILABLE = 'unavailable' as const;
export const OBJECT_STORAGE_STATUS =
  'S3/MinIO pendente / indisponível (sem ligação verificada)';
export const STORAGE_UNAVAILABLE_CODE = 'STORAGE_UNAVAILABLE';
export const STORAGE_UNAVAILABLE_MESSAGE = 'Fonte documental indisponível neste ambiente.';

export type DocumentOrigin =
  | typeof DOCUMENT_ORIGIN_PERSISTED
  | typeof DOCUMENT_ORIGIN_DEMO
  | typeof DOCUMENT_ORIGIN_UNAVAILABLE;

export function isSyntheticDemoDocumentsEnabled(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const appEnv = (env.APP_ENV ?? '').trim().toLowerCase();
  const nodeEnv = (env.NODE_ENV ?? '').trim().toLowerCase();
  if (appEnv === 'production' || nodeEnv === 'production') {
    return false;
  }
  const flag = (env.SINSE_DEMO_DOCUMENTS ?? '').trim().toLowerCase();
  return flag === 'true' || flag === '1';
}

export function buildStorageUnavailablePayload(message?: string) {
  return {
    error: message ?? STORAGE_UNAVAILABLE_MESSAGE,
    code: STORAGE_UNAVAILABLE_CODE,
    sourceConnected: false,
    isSynthetic: false,
    origin: DOCUMENT_ORIGIN_UNAVAILABLE,
    objectStorageStatus: OBJECT_STORAGE_STATUS,
  };
}

export interface DocumentRecordDto {
  id: string;
  title: string;
  scope: 'documents' | 'events';
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  updatedAt: string;
  tags: string[];
  excerpt: string;
  content: string;
  isSynthetic: boolean;
  sourceBadge: string | null;
  classification: string;
  assetOrigin?: string;
  storageStatus?: string;
  extractorMode?: string;
  eligibleForOperationalSearch?: boolean;
}

interface RawSeedRecord {
  recordKey: string;
  entityType: string;
  entityRef: string;
  provenance: string;
  sourceRef: string;
  windowStart: string | null;
  windowEnd: string | null;
  tags?: string[];
  attributes?: Record<string, string | number | boolean | null>;
}

const FALLBACK_SEED_RECORDS: RawSeedRecord[] = [
  {
    recordKey: 'DEMO-DOC-UNICO-01',
    entityType: 'documento',
    entityRef: 'REF-LEGAL-DEMO-01',
    provenance: 'FONTE-DEMO-ARQUIVO',
    sourceRef: 'DEMO-DOC-2026-001',
    windowStart: null,
    windowEnd: null,
    tags: ['demo', 'sintetico', 'normativo'],
    attributes: { tipoDocumental: 'despacho_tecnico', referenciaLegal: 'DP-114-19-DEMO-01' },
  },
  {
    recordKey: 'DEMO-KEY-CORR-01',
    entityType: 'processo',
    entityRef: 'ENT-MIN-DEMO-01',
    provenance: 'FONTE-DEMO-RT',
    sourceRef: 'DEMO-RT-2026-001',
    windowStart: '2026-12-28T08:00:00Z',
    windowEnd: '2026-12-28T12:00:00Z',
    tags: ['demo', 'sintetico', 'coordenacao'],
    attributes: { canal: 'interno', prioridade: 3, estado: 'em_analise' },
  },
  {
    recordKey: 'DEMO-INFRA-K01',
    entityType: 'infraestrutura',
    entityRef: 'NO-DEMO-REDE-01',
    provenance: 'FONTE-DEMO-TECNICA',
    sourceRef: 'DEMO-INF-2026-001',
    windowStart: '2026-12-28T09:00:00Z',
    windowEnd: '2026-12-28T13:00:00Z',
    tags: ['demo', 'sintetico', 'energia'],
    attributes: { setor: 'energia', criticidade: 4, estado: 'operacional' },
  },
  {
    recordKey: 'DEMO-EVT-ISO-01',
    entityType: 'evento',
    entityRef: 'EVT-DEMO-NORTE-01',
    provenance: 'FONTE-DEMO-REGISTO',
    sourceRef: 'DEMO-EVT-2026-001',
    windowStart: '2026-12-20T07:00:00Z',
    windowEnd: '2026-12-20T08:00:00Z',
    tags: ['demo', 'sintetico', 'isolado'],
    attributes: { categoria: 'verificacao_rotina', severidade: 1, estado: 'encerrado' },
  },
];

let cachedDemoDocs: DocumentRecordDto[] | null = null;

function buildSyntheticTitle(rec: RawSeedRecord): string {
  const typeLabel =
    rec.entityType === 'documento'
      ? 'Documento Técnico'
      : rec.entityType === 'processo'
        ? 'Processo Institucional'
        : rec.entityType === 'infraestrutura'
          ? 'Nota de Infraestrutura'
          : 'Registo de Evento';
  return `${typeLabel} — ${rec.sourceRef}`;
}

function buildSyntheticContent(rec: RawSeedRecord): string {
  const attrLines = Object.entries(rec.attributes ?? {})
    .map(([k, v]) => `- ${k}: ${String(v ?? '—')}`)
    .join('\n');
  const windowLine =
    rec.windowStart || rec.windowEnd
      ? `${rec.windowStart ?? '—'} até ${rec.windowEnd ?? '—'}`
      : 'Sem janela temporal definida';
  return [
    `[${SYNTHETIC_DATA_BADGE} — REGISTO SINTÉTICO NÃO SENSÍVEL]`,
    `Referência Legal: Decreto Presidencial n.º 114/19 (Ambiente de Demonstração Angola)`,
    '',
    `Chave de Registo: ${rec.recordKey}`,
    `Referência de Origem: ${rec.sourceRef}`,
    `Tipo de Entidade: ${rec.entityType}`,
    `Referência de Entidade: ${rec.entityRef}`,
    `Proveniência: ${rec.provenance}`,
    `Janela Temporal: ${windowLine}`,
    `Etiquetas: ${(rec.tags ?? []).join(', ') || 'nenhuma'}`,
    '',
    'Atributos Estruturados:',
    attrLines || '- (sem atributos adicionais)',
    '',
    'Nota de Auditoria:',
    'Este documento provém do conjunto determinístico fixtures/seed_angola_demo.json e destina-se exclusivamente a validação funcional sem dados pessoais (PII) nem informação classificada.',
  ].join('\n');
}

export function loadSyntheticDemoDocuments(): DocumentRecordDto[] {
  if (cachedDemoDocs) return cachedDemoDocs;
  let records: RawSeedRecord[] = FALLBACK_SEED_RECORDS;
  try {
    const seedPath = path.join(process.cwd(), 'fixtures', 'seed_angola_demo.json');
    if (fs.existsSync(seedPath)) {
      const parsed = JSON.parse(fs.readFileSync(seedPath, 'utf8')) as { records?: RawSeedRecord[] };
      if (Array.isArray(parsed.records) && parsed.records.length > 0) {
        records = parsed.records;
      }
    }
  } catch {
    records = FALLBACK_SEED_RECORDS;
  }

  cachedDemoDocs = records.map((rec, idx) => {
    const scope: 'documents' | 'events' = rec.entityType === 'evento' ? 'events' : 'documents';
    const updatedAt = rec.windowEnd ?? rec.windowStart ?? '2026-12-28T08:00:00Z';
    const id = `demo-doc-${rec.sourceRef.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${idx + 1}`;
    const tags = Array.isArray(rec.tags) ? rec.tags : [];
    return {
      id,
      title: buildSyntheticTitle(rec),
      scope,
      entityType: rec.entityType,
      entityRef: rec.entityRef,
      provenance: rec.provenance,
      sourceRef: rec.sourceRef,
      updatedAt,
      tags,
      excerpt: `${rec.provenance} · ${rec.entityRef} (${rec.entityType}) · [${tags.join(', ') || 'demo'}]`,
      content: buildSyntheticContent(rec),
      isSynthetic: true,
      sourceBadge: SYNTHETIC_DATA_BADGE,
      classification: 'PUBLICO',
    };
  });

  return cachedDemoDocs;
}

export function isEligibleForOperationalSearch(
  doc: Partial<DocumentRecordDto>,
  options?: { allowSyntheticSource?: boolean },
): boolean {
  const allowSynthetic = options?.allowSyntheticSource === true;
  if (doc.eligibleForOperationalSearch === false) {
    return false;
  }
  if (!allowSynthetic && doc.isSynthetic === true) {
    return false;
  }
  const origin =
    typeof doc.assetOrigin === 'string' ? doc.assetOrigin.trim().toUpperCase() : '';
  if (!allowSynthetic && origin === 'SYNTHETIC') {
    return false;
  }
  const storageStatus =
    typeof doc.storageStatus === 'string' ? doc.storageStatus.trim().toUpperCase() : '';
  if (storageStatus === 'FAILED') {
    return false;
  }
  const extractorMode =
    typeof doc.extractorMode === 'string' ? doc.extractorMode.trim().toUpperCase() : '';
  if (extractorMode === 'DEMO') {
    return false;
  }
  return true;
}

export function mapMetadataToDocument(rec: MetadataRecord): DocumentRecordDto {
  const scope: 'documents' | 'events' = rec.entityType === 'evento' ? 'events' : 'documents';
  const attrs = rec.attributes ?? {};
  const attrLines = Object.entries(attrs)
    .map(([k, v]) => `- ${k}: ${String(v ?? '—')}`)
    .join('\n');
  const assetOrigin =
    typeof attrs.assetOrigin === 'string' ? attrs.assetOrigin.trim().toUpperCase() : undefined;
  const storageStatus =
    typeof attrs.storageStatus === 'string' ? attrs.storageStatus.trim().toUpperCase() : undefined;
  const extractorMode =
    typeof attrs.extractorMode === 'string' ? attrs.extractorMode.trim().toUpperCase() : undefined;
  const explicitEligible =
    typeof attrs.eligibleForOperationalSearch === 'boolean'
      ? attrs.eligibleForOperationalSearch
      : undefined;
  const isSynthetic = assetOrigin === 'SYNTHETIC';
  return {
    id: rec.id,
    title: `${rec.recordKey} — ${rec.sourceRef}`,
    scope,
    entityType: rec.entityType,
    entityRef: rec.entityRef,
    provenance: rec.provenance,
    sourceRef: rec.sourceRef,
    updatedAt: rec.updatedAt,
    tags: rec.tags,
    excerpt: `${rec.provenance} · ${rec.entityRef} (${rec.entityType}) · v${rec.version}`,
    content: [
      `Chave de Registo: ${rec.recordKey} (v${rec.version})`,
      `Referência de Origem: ${rec.sourceRef}`,
      `Tipo de Entidade: ${rec.entityType}`,
      `Referência de Entidade: ${rec.entityRef}`,
      `Proveniência: ${rec.provenance}`,
      `Actualizado em: ${rec.updatedAt}`,
      `Etiquetas: ${rec.tags.join(', ') || 'nenhuma'}`,
      '',
      'Atributos:',
      attrLines || '- (sem atributos)',
    ].join('\n'),
    isSynthetic,
    sourceBadge: isSynthetic ? SYNTHETIC_DATA_BADGE : null,
    classification: 'PUBLICO',
    ...(assetOrigin ? { assetOrigin } : {}),
    ...(storageStatus ? { storageStatus } : {}),
    ...(extractorMode ? { extractorMode } : {}),
    ...(explicitEligible !== undefined ? { eligibleForOperationalSearch: explicitEligible } : {}),
  };
}

export function matchesDocumentQuery(doc: DocumentRecordDto, query: string, scope: string): boolean {
  if (scope === 'documents' && doc.scope !== 'documents') return false;
  if (scope === 'events' && doc.scope !== 'events') return false;
  const term = query.trim().toLowerCase();
  if (!term) return true;
  const haystack = [
    doc.title,
    doc.entityType,
    doc.entityRef,
    doc.provenance,
    doc.sourceRef,
    doc.excerpt,
    doc.tags.join(' '),
  ]
    .join(' ')
    .toLowerCase();
  return haystack.includes(term);
}

export function resolveDocumentsSource(
  metadataRecords: MetadataRecord[] | null,
  options?: { allowSyntheticFallback?: boolean },
): {
  available: boolean;
  docs: DocumentRecordDto[];
  isSynthetic: boolean;
  sourceConnected: boolean;
  sourceBadge: string | null;
  origin: DocumentOrigin;
  objectStorageStatus: string;
  errorCode?: string;
  error?: string;
} {
  if (metadataRecords !== null) {
    const eligibleDocs = metadataRecords
      .map(mapMetadataToDocument)
      .filter((doc) => isEligibleForOperationalSearch(doc, { allowSyntheticSource: false }));
    return {
      available: true,
      docs: eligibleDocs,
      isSynthetic: false,
      sourceConnected: true,
      sourceBadge: null,
      origin: DOCUMENT_ORIGIN_PERSISTED,
      objectStorageStatus: OBJECT_STORAGE_STATUS,
    };
  }
  if (options?.allowSyntheticFallback === true) {
    return {
      available: true,
      docs: loadSyntheticDemoDocuments(),
      isSynthetic: true,
      sourceConnected: false,
      sourceBadge: SYNTHETIC_DATA_BADGE,
      origin: DOCUMENT_ORIGIN_DEMO,
      objectStorageStatus: OBJECT_STORAGE_STATUS,
    };
  }
  return {
    available: false,
    docs: [],
    isSynthetic: false,
    sourceConnected: false,
    sourceBadge: null,
    origin: DOCUMENT_ORIGIN_UNAVAILABLE,
    objectStorageStatus: OBJECT_STORAGE_STATUS,
    errorCode: STORAGE_UNAVAILABLE_CODE,
    error: STORAGE_UNAVAILABLE_MESSAGE,
  };
}
