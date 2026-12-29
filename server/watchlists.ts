import crypto from 'node:crypto';
import type express from 'express';
import {
  AUDIT_LOG_FAILED_CODE,
  AuditLogFailedError,
  getClientIp,
  requirePermission,
  type AuthedRequest,
  type SecurityStore,
} from './core.js';
import {
  CORE_CONTRACT,
  type CoreRepository,
  type MetadataRecord,
} from './repositories.js';

export type WatchlistStatus = 'ACTIVO' | 'PAUSADO' | 'BLOQUEADO' | 'ERRO';
export type AlertStatus = 'PROCESSAMENTO' | 'ENTREGUE' | 'BLOQUEADO' | 'ERRO';
export type WatchlistSeverity = 'LOW' | 'MEDIUM' | 'HIGH';
export type WatchlistEntityType = '' | 'processo' | 'infraestrutura' | 'documento' | 'evento';
export type WatchlistScope = 'all' | 'documents' | 'events' | 'metadata';

export const WATCHLIST_DEFAULT_LIMIT = 25;
export const WATCHLIST_MAX_LIMIT = 100;
export const WATCHLIST_MIN_INTERVAL_SECONDS = 10;
export const WATCHLIST_MAX_INTERVAL_SECONDS = 3600;
export const WATCHLIST_DEFAULT_INTERVAL_SECONDS = 30;
export const MAX_WATCHLISTS = 200;
export const MAX_ALERTS = 1000;

export const CLEARANCE_PROVIDER_UNCONFIGURED = 'CLEARANCE_PROVIDER_UNCONFIGURED';
export const WATCHLIST_CLEARANCE_CEILING_LEVEL = 'PUBLICO' as const;
export const WATCHLIST_CLEARANCE_CEILING_RANK = 1 as const;

const ALLOWED_ENTITY_TYPES = new Set<string>(['', 'processo', 'infraestrutura', 'documento', 'evento']);
const ALLOWED_SCOPES = new Set<string>(['all', 'documents', 'events', 'metadata']);
const ALLOWED_SEVERITIES = new Set<string>(['LOW', 'MEDIUM', 'HIGH']);
const ALLOWED_WATCHLIST_STATUSES = new Set<string>(['ACTIVO', 'PAUSADO', 'BLOQUEADO', 'ERRO']);
const ALLOWED_ALERT_STATUSES = new Set<string>(['PROCESSAMENTO', 'ENTREGUE', 'BLOQUEADO', 'ERRO']);
const PII_DENIED_KEYS = new Set(CORE_CONTRACT.meta.piiDeniedKeys.map((k) => k.trim().toLowerCase()));

export interface WatchlistRecord {
  id: string;
  name: string;
  keywords: string[];
  entityType: WatchlistEntityType;
  scope: WatchlistScope;
  severity: WatchlistSeverity;
  intervalSeconds: number;
  status: WatchlistStatus;
  statusReason: string | null;
  version: number;
  clientRequestId: string | null;
  classificationRank: 1;
  classificationLevel: 'PUBLICO';
  isSynthetic: true;
  storageMode: 'in-memory-preview';
  matchCount: number;
  lastEvaluatedAt: string | null;
  createdBy: string;
  createdAt: string;
  updatedBy: string;
  updatedAt: string;
}

export interface WatchlistVersionEntry {
  version: number;
  changeType: 'created' | 'updated' | 'toggled';
  changedBy: string;
  changedAt: string;
  snapshot: WatchlistRecord;
}

export interface WatchlistAlertRecord {
  id: string;
  seq: number;
  dedupeKey: string;
  watchlistId: string;
  watchlistName: string;
  severity: WatchlistSeverity;
  status: AlertStatus;
  statusReason: string | null;
  sourceRecordId: string;
  sourceRecordKey: string;
  sourceRecordVersion: number;
  matchedTerms: string[];
  summary: string;
  classificationRank: 1;
  classificationLevel: 'PUBLICO';
  isSynthetic: true;
  storageMode: 'in-memory-preview';
  createdAt: string;
  deliveredAt: string | null;
  deliveryCount: number;
  acknowledgedAt: string | null;
  acknowledgedBy: string | null;
  ackNote: string | null;
}

export interface WatchlistCreateInput {
  name: string;
  keywords: string[];
  entityType: WatchlistEntityType;
  scope: WatchlistScope;
  severity: WatchlistSeverity;
  intervalSeconds: number;
  clientRequestId: string | null;
}

export interface WatchlistUpdateInput {
  name?: string;
  keywords?: string[];
  entityType?: WatchlistEntityType;
  scope?: WatchlistScope;
  severity?: WatchlistSeverity;
  intervalSeconds?: number;
}

export class WatchlistValidationError extends Error {
  public readonly code: string;
  constructor(message: string, code = 'WATCHLIST_VALIDATION_ERROR') {
    super(message);
    this.name = 'WatchlistValidationError';
    this.code = code;
  }
}

export class WatchlistClearanceError extends Error {
  public readonly code = CLEARANCE_PROVIDER_UNCONFIGURED;
  constructor(message = 'Classificação acima de PUBLICO bloqueada: provedor de credenciação ABAC não configurado.') {
    super(message);
    this.name = 'WatchlistClearanceError';
  }
}

export class WatchlistConflictError extends Error {
  public readonly code: string;
  constructor(message: string, code = 'WATCHLIST_CONFLICT') {
    super(message);
    this.name = 'WatchlistConflictError';
    this.code = code;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertNoPiiKeys(raw: Record<string, unknown>): void {
  for (const key of Object.keys(raw)) {
    if (PII_DENIED_KEYS.has(key.trim().toLowerCase())) {
      throw new WatchlistValidationError(
        `Chave de dados pessoais não permitida: ${key}.`,
        'WATCHLIST_PII_REJECTED',
      );
    }
  }
}

function assertPublicClearanceCeiling(raw: Record<string, unknown>): void {
  const rankCandidates = [raw.classificationRank, raw.classification_rank];
  for (const candidate of rankCandidates) {
    if (candidate === undefined || candidate === null) continue;
    if (typeof candidate !== 'number' || !Number.isInteger(candidate) || candidate < 1 || candidate > 4) {
      throw new WatchlistValidationError('classificationRank inválido (1..4).');
    }
    if (candidate > WATCHLIST_CLEARANCE_CEILING_RANK) {
      throw new WatchlistClearanceError();
    }
  }

  const levelCandidates = [raw.classificationLevel, raw.classification_level];
  for (const candidate of levelCandidates) {
    if (candidate === undefined || candidate === null) continue;
    if (typeof candidate !== 'string') {
      throw new WatchlistValidationError('classificationLevel inválido.');
    }
    const normalized = candidate.trim().toUpperCase();
    if (!['PUBLICO', 'RESERVADO', 'SECRETO', 'ULTRASSECRETO'].includes(normalized)) {
      throw new WatchlistValidationError('classificationLevel inválido.');
    }
    if (normalized !== WATCHLIST_CLEARANCE_CEILING_LEVEL) {
      throw new WatchlistClearanceError();
    }
  }
}

function normalizeKeywords(raw: unknown): string[] {
  const list = Array.isArray(raw)
    ? raw
    : typeof raw === 'string'
      ? raw.split(/[,\n;]+/)
      : null;
  if (!list) {
    throw new WatchlistValidationError('Indique pelo menos um termo de vigilância (keywords).');
  }
  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const entry of list) {
    if (typeof entry !== 'string') continue;
    const cleaned = entry.trim().slice(0, 80);
    if (cleaned.length < 2) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push(cleaned);
    if (normalized.length >= 20) break;
  }
  if (normalized.length === 0) {
    throw new WatchlistValidationError('Indique pelo menos um termo válido (mínimo 2 caracteres).');
  }
  return normalized;
}

function parseIntervalSeconds(raw: unknown, fallback: number): number {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const num = Number(raw);
  if (
    !Number.isInteger(num) ||
    num < WATCHLIST_MIN_INTERVAL_SECONDS ||
    num > WATCHLIST_MAX_INTERVAL_SECONDS
  ) {
    throw new WatchlistValidationError(
      `intervalSeconds deve ser inteiro entre ${WATCHLIST_MIN_INTERVAL_SECONDS} e ${WATCHLIST_MAX_INTERVAL_SECONDS}.`,
    );
  }
  return num;
}

export function validateWatchlistCreateInput(raw: unknown): WatchlistCreateInput {
  if (!isPlainObject(raw)) {
    throw new WatchlistValidationError('Corpo do pedido inválido.');
  }
  assertNoPiiKeys(raw);
  assertPublicClearanceCeiling(raw);
  if (raw.status !== undefined) {
    throw new WatchlistValidationError('Não é permitido definir status manualmente na criação.');
  }

  const name = typeof raw.name === 'string' ? raw.name.trim().slice(0, 80) : '';
  if (name.length < 3) {
    throw new WatchlistValidationError('O nome da watchlist deve ter pelo menos 3 caracteres.');
  }

  const keywords = normalizeKeywords(raw.keywords ?? raw.query);

  const rawEntityType = typeof raw.entityType === 'string' ? raw.entityType.trim().toLowerCase() : '';
  if (!ALLOWED_ENTITY_TYPES.has(rawEntityType)) {
    throw new WatchlistValidationError('Tipo de entidade inválido.');
  }

  const rawScope = typeof raw.scope === 'string' ? raw.scope.trim().toLowerCase() : 'all';
  if (!ALLOWED_SCOPES.has(rawScope)) {
    throw new WatchlistValidationError('Âmbito inválido.');
  }

  const rawSeverity = typeof raw.severity === 'string' ? raw.severity.trim().toUpperCase() : 'MEDIUM';
  if (!ALLOWED_SEVERITIES.has(rawSeverity)) {
    throw new WatchlistValidationError('Severidade inválida (LOW, MEDIUM ou HIGH).');
  }

  const intervalSeconds = parseIntervalSeconds(raw.intervalSeconds, WATCHLIST_DEFAULT_INTERVAL_SECONDS);

  let clientRequestId: string | null = null;
  if (raw.clientRequestId !== undefined && raw.clientRequestId !== null && raw.clientRequestId !== '') {
    if (typeof raw.clientRequestId !== 'string') {
      throw new WatchlistValidationError('clientRequestId inválido.');
    }
    const cleaned = raw.clientRequestId.trim().slice(0, 96);
    if (cleaned.length < 4 || !/^[A-Za-z0-9._:-]+$/.test(cleaned)) {
      throw new WatchlistValidationError('clientRequestId fora do formato permitido.');
    }
    clientRequestId = cleaned;
  }

  return {
    name,
    keywords,
    entityType: rawEntityType as WatchlistEntityType,
    scope: rawScope as WatchlistScope,
    severity: rawSeverity as WatchlistSeverity,
    intervalSeconds,
    clientRequestId,
  };
}

export function validateWatchlistUpdateInput(raw: unknown): WatchlistUpdateInput {
  if (!isPlainObject(raw)) {
    throw new WatchlistValidationError('Corpo do pedido inválido.');
  }
  assertNoPiiKeys(raw);
  assertPublicClearanceCeiling(raw);
  if (raw.status !== undefined) {
    throw new WatchlistValidationError('Use /toggle para alterar o estado ACTIVO/PAUSADO.');
  }

  const patch: WatchlistUpdateInput = {};

  if (raw.name !== undefined) {
    if (typeof raw.name !== 'string' || raw.name.trim().length < 3) {
      throw new WatchlistValidationError('O nome da watchlist deve ter pelo menos 3 caracteres.');
    }
    patch.name = raw.name.trim().slice(0, 80);
  }

  if (raw.keywords !== undefined || raw.query !== undefined) {
    patch.keywords = normalizeKeywords(raw.keywords ?? raw.query);
  }

  if (raw.entityType !== undefined) {
    if (typeof raw.entityType !== 'string' || !ALLOWED_ENTITY_TYPES.has(raw.entityType.trim().toLowerCase())) {
      throw new WatchlistValidationError('Tipo de entidade inválido.');
    }
    patch.entityType = raw.entityType.trim().toLowerCase() as WatchlistEntityType;
  }

  if (raw.scope !== undefined) {
    if (typeof raw.scope !== 'string' || !ALLOWED_SCOPES.has(raw.scope.trim().toLowerCase())) {
      throw new WatchlistValidationError('Âmbito inválido.');
    }
    patch.scope = raw.scope.trim().toLowerCase() as WatchlistScope;
  }

  if (raw.severity !== undefined) {
    if (typeof raw.severity !== 'string' || !ALLOWED_SEVERITIES.has(raw.severity.trim().toUpperCase())) {
      throw new WatchlistValidationError('Severidade inválida (LOW, MEDIUM ou HIGH).');
    }
    patch.severity = raw.severity.trim().toUpperCase() as WatchlistSeverity;
  }

  if (raw.intervalSeconds !== undefined) {
    patch.intervalSeconds = parseIntervalSeconds(raw.intervalSeconds, WATCHLIST_DEFAULT_INTERVAL_SECONDS);
  }

  if (Object.keys(patch).length === 0) {
    throw new WatchlistValidationError('Nenhum campo válido fornecido para actualização.');
  }

  return patch;
}

export function computeAlertDedupeKey(
  watchlistId: string,
  sourceRecordId: string,
  sourceRecordVersion: number,
): string {
  return crypto
    .createHash('sha256')
    .update(`${watchlistId}|${sourceRecordId}|${sourceRecordVersion}`)
    .digest('hex')
    .slice(0, 32);
}

function recordMatchesWatchlist(record: MetadataRecord, watchlist: WatchlistRecord): string[] {
  if (record.archived) return [];
  const recType = record.entityType.toLowerCase();
  if (watchlist.scope === 'documents' && recType !== 'documento') {
    return [];
  }
  if (watchlist.scope === 'events' && recType !== 'evento') {
    return [];
  }
  if (watchlist.entityType && recType !== watchlist.entityType) {
    return [];
  }
  const haystack = [
    record.recordKey,
    record.entityType,
    record.entityRef,
    record.provenance,
    record.sourceRef,
    ...record.tags,
    ...Object.values(record.attributes).map((v) => (v === null ? '' : String(v))),
  ]
    .join(' ')
    .toLowerCase();

  return watchlist.keywords.filter((kw) => haystack.includes(kw.toLowerCase()));
}

function cloneWatchlist(item: WatchlistRecord): WatchlistRecord {
  return { ...item, keywords: [...item.keywords] };
}

function cloneAlert(item: WatchlistAlertRecord): WatchlistAlertRecord {
  return { ...item, matchedTerms: [...item.matchedTerms] };
}

export class WatchlistStore {
  private readonly watchlists = new Map<string, WatchlistRecord>();
  private readonly versionHistory = new Map<string, WatchlistVersionEntry[]>();
  private readonly clientRequestIndex = new Map<string, string>();
  private readonly alerts: WatchlistAlertRecord[] = [];
  private readonly alertsById = new Map<string, WatchlistAlertRecord>();
  private readonly dedupeIndex = new Map<string, WatchlistAlertRecord>();
  private seqCounter = 0;

  private appendHistory(
    record: WatchlistRecord,
    changeType: WatchlistVersionEntry['changeType'],
    changedBy: string,
    changedAt: string,
  ): void {
    const entries = this.versionHistory.get(record.id) ?? [];
    entries.push({
      version: record.version,
      changeType,
      changedBy,
      changedAt,
      snapshot: cloneWatchlist(record),
    });
    this.versionHistory.set(record.id, entries);
  }

  public getVersionHistory(id: string): WatchlistVersionEntry[] {
    const entries = this.versionHistory.get(id) ?? [];
    return entries.map((e) => ({ ...e, snapshot: cloneWatchlist(e.snapshot) }));
  }

  public list(options?: {
    status?: WatchlistStatus;
    q?: string;
    limit?: number;
    offset?: number;
  }): { items: WatchlistRecord[]; total: number; limit: number; offset: number } {
    const limit = Math.min(Math.max(options?.limit ?? WATCHLIST_DEFAULT_LIMIT, 1), WATCHLIST_MAX_LIMIT);
    const offset = Math.max(options?.offset ?? 0, 0);
    const query = (options?.q ?? '').trim().toLowerCase();

    const filtered = Array.from(this.watchlists.values())
      .filter((wl) => {
        if (options?.status && wl.status !== options.status) return false;
        if (!query) return true;
        return (
          wl.name.toLowerCase().includes(query) ||
          wl.entityType.toLowerCase().includes(query) ||
          wl.keywords.some((kw) => kw.toLowerCase().includes(query))
        );
      })
      .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt) || a.id.localeCompare(b.id));

    return {
      items: filtered.slice(offset, offset + limit).map(cloneWatchlist),
      total: filtered.length,
      limit,
      offset,
    };
  }

  public get(id: string): WatchlistRecord | null {
    const found = this.watchlists.get(id);
    return found ? cloneWatchlist(found) : null;
  }

  public create(
    input: WatchlistCreateInput,
    actor: string,
    nowIso: string,
  ): { record: WatchlistRecord; deduplicated: boolean } {
    if (input.clientRequestId) {
      const existingId = this.clientRequestIndex.get(`${actor}:${input.clientRequestId}`);
      if (existingId) {
        const existing = this.watchlists.get(existingId);
        if (existing) {
          return { record: cloneWatchlist(existing), deduplicated: true };
        }
      }
    }

    if (this.watchlists.size >= MAX_WATCHLISTS) {
      throw new WatchlistConflictError(
        `Limite máximo de ${MAX_WATCHLISTS} watchlists atingido neste ambiente.`,
        'WATCHLIST_LIMIT_REACHED',
      );
    }

    const record: WatchlistRecord = {
      id: `wl-${crypto.randomUUID()}`,
      name: input.name,
      keywords: [...input.keywords],
      entityType: input.entityType,
      scope: input.scope,
      severity: input.severity,
      intervalSeconds: input.intervalSeconds,
      status: 'ACTIVO',
      statusReason: null,
      version: 1,
      clientRequestId: input.clientRequestId,
      classificationRank: WATCHLIST_CLEARANCE_CEILING_RANK,
      classificationLevel: WATCHLIST_CLEARANCE_CEILING_LEVEL,
      isSynthetic: true,
      storageMode: 'in-memory-preview',
      matchCount: 0,
      lastEvaluatedAt: null,
      createdBy: actor,
      createdAt: nowIso,
      updatedBy: actor,
      updatedAt: nowIso,
    };

    this.watchlists.set(record.id, record);
    this.appendHistory(record, 'created', actor, nowIso);
    if (input.clientRequestId) {
      this.clientRequestIndex.set(`${actor}:${input.clientRequestId}`, record.id);
    }
    return { record: cloneWatchlist(record), deduplicated: false };
  }

  public update(
    id: string,
    patch: WatchlistUpdateInput,
    actor: string,
    nowIso: string,
  ): WatchlistRecord | null {
    const existing = this.watchlists.get(id);
    if (!existing) return null;

    if (patch.name !== undefined) existing.name = patch.name;
    if (patch.keywords !== undefined) existing.keywords = [...patch.keywords];
    if (patch.entityType !== undefined) existing.entityType = patch.entityType;
    if (patch.scope !== undefined) existing.scope = patch.scope;
    if (patch.severity !== undefined) existing.severity = patch.severity;
    if (patch.intervalSeconds !== undefined) existing.intervalSeconds = patch.intervalSeconds;
    if (existing.status === 'ERRO') {
      existing.status = 'PAUSADO';
      existing.statusReason = 'Configuração revista; aguarda activação.';
    }
    existing.version += 1;
    existing.updatedBy = actor;
    existing.updatedAt = nowIso;
    this.appendHistory(existing, 'updated', actor, nowIso);

    return cloneWatchlist(existing);
  }

  public setActive(
    id: string,
    active: boolean | undefined,
    actor: string,
    nowIso: string,
  ): WatchlistRecord | null {
    const existing = this.watchlists.get(id);
    if (!existing) return null;

    if (existing.status === 'BLOQUEADO') {
      throw new WatchlistConflictError(
        'Watchlist bloqueada por política; não pode ser alternada.',
        'WATCHLIST_BLOCKED',
      );
    }

    const nextStatus: WatchlistStatus =
      active === undefined
        ? existing.status === 'ACTIVO'
          ? 'PAUSADO'
          : 'ACTIVO'
        : active
          ? 'ACTIVO'
          : 'PAUSADO';

    existing.status = nextStatus;
    existing.statusReason = nextStatus === 'PAUSADO' ? 'Pausada pelo operador.' : null;
    existing.version += 1;
    existing.updatedBy = actor;
    existing.updatedAt = nowIso;
    this.appendHistory(existing, 'toggled', actor, nowIso);

    return cloneWatchlist(existing);
  }

  public evaluate(
    id: string,
    records: MetadataRecord[],
    nowIso: string,
  ): {
    watchlist: WatchlistRecord;
    createdAlerts: WatchlistAlertRecord[];
    deduplicatedCount: number;
    evaluatedRecords: number;
  } | null {
    const existing = this.watchlists.get(id);
    if (!existing) return null;

    if (existing.status !== 'ACTIVO') {
      throw new WatchlistConflictError(
        `A avaliação requer watchlist no estado ACTIVO (actual: ${existing.status}).`,
        'WATCHLIST_NOT_ACTIVE',
      );
    }

    const createdAlerts: WatchlistAlertRecord[] = [];
    let deduplicatedCount = 0;

    for (const rec of records) {
      const matchedTerms = recordMatchesWatchlist(rec, existing);
      if (matchedTerms.length === 0) continue;

      const dedupeKey = computeAlertDedupeKey(existing.id, rec.id, rec.version);
      if (this.dedupeIndex.has(dedupeKey)) {
        deduplicatedCount += 1;
        continue;
      }

      this.seqCounter += 1;
      const alert: WatchlistAlertRecord = {
        id: `al-${crypto.randomUUID()}`,
        seq: this.seqCounter,
        dedupeKey,
        watchlistId: existing.id,
        watchlistName: existing.name,
        severity: existing.severity,
        status: 'PROCESSAMENTO',
        statusReason: null,
        sourceRecordId: rec.id,
        sourceRecordKey: rec.recordKey,
        sourceRecordVersion: rec.version,
        matchedTerms,
        summary: `Correspondência em ${rec.recordKey} (${rec.entityType}:${rec.entityRef}) — termos: ${matchedTerms.join(', ')}.`,
        classificationRank: WATCHLIST_CLEARANCE_CEILING_RANK,
        classificationLevel: WATCHLIST_CLEARANCE_CEILING_LEVEL,
        isSynthetic: true,
        storageMode: 'in-memory-preview',
        createdAt: nowIso,
        deliveredAt: null,
        deliveryCount: 0,
        acknowledgedAt: null,
        acknowledgedBy: null,
        ackNote: null,
      };

      this.alerts.push(alert);
      this.alertsById.set(alert.id, alert);
      this.dedupeIndex.set(dedupeKey, alert);
      createdAlerts.push(cloneAlert(alert));
      existing.matchCount += 1;

      if (this.alerts.length > MAX_ALERTS) {
        const evicted = this.alerts.shift();
        if (evicted) {
          this.alertsById.delete(evicted.id);
          this.dedupeIndex.delete(evicted.dedupeKey);
        }
      }
    }

    existing.lastEvaluatedAt = nowIso;
    existing.updatedAt = nowIso;

    return {
      watchlist: cloneWatchlist(existing),
      createdAlerts,
      deduplicatedCount,
      evaluatedRecords: records.length,
    };
  }

  public pollAlerts(options: {
    since: number;
    limit: number;
    status?: AlertStatus;
    watchlistId?: string;
    markDelivered: boolean;
    nowIso: string;
  }): {
    items: WatchlistAlertRecord[];
    nextCursor: number;
    highWaterSeq: number;
    hasMore: boolean;
    total: number;
  } {
    const filtered = this.alerts.filter((alert) => {
      if (alert.seq <= options.since) return false;
      if (options.status && alert.status !== options.status) return false;
      if (options.watchlistId && alert.watchlistId !== options.watchlistId) return false;
      return true;
    });

    const page = filtered.slice(0, options.limit);
    const hasMore = filtered.length > page.length;
    const nextCursor = page.length > 0 ? page[page.length - 1].seq : options.since;

    if (options.markDelivered) {
      for (const alert of page) {
        if (alert.status === 'PROCESSAMENTO') {
          alert.status = 'ENTREGUE';
          alert.deliveredAt = options.nowIso;
        }
        if (alert.status === 'ENTREGUE') {
          alert.deliveryCount += 1;
        }
      }
    }

    return {
      items: page.map(cloneAlert),
      nextCursor,
      highWaterSeq: this.seqCounter,
      hasMore,
      total: filtered.length,
    };
  }

  public listAlertsForWatchlist(watchlistId: string, limit = 20): WatchlistAlertRecord[] {
    return this.alerts
      .filter((a) => a.watchlistId === watchlistId)
      .slice(-Math.min(Math.max(limit, 1), 100))
      .reverse()
      .map(cloneAlert);
  }

  public acknowledgeAlert(
    alertId: string,
    actor: string,
    note: string | null,
    nowIso: string,
  ): { alert: WatchlistAlertRecord; alreadyAcknowledged: boolean } | null {
    const alert = this.alertsById.get(alertId);
    if (!alert) return null;

    if (alert.acknowledgedAt) {
      return { alert: cloneAlert(alert), alreadyAcknowledged: true };
    }

    if (alert.status === 'BLOQUEADO') {
      throw new WatchlistConflictError(
        'Alerta bloqueado por política; não pode ser reconhecido.',
        'WATCHLIST_ALERT_BLOCKED',
      );
    }

    alert.acknowledgedAt = nowIso;
    alert.acknowledgedBy = actor;
    alert.ackNote = note;
    if (alert.status === 'PROCESSAMENTO') {
      alert.status = 'ENTREGUE';
      alert.deliveredAt = nowIso;
    }

    return { alert: cloneAlert(alert), alreadyAcknowledged: false };
  }
}

export interface WatchlistRouteDeps {
  store: SecurityStore;
  repo: CoreRepository | null;
  watchlistStore?: WatchlistStore;
  now?: () => string;
}

export function registerWatchlistRoutes(
  app: express.Express,
  deps: WatchlistRouteDeps,
): WatchlistStore {
  const { store, repo } = deps;
  const watchlistStore = deps.watchlistStore ?? new WatchlistStore();
  const now = deps.now ?? (() => new Date().toISOString());

  const envelope = <T>(data: T, meta?: Record<string, unknown>) => ({
    contractVersion: CORE_CONTRACT.meta.contractVersion,
    requestId: crypto.randomUUID(),
    data,
    ...(meta ? { meta } : {}),
  });

  const requireRepo = (
    _req: express.Request,
    res: express.Response,
    next: express.NextFunction,
  ) => {
    if (!repo) {
      res.status(503).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        error: 'Persistência não configurada neste ambiente para watchlists.',
        code: 'PERSISTENCE_NOT_CONFIGURED',
        status: 'BLOQUEADO',
        requestId: crypto.randomUUID(),
      });
      return;
    }
    next();
  };

  const baseMeta = () => ({
    storageMode: 'in-memory-preview' as const,
    isSynthetic: true as const,
    clearanceCeiling: WATCHLIST_CLEARANCE_CEILING_LEVEL,
    clearanceLockedReason: CLEARANCE_PROVIDER_UNCONFIGURED,
    deliveryMode: 'cursor-polling' as const,
    serverTime: now(),
  });

  const handleAuditError = (err: unknown, res: express.Response): boolean => {
    if (err instanceof AuditLogFailedError) {
      res.status(503).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        code: AUDIT_LOG_FAILED_CODE,
        error: err.message,
        requestId: crypto.randomUUID(),
      });
      return true;
    }
    return false;
  };

  const recordRejectionAudit = (actor: string, ip: string, detail: string, res: express.Response): boolean => {
    try {
      store.recordAuditFailClosed({
        event: 'WATCHLIST_REJECTED',
        actor,
        outcome: 'DENIED',
        ip,
        detail,
      });
      return true;
    } catch (auditErr) {
      return !handleAuditError(auditErr, res);
    }
  };

  // 1. List watchlists
  app.get(
    '/api/preview/watchlists',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const rawStatus = typeof req.query.status === 'string' ? req.query.status.trim().toUpperCase() : '';
      if (rawStatus && !ALLOWED_WATCHLIST_STATUSES.has(rawStatus)) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_WATCHLIST_STATUS',
          error: 'Filtro de estado de watchlist inválido.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const rawLimitParam = req.query.limit;
      const rawOffsetParam = req.query.offset;
      if (
        (rawLimitParam !== undefined && (typeof rawLimitParam !== 'string' || rawLimitParam.trim() === '')) ||
        (rawOffsetParam !== undefined && (typeof rawOffsetParam !== 'string' || rawOffsetParam.trim() === ''))
      ) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_PAGINATION',
          error: 'Parâmetros de paginação inválidos.',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      const rawLimit = rawLimitParam !== undefined ? Number(rawLimitParam) : WATCHLIST_DEFAULT_LIMIT;
      const rawOffset = rawOffsetParam !== undefined ? Number(rawOffsetParam) : 0;
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > WATCHLIST_MAX_LIMIT) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_PAGINATION',
          error: `Parâmetro limit inválido (1..${WATCHLIST_MAX_LIMIT}).`,
          requestId: crypto.randomUUID(),
        });
        return;
      }
      if (!Number.isInteger(rawOffset) || rawOffset < 0) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_PAGINATION',
          error: 'Parâmetro offset inválido (>= 0).',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const result = watchlistStore.list({
        status: rawStatus ? (rawStatus as WatchlistStatus) : undefined,
        q: typeof req.query.q === 'string' ? req.query.q : undefined,
        limit: rawLimit,
        offset: rawOffset,
      });

      res.json(
        envelope(result.items, {
          ...baseMeta(),
          total: result.total,
          limit: result.limit,
          offset: result.offset,
        }),
      );
    },
  );

  // 2. Cursor-based alert feed (polling delivery with deduplication + live permission check)
  // NOTE: Registered BEFORE /api/preview/watchlists/:id so "alerts" is not captured as :id.
  app.get(
    '/api/preview/watchlists/alerts',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const rawSinceParam = req.query.since;
      const rawLimitParam = req.query.limit;
      if (
        (rawSinceParam !== undefined && (typeof rawSinceParam !== 'string' || rawSinceParam.trim() === '')) ||
        (rawLimitParam !== undefined && (typeof rawLimitParam !== 'string' || rawLimitParam.trim() === ''))
      ) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_CURSOR',
          error: 'Parâmetros de cursor ou limite inválidos.',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      const rawSince = rawSinceParam !== undefined ? Number(rawSinceParam) : 0;
      const rawLimit = rawLimitParam !== undefined ? Number(rawLimitParam) : WATCHLIST_DEFAULT_LIMIT;
      if (!Number.isInteger(rawSince) || rawSince < 0) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_CURSOR',
          error: 'Cursor since inválido (inteiro >= 0).',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      if (!Number.isInteger(rawLimit) || rawLimit < 1 || rawLimit > WATCHLIST_MAX_LIMIT) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_PAGINATION',
          error: `Parâmetro limit inválido (1..${WATCHLIST_MAX_LIMIT}).`,
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const rawStatus = typeof req.query.status === 'string' ? req.query.status.trim().toUpperCase() : '';
      if (rawStatus && !ALLOWED_ALERT_STATUSES.has(rawStatus)) {
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'INVALID_ALERT_STATUS',
          error: 'Filtro de estado de alerta inválido.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      const watchlistId =
        typeof req.query.watchlistId === 'string' && req.query.watchlistId.trim()
          ? req.query.watchlistId.trim()
          : undefined;

      const serverTime = now();
      const feed = watchlistStore.pollAlerts({
        since: rawSince,
        limit: rawLimit,
        status: rawStatus ? (rawStatus as AlertStatus) : undefined,
        watchlistId,
        markDelivered: true,
        nowIso: serverTime,
      });

      if (feed.items.length > 0) {
        try {
          store.recordAuditFailClosed({
            event: 'WATCHLIST_ALERTS_DELIVERED',
            actor: req.sinseSession!.identifier,
            outcome: 'ALLOWED',
            ip: getClientIp(req),
            detail: `Alertas entregues via polling (count=${feed.items.length}, since=${rawSince}, nextCursor=${feed.nextCursor}).`,
          });
        } catch (auditErr) {
          if (handleAuditError(auditErr, res)) return;
          throw auditErr;
        }
      }

      res.json(
        envelope(feed.items, {
          ...baseMeta(),
          nextCursor: feed.nextCursor,
          highWaterSeq: feed.highWaterSeq,
          hasMore: feed.hasMore,
          total: feed.total,
          serverTime,
        }),
      );
    },
  );

  // 3. Acknowledge alert (idempotent)
  app.post(
    '/api/preview/watchlists/alerts/:alertId/ack',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const alertId = String(req.params.alertId ?? '').trim();
      const rawBody = req.body === undefined || req.body === null ? {} : req.body;
      if (!isPlainObject(rawBody)) {
        if (!recordRejectionAudit(actor, ip, 'ACK rejeitado: corpo inválido.', res)) return;
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'WATCHLIST_VALIDATION_ERROR',
          error: 'Corpo do pedido inválido.',
          requestId: crypto.randomUUID(),
        });
        return;
      }

      try {
        assertNoPiiKeys(rawBody);
        if (rawBody.note !== undefined && rawBody.note !== null && typeof rawBody.note !== 'string') {
          throw new WatchlistValidationError('Campo note inválido (deve ser texto).');
        }
        const note =
          typeof rawBody.note === 'string' && rawBody.note.trim()
            ? rawBody.note.trim().slice(0, 240)
            : null;

        const result = watchlistStore.acknowledgeAlert(alertId, actor, note, now());
        if (!result) {
          res.status(404).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: 'WATCHLIST_ALERT_NOT_FOUND',
            error: 'Alerta não encontrado.',
            requestId: crypto.randomUUID(),
          });
          return;
        }

        if (!result.alreadyAcknowledged) {
          store.recordAuditFailClosed({
            event: 'WATCHLIST_ALERT_ACKED',
            actor,
            outcome: 'ALLOWED',
            ip,
            detail: `Alerta reconhecido (${result.alert.id}, seq=${result.alert.seq}, watchlist=${result.alert.watchlistId}).`,
          });
        }

        res.json(
          envelope(result.alert, {
            ...baseMeta(),
            alreadyAcknowledged: result.alreadyAcknowledged,
          }),
        );
      } catch (err) {
        if (handleAuditError(err, res)) return;
        if (err instanceof WatchlistValidationError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(400).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        if (err instanceof WatchlistConflictError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(409).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  // 4. Get single watchlist detail + recent alerts + append-only version history
  app.get(
    '/api/preview/watchlists/:id',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const record = watchlistStore.get(String(req.params.id ?? '').trim());
      if (!record) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          code: 'WATCHLIST_NOT_FOUND',
          error: 'Watchlist não encontrada.',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      const alerts = watchlistStore.listAlertsForWatchlist(record.id, 20);
      const versionHistory = watchlistStore.getVersionHistory(record.id);
      res.json(
        envelope(
          { ...record, recentAlerts: alerts, versionHistory },
          baseMeta(),
        ),
      );
    },
  );

  // 5. Create watchlist (idempotent with clientRequestId)
  app.post(
    '/api/preview/watchlists',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      try {
        const input = validateWatchlistCreateInput(req.body);
        const created = watchlistStore.create(input, actor, now());
        if (!created.deduplicated) {
          store.recordAuditFailClosed({
            event: 'WATCHLIST_CREATED',
            actor,
            outcome: 'ALLOWED',
            ip,
            detail: `Watchlist criada (${created.record.id}, severidade=${created.record.severity}, termos=${created.record.keywords.length}).`,
          });
        }
        res.status(created.deduplicated ? 200 : 201).json(
          envelope(created.record, {
            ...baseMeta(),
            deduplicated: created.deduplicated,
          }),
        );
      } catch (err) {
        if (handleAuditError(err, res)) return;
        if (err instanceof WatchlistClearanceError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(403).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            clearanceCeiling: WATCHLIST_CLEARANCE_CEILING_LEVEL,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        if (err instanceof WatchlistValidationError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(400).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        if (err instanceof WatchlistConflictError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(409).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  // 6. Update watchlist
  app.patch(
    '/api/preview/watchlists/:id',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const id = String(req.params.id ?? '').trim();
      try {
        const patch = validateWatchlistUpdateInput(req.body);
        const updated = watchlistStore.update(id, patch, actor, now());
        if (!updated) {
          res.status(404).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: 'WATCHLIST_NOT_FOUND',
            error: 'Watchlist não encontrada.',
            requestId: crypto.randomUUID(),
          });
          return;
        }
        store.recordAuditFailClosed({
          event: 'WATCHLIST_UPDATED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Watchlist actualizada (${updated.id} v${updated.version}).`,
        });
        res.json(envelope(updated, baseMeta()));
      } catch (err) {
        if (handleAuditError(err, res)) return;
        if (err instanceof WatchlistClearanceError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(403).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            clearanceCeiling: WATCHLIST_CLEARANCE_CEILING_LEVEL,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        if (err instanceof WatchlistValidationError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(400).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  // 7. Activate / pause watchlist
  app.post(
    '/api/preview/watchlists/:id/toggle',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const id = String(req.params.id ?? '').trim();
      const rawBody = req.body === undefined || req.body === null ? {} : req.body;
      const active =
        isPlainObject(rawBody) && typeof rawBody.active === 'boolean' ? rawBody.active : undefined;

      try {
        const toggled = watchlistStore.setActive(id, active, actor, now());
        if (!toggled) {
          res.status(404).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: 'WATCHLIST_NOT_FOUND',
            error: 'Watchlist não encontrada.',
            requestId: crypto.randomUUID(),
          });
          return;
        }
        store.recordAuditFailClosed({
          event: 'WATCHLIST_TOGGLED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Watchlist ${toggled.id} -> ${toggled.status} (v${toggled.version}).`,
        });
        res.json(envelope(toggled, baseMeta()));
      } catch (err) {
        if (handleAuditError(err, res)) return;
        if (err instanceof WatchlistConflictError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(409).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  // 8. Evaluate watchlist deterministically against active metadata records (deduped)
  app.post(
    '/api/preview/watchlists/:id/evaluate',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const id = String(req.params.id ?? '').trim();

      try {
        const records = repo!.listMetadata(null, false);
        const result = watchlistStore.evaluate(id, records, now());
        if (!result) {
          res.status(404).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: 'WATCHLIST_NOT_FOUND',
            error: 'Watchlist não encontrada.',
            requestId: crypto.randomUUID(),
          });
          return;
        }
        store.recordAuditFailClosed({
          event: 'WATCHLIST_EVALUATED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Watchlist ${id} avaliada: ${result.createdAlerts.length} novos, ${result.deduplicatedCount} deduplicados, ${result.evaluatedRecords} registos.`,
        });
        res.json(envelope(result, baseMeta()));
      } catch (err) {
        if (handleAuditError(err, res)) return;
        if (err instanceof WatchlistConflictError) {
          if (!recordRejectionAudit(actor, ip, err.message, res)) return;
          res.status(409).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            code: err.code,
            error: err.message,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  return watchlistStore;
}
