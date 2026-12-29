import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';

export type Permission =
  | 'shell:access'
  | 'search:execute'
  | 'documents:read'
  | 'media:ingest'
  | 'audit:read'
  | 'audit:read:global'
  | 'access:read'
  | 'system:read'
  | 'metadata:read'
  | 'metadata:write'
  | 'crosslink:execute'
  | 'jobs:read'
  | 'jobs:cancel';

export const CANONICAL_PERMISSIONS: ReadonlySet<Permission> = new Set<Permission>([
  'shell:access',
  'search:execute',
  'documents:read',
  'media:ingest',
  'audit:read',
  'audit:read:global',
  'access:read',
  'system:read',
  'metadata:read',
  'metadata:write',
  'crosslink:execute',
  'jobs:read',
  'jobs:cancel',
]);

export type AuditScope = 'operational' | 'admin';

export const AUDIT_GLOBAL_PERMISSION: Permission = 'audit:read:global';

export const AUDIT_ACTOR_OVERRIDE_PARAMS = [
  'actor',
  'actor_id',
  'actorId',
  'user',
  'user_id',
  'userId',
  'identifier',
] as const;

export const AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER = new Set(
  AUDIT_ACTOR_OVERRIDE_PARAMS.map((k) => k.toLowerCase()),
);

const SENSITIVE_AUDIT_KEY_RE =
  /^(?:password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)$/i;

const AUDIT_TEXT_QUOTED_KV_RE =
  /(["'])(password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)\1(\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&"'\}\]]+)/gi;

const AUDIT_TEXT_PLAIN_KV_RE =
  /\b(password|passwd|senha|secret|secret_ref|token|access[_-]?token|refresh[_-]?token|authorization|cookie|set-cookie|api[_-]?key|credential|sinse_session)(\s*[:=]\s*)((?:Bearer|Basic)\s+[A-Za-z0-9._\-~+/=]+|[^\s,;&"'\}\]]+)/gi;

const AUDIT_AUTH_SCHEME_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._\-~+/=]+/gi;
const AUDIT_TOKEN_PREFIX_RE =
  /\b(sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_\-]{8,})\b/g;

function sanitizeAuditText(raw: string): string {
  return raw
    .replace(AUDIT_TEXT_QUOTED_KV_RE, (_m, q: string, k: string, sep: string) => `${q}${k}${q}${sep}"[REDACTED]"`)
    .replace(AUDIT_TEXT_PLAIN_KV_RE, '$1$2[REDACTED]')
    .replace(AUDIT_AUTH_SCHEME_RE, '$1 [REDACTED]')
    .replace(AUDIT_TOKEN_PREFIX_RE, '[REDACTED]');
}

function redactJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactJsonValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_AUDIT_KEY_RE.test(key)) {
        out[key] = '[REDACTED]';
      } else {
        out[key] = redactJsonValue(entry);
      }
    }
    return out;
  }
  if (typeof value === 'string') {
    return sanitizeAuditText(value);
  }
  return value;
}

export function sanitizeAuditDetail(detail: string): string {
  if (typeof detail !== 'string') return '';
  const trimmed = detail.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return JSON.stringify(redactJsonValue(parsed));
    } catch {
      // Fall through to text sanitizer for malformed JSON fragments
    }
  }
  return sanitizeAuditText(detail);
}

export type RoleId = 'administrator' | 'analyst' | 'auditor';

export interface RoleDefinition {
  id: RoleId;
  label: string;
  permissions: Permission[];
}

export interface UserRecord {
  id: string;
  identifier: string;
  role: RoleId;
  passwordHash: string;
  passwordSalt: string;
  createdAt: string;
  active: boolean;
}

export interface SessionRecord {
  id: string;
  tokenHash: string;
  userId: string;
  identifier: string;
  role: RoleId;
  permissionVersion: number;
  createdAt: string;
  expiresAt: string;
  ip: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  event:
    | 'AUTH_BOOTSTRAP_COMPLETED'
    | 'AUTH_BOOTSTRAP_REJECTED'
    | 'AUTH_IDENTIFY_SUBMITTED'
    | 'AUTH_LOGIN_SUCCESS'
    | 'AUTH_LOGIN_FAILED'
    | 'AUTH_RATE_LIMITED'
    | 'AUTH_LOGOUT'
    | 'SESSION_EXPIRED'
    | 'ACCESS_DENIED'
    | 'SEARCH_EXECUTED'
    | 'AUDIT_VIEWED'
    | 'METADATA_CREATED'
    | 'METADATA_UPDATED'
    | 'METADATA_ARCHIVED'
    | 'METADATA_REJECTED_PII'
    | 'METADATA_CORRELATED'
    | 'CORRELATION_REJECTED'
    | 'CROSSLINK_EXECUTED'
    | 'TASKJOB_CANCELLED'
    | 'OSINT_PREVIEW_STATUS_VIEWED'
    | 'OSINT_PREVIEW_QUERY_REJECTED'
    | 'OSINT_PREVIEW_QUERY_BLOCKED'
    | 'TRIAGE_PREVIEW_VIEWED'
    | 'TRIAGE_PROMOTE_BLOCKED'
    | 'TRIAGE_DISCARD_BLOCKED'
    | 'DOSSIER_PREVIEW_VIEWED'
    | 'DOSSIER_WRITE_BLOCKED'
    | 'DOCUMENT_LIST_VIEWED'
    | 'DOCUMENT_VIEWED'
    | 'MEDIA_RECEIVED'
    | 'MEDIA_STORED'
    | 'MEDIA_STORAGE_FAILED'
    | 'MEDIA_EXTRACTED'
    | 'MEDIA_EXTRACTION_UNAVAILABLE'
    | 'MEDIA_DUPLICATE_DETECTED'
    | 'MEDIA_PROMOTION_DENIED'
    | 'MEDIA_VIEWED'
    | 'MEDIA_LIST_VIEWED'
    | 'WATCHLIST_CREATED'
    | 'WATCHLIST_UPDATED'
    | 'WATCHLIST_TOGGLED'
    | 'WATCHLIST_EVALUATED'
    | 'WATCHLIST_ALERTS_DELIVERED'
    | 'WATCHLIST_ALERT_ACKED'
    | 'WATCHLIST_REJECTED';
  actor: string;
  outcome: 'ALLOWED' | 'DENIED' | 'INFO';
  ip: string;
  detail: string;
}

export interface CommandDefinition {
  id: string;
  label: string;
  category: 'Navegação' | 'Operações' | 'Segurança' | 'Sistema';
  shortcut?: string;
  requiredPermission: Permission;
  windowType: 'search' | 'document' | 'audit' | 'access' | 'status' | 'connectors' | 'workspace' | 'geo' | 'watchlists';
  available: boolean;
  description: string;
}

export const ROLES: Record<RoleId, RoleDefinition> = {
  administrator: {
    id: 'administrator',
    label: 'Administrador do Sistema',
    permissions: [
      'shell:access',
      'search:execute',
      'documents:read',
      'media:ingest',
      'audit:read',
      'audit:read:global',
      'access:read',
      'system:read',
      'metadata:read',
      'metadata:write',
      'crosslink:execute',
      'jobs:read',
      'jobs:cancel',
    ],
  },
  analyst: {
    id: 'analyst',
    label: 'Analista Autorizado',
    permissions: [
      'shell:access',
      'search:execute',
      'documents:read',
      'media:ingest',
      'system:read',
      'metadata:read',
      'metadata:write',
      'crosslink:execute',
      'jobs:read',
      'jobs:cancel',
    ],
  },
  auditor: {
    id: 'auditor',
    label: 'Auditor de Segurança',
    permissions: [
      'shell:access',
      'audit:read',
      'audit:read:global',
      'access:read',
      'system:read',
      'metadata:read',
      'jobs:read',
    ],
  },
};

export const COMMAND_CATALOG: CommandDefinition[] = [
  {
    id: 'open-search',
    label: 'Pesquisa Operacional',
    category: 'Operações',
    shortcut: 'Ctrl+K',
    requiredPermission: 'search:execute',
    windowType: 'search',
    available: true,
    description: 'Abrir janela independente de pesquisa com filtros essenciais.',
  },
  {
    id: 'open-document',
    label: 'Leitura Documental',
    category: 'Operações',
    shortcut: 'Ctrl+Shift+D',
    requiredPermission: 'documents:read',
    windowType: 'document',
    available: true,
    description: 'Abrir janela documental independente para consulta e expansão.',
  },
  {
    id: 'open-audit',
    label: 'Registo de Auditoria',
    category: 'Segurança',
    shortcut: 'Ctrl+Shift+A',
    requiredPermission: 'audit:read',
    windowType: 'audit',
    available: true,
    description: 'Consultar eventos de segurança e sessões registados no servidor.',
  },
  {
    id: 'open-access',
    label: 'Controlo de Acesso',
    category: 'Segurança',
    shortcut: 'Ctrl+Shift+P',
    requiredPermission: 'access:read',
    windowType: 'access',
    available: true,
    description: 'Verificar sessão activa, perfil e matriz de permissões.',
  },
  {
    id: 'open-access-tearline',
    label: 'Controlo de Acesso — Tear-Line / ABAC',
    category: 'Segurança',
    requiredPermission: 'access:read',
    windowType: 'access',
    available: true,
    description: 'Abrir separador Tear-Line & ABAC (read-only fail-closed).',
  },
  {
    id: 'open-connectors',
    label: 'Conectores & Triagem OSINT',
    category: 'Operações',
    requiredPermission: 'search:execute',
    windowType: 'connectors',
    available: true,
    description: 'Abrir janela isolada de conectores agnósticos, OSINT preview e triagem.',
  },
  {
    id: 'open-workspace',
    label: 'Dossiers, Grafo & Linha Temporal',
    category: 'Operações',
    requiredPermission: 'search:execute',
    windowType: 'workspace',
    available: true,
    description: 'Abrir workspace analítico isolado de dossiers, grafo e linha temporal.',
  },
  {
    id: 'open-geo',
    label: 'Inteligência Territorial (GEO)',
    category: 'Operações',
    requiredPermission: 'search:execute',
    windowType: 'geo',
    available: true,
    description: 'Abrir mapa situacional provisório das 21 províncias (PROVISIONAL_DERIVED).',
  },
  {
    id: 'open-watchlists',
    label: 'Watchlists & Alertas',
    category: 'Operações',
    requiredPermission: 'metadata:read',
    windowType: 'watchlists',
    available: true,
    description: 'Gerir watchlists e receber alertas incrementais por cursor.',
  },
  {
    id: 'open-status',
    label: 'Estado do Sistema',
    category: 'Sistema',
    shortcut: 'Ctrl+Shift+S',
    requiredPermission: 'system:read',
    windowType: 'status',
    available: true,
    description: 'Consultar estado técnico mínimo e verificável do servidor.',
  },
];

export const SESSION_COOKIE_NAME = 'sinse_session';
export const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000;
const RATE_LIMIT_MAX_ATTEMPTS = 5;
const MAX_AUDIT_EVENTS = 500;
const SCRYPT_KEY_LENGTH = 64;

export function hashPassword(password: string, existingSalt?: string): { hash: string; salt: string } {
  const salt = existingSalt ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, SCRYPT_KEY_LENGTH).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, expectedHash: string, salt: string): boolean {
  const candidate = crypto.scryptSync(password, salt, SCRYPT_KEY_LENGTH);
  const stored = Buffer.from(expectedHash, 'hex');
  if (candidate.length !== stored.length) {
    return false;
  }
  return crypto.timingSafeEqual(candidate, stored);
}

export function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function normalizeIdentifier(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  if (trimmed.length < 3 || trimmed.length > 120) return null;
  if (!/^[a-z0-9._@\-]+$/.test(trimmed)) return null;
  return trimmed;
}

export function validateNewPassword(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  if (value.length < 10 || value.length > 128) return null;
  return value;
}

export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

export function getClientIp(req: Request): string {
  const raw = req.ip || req.socket.remoteAddress || 'unknown';
  return String(raw).slice(0, 64);
}

export function isDossiersStorageEnabled(raw = process.env.DOSSIERS_STORAGE_ENABLED): boolean {
  if (typeof raw !== 'string') return false;
  return raw.trim().toLowerCase() === 'true';
}

export function parseAllowedOrigins(raw = process.env.ALLOWED_ORIGINS): Set<string> {
  const allowed = new Set<string>();
  if (!raw) return allowed;
  for (const part of raw.split(',')) {
    const trimmed = part.trim().replace(/\/+$/, '');
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        allowed.add(parsed.origin);
      }
    } catch {
      // ignore malformed origin entries
    }
  }
  return allowed;
}

export function resolveCanonicalAllowedOrigin(
  origin: string | undefined,
  host: string | undefined,
  allowedOrigins = parseAllowedOrigins(),
): string | null {
  if (!origin) return null;
  try {
    const originUrl = new URL(origin.trim().replace(/\/+$/, ''));
    if (originUrl.protocol !== 'http:' && originUrl.protocol !== 'https:') {
      return null;
    }
    const normalizedHost =
      typeof host === 'string' ? host.split(',')[0].trim().toLowerCase() : '';
    if (allowedOrigins.size > 0) {
      if (allowedOrigins.has(originUrl.origin)) {
        return originUrl.origin;
      }
      // In non-production preview environments (e.g. Cloud Run preview URLs not listed in ALLOWED_ORIGINS),
      // still allow strict same-origin requests whose Origin host matches the request Host header.
      if (
        process.env.NODE_ENV !== 'production' &&
        normalizedHost &&
        originUrl.host.toLowerCase() === normalizedHost
      ) {
        return originUrl.origin;
      }
      return null;
    }
    return normalizedHost && originUrl.host.toLowerCase() === normalizedHost
      ? originUrl.origin
      : null;
  } catch {
    return null;
  }
}

export function isRequestCsrfSafe(req: Request, allowedOrigins = parseAllowedOrigins()): boolean {
  const origin = req.get('origin');
  const host = req.get('x-forwarded-host') || req.get('host');

  // Strict Origin validation: whenever Origin is present it MUST match ALLOWED_ORIGINS or Host.
  if (origin) {
    return resolveCanonicalAllowedOrigin(origin, host, allowedOrigins) !== null;
  }

  // Non-browser / same-origin callers without Origin must send the explicit custom header.
  return req.get('x-requested-with') === 'SINSE-Client';
}

export function shouldUseSecureCookie(req: Request): boolean {
  if (process.env.NODE_ENV === 'production') return true;
  if (req.secure) return true;
  const proto = req.get('x-forwarded-proto');
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') {
    return true;
  }
  return false;
}

export function setSessionCookie(req: Request, res: Response, rawToken: string, maxAgeSeconds: number): void {
  const secure = shouldUseSecureCookie(req);
  const attrs = secure
    ? `Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=${maxAgeSeconds}`
    : `Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
  res.setHeader('Set-Cookie', `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}; ${attrs}`);
}

export function clearSessionCookie(req: Request, res: Response): void {
  const secure = shouldUseSecureCookie(req);
  const attrs = secure
    ? 'Path=/; HttpOnly; Secure; SameSite=None; Partitioned; Max-Age=0'
    : 'Path=/; HttpOnly; SameSite=Lax; Max-Age=0';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE_NAME}=; ${attrs}`);
}

export function timingSafeTokenEqual(provided: unknown, expected: string): boolean {
  if (typeof provided !== 'string' || !expected) return false;
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export const AUDIT_LOG_FAILED_CODE = 'AUDIT_LOG_FAILED';

export class AuditLogFailedError extends Error {
  public readonly code = AUDIT_LOG_FAILED_CODE;
  public readonly status = 503;
  constructor(message = 'Falha ao registar auditoria obrigatória.') {
    super(message);
    this.name = 'AuditLogFailedError';
  }
}

export const RBAC_PROVIDER_UNAVAILABLE_CODE = 'RBAC_PROVIDER_UNAVAILABLE';

export class PermissionsProviderError extends Error {
  public readonly code = RBAC_PROVIDER_UNAVAILABLE_CODE;
  public readonly status = 503;
  constructor(message = 'Serviço de autorização indisponível.') {
    super(message);
    this.name = 'PermissionsProviderError';
  }
}

export class SessionInvalidError extends Error {
  public readonly status = 401;
  constructor(message = 'Sessão inválida ou revogada.') {
    super(message);
    this.name = 'SessionInvalidError';
  }
}

export type PermissionProvider = (
  role: RoleId,
  userId: string,
  identifier: string,
) => readonly Permission[];

export interface EffectivePermissions {
  role: RoleId;
  roleLabel: string;
  permissions: Permission[];
  permissionVersion: number;
}

interface RateBucket {
  count: number;
  resetAt: number;
}

export type DurableAuditWriter = (event: AuditEvent) => AuditEvent | void;

export class SecurityStore {
  private readonly users = new Map<string, UserRecord>();
  private readonly sessions = new Map<string, SessionRecord>();
  private readonly auditEvents: AuditEvent[] = [];
  private readonly rateBuckets = new Map<string, RateBucket>();
  private readonly envControlledAdmin: boolean;
  private readonly bootstrapEnabled: boolean;
  private readonly bootstrapToken: string;
  private readonly auditWriter?: DurableAuditWriter;
  private readonly requireDurableAudit: boolean;
  private permissionProvider?: PermissionProvider;
  private permissionVersion = 1;
  public readonly startedAt = new Date();
  public readonly apiContractVersion = '1.0.0';

  constructor(options?: {
    adminIdentifier?: string;
    adminPassword?: string;
    enableBootstrap?: boolean;
    bootstrapToken?: string;
    permissionProvider?: PermissionProvider;
    auditWriter?: DurableAuditWriter;
    requireDurableAudit?: boolean;
  }) {
    const envIdentifier = normalizeIdentifier(
      options?.adminIdentifier ?? process.env.SINSE_ADMIN_IDENTIFIER,
    );
    const envPassword = options?.adminPassword ?? process.env.SINSE_ADMIN_PASSWORD;
    this.bootstrapEnabled =
      options?.enableBootstrap ??
      String(process.env.SINSE_ENABLE_BOOTSTRAP ?? '').toLowerCase() === 'true';
    this.bootstrapToken = (options?.bootstrapToken ?? process.env.SINSE_BOOTSTRAP_TOKEN ?? '').trim();
    this.permissionProvider = options?.permissionProvider;
    this.auditWriter = options?.auditWriter;
    this.requireDurableAudit = options?.requireDurableAudit ?? false;

    if (envIdentifier && typeof envPassword === 'string' && envPassword.length >= 10) {
      const { hash, salt } = hashPassword(envPassword);
      this.users.set(envIdentifier, {
        id: crypto.randomUUID(),
        identifier: envIdentifier,
        role: 'administrator',
        passwordHash: hash,
        passwordSalt: salt,
        createdAt: new Date().toISOString(),
        active: true,
      });
      this.envControlledAdmin = true;
    } else {
      this.envControlledAdmin = false;
    }
  }

  public isBootstrapAllowed(): boolean {
    return (
      !this.envControlledAdmin &&
      this.users.size === 0 &&
      this.bootstrapEnabled &&
      this.bootstrapToken.length >= 16
    );
  }

  public isBootstrapRequired(): boolean {
    return this.isBootstrapAllowed();
  }

  public verifyBootstrapToken(token: unknown): boolean {
    if (!this.bootstrapEnabled || this.bootstrapToken.length < 16) return false;
    return timingSafeTokenEqual(token, this.bootstrapToken);
  }

  public seedUser(identifier: string, password: string, role: RoleId): UserRecord {
    const normalized = normalizeIdentifier(identifier);
    if (!normalized) {
      throw new Error('Identificador inválido.');
    }
    const { hash, salt } = hashPassword(password);
    const user: UserRecord = {
      id: crypto.randomUUID(),
      identifier: normalized,
      role,
      passwordHash: hash,
      passwordSalt: salt,
      createdAt: new Date().toISOString(),
      active: true,
    };
    this.users.set(normalized, user);
    return user;
  }

  public recordAudit(entry: Omit<AuditEvent, 'id' | 'timestamp'>): AuditEvent {
    const event: AuditEvent = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...entry,
    };
    this.auditEvents.unshift(event);
    if (this.auditEvents.length > MAX_AUDIT_EVENTS) {
      this.auditEvents.length = MAX_AUDIT_EVENTS;
    }
    return event;
  }

  public recordAuditFailClosed(entry: Omit<AuditEvent, 'id' | 'timestamp'>): AuditEvent {
    const isProd = (process.env.NODE_ENV ?? '').trim().toLowerCase() === 'production';
    if ((this.requireDurableAudit || isProd) && !this.auditWriter) {
      throw new AuditLogFailedError(
        'Auditoria append-only durável obrigatória em produção (buffer em memória rejeitado).',
      );
    }
    try {
      if (this.auditWriter) {
        const event: AuditEvent = {
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          ...entry,
        };
        const written = this.auditWriter(event);
        const persisted: AuditEvent = written ? written : event;
        this.auditEvents.unshift(persisted);
        if (this.auditEvents.length > MAX_AUDIT_EVENTS) {
          this.auditEvents.length = MAX_AUDIT_EVENTS;
        }
        return persisted;
      }
      return this.recordAudit(entry);
    } catch (err) {
      if (err instanceof AuditLogFailedError) throw err;
      throw new AuditLogFailedError();
    }
  }

  public queryAuditEvents(options?: {
    limit?: number;
    offset?: number;
    actor?: string;
  }): { events: AuditEvent[]; total: number; limit: number; offset: number } {
    const rawLimit = Number(options?.limit ?? 100);
    const safeLimit = Number.isFinite(rawLimit)
      ? Math.max(1, Math.min(200, Math.floor(rawLimit)))
      : 100;
    const rawOffset = Number(options?.offset ?? 0);
    const safeOffset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;
    const actorFilter =
      typeof options?.actor === 'string' && options.actor.trim().length > 0
        ? options.actor.trim().toLowerCase()
        : null;

    // Filter strictly by actor BEFORE computing total, offset, and limit
    const filtered = actorFilter
      ? this.auditEvents.filter((ev) => ev.actor.trim().toLowerCase() === actorFilter)
      : this.auditEvents;

    const events = filtered.slice(safeOffset, safeOffset + safeLimit).map((ev) => ({
      ...ev,
      detail: sanitizeAuditDetail(ev.detail),
    }));

    return {
      events,
      total: filtered.length,
      limit: safeLimit,
      offset: safeOffset,
    };
  }

  public listAuditEvents(
    limit = 100,
    options?: { actor?: string; offset?: number },
  ): AuditEvent[] {
    return this.queryAuditEvents({
      limit,
      offset: options?.offset ?? 0,
      actor: options?.actor,
    }).events;
  }

  public checkRateLimit(key: string): { allowed: boolean; retryAfterSeconds: number } {
    const now = Date.now();
    const bucket = this.rateBuckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      return { allowed: true, retryAfterSeconds: 0 };
    }
    if (bucket.count >= RATE_LIMIT_MAX_ATTEMPTS) {
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
      };
    }
    return { allowed: true, retryAfterSeconds: 0 };
  }

  public registerFailedAttempt(key: string): { blocked: boolean; retryAfterSeconds: number } {
    const now = Date.now();
    const bucket = this.rateBuckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      this.rateBuckets.set(key, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
      return { blocked: false, retryAfterSeconds: 0 };
    }
    bucket.count += 1;
    if (bucket.count >= RATE_LIMIT_MAX_ATTEMPTS) {
      return {
        blocked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((bucket.resetAt - now) / 1000)),
      };
    }
    return { blocked: false, retryAfterSeconds: 0 };
  }

  public clearRateLimit(key: string): void {
    this.rateBuckets.delete(key);
  }

  public bootstrapAdmin(
    identifier: string,
    password: string,
    bootstrapToken: unknown,
    ip: string,
  ): { user: UserRecord | null; status: 201 | 403 | 409 } {
    if (!this.bootstrapEnabled || this.bootstrapToken.length < 16) {
      this.recordAuditFailClosed({
        event: 'AUTH_BOOTSTRAP_REJECTED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Bootstrap desactivado no servidor (flag/token ausente).',
      });
      return { user: null, status: 403 };
    }
    if (this.envControlledAdmin || this.users.size > 0) {
      this.recordAuditFailClosed({
        event: 'AUTH_BOOTSTRAP_REJECTED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Configuração inicial já concluída ou gerida por variáveis de ambiente.',
      });
      return { user: null, status: 409 };
    }
    if (!this.verifyBootstrapToken(bootstrapToken)) {
      this.recordAuditFailClosed({
        event: 'AUTH_BOOTSTRAP_REJECTED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Token de bootstrap inválido.',
      });
      return { user: null, status: 403 };
    }
    const { hash, salt } = hashPassword(password);
    const user: UserRecord = {
      id: crypto.randomUUID(),
      identifier,
      role: 'administrator',
      passwordHash: hash,
      passwordSalt: salt,
      createdAt: new Date().toISOString(),
      active: true,
    };
    this.users.set(identifier, user);
    try {
      this.recordAuditFailClosed({
        event: 'AUTH_BOOTSTRAP_COMPLETED',
        actor: identifier,
        outcome: 'ALLOWED',
        ip,
        detail: 'Credencial inicial definida no servidor (hash scrypt com salt aleatório).',
      });
    } catch (err) {
      this.users.delete(identifier);
      throw err;
    }
    return { user, status: 201 };
  }

  public authenticate(identifier: string, password: string, ip: string): { ok: boolean; user?: UserRecord; reason?: string } {
    const rateKey = `${ip}:${identifier}`;
    const limit = this.checkRateLimit(rateKey);
    if (!limit.allowed) {
      this.recordAuditFailClosed({
        event: 'AUTH_RATE_LIMITED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: `Tentativas excedidas. Bloqueio temporário (${limit.retryAfterSeconds}s).`,
      });
      return { ok: false, reason: 'rate_limited' };
    }

    const user = this.users.get(identifier);
    if (!user || !user.active) {
      // Constant-work dummy hash check to reduce timing differences
      hashPassword(password, '00000000000000000000000000000000');
      this.registerFailedAttempt(rateKey);
      this.recordAuditFailClosed({
        event: 'AUTH_LOGIN_FAILED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Credenciais inválidas.',
      });
      return { ok: false, reason: 'invalid_credentials' };
    }

    const valid = verifyPassword(password, user.passwordHash, user.passwordSalt);
    if (!valid) {
      const attempt = this.registerFailedAttempt(rateKey);
      this.recordAuditFailClosed({
        event: attempt.blocked ? 'AUTH_RATE_LIMITED' : 'AUTH_LOGIN_FAILED',
        actor: identifier,
        outcome: 'DENIED',
        ip,
        detail: attempt.blocked
          ? `Limite de tentativas atingido (${attempt.retryAfterSeconds}s).`
          : 'Credenciais inválidas.',
      });
      return { ok: false, reason: attempt.blocked ? 'rate_limited' : 'invalid_credentials' };
    }

    this.recordAuditFailClosed({
      event: 'AUTH_LOGIN_SUCCESS',
      actor: user.identifier,
      outcome: 'ALLOWED',
      ip,
      detail: `Sessão criada com perfil ${user.role}.`,
    });
    this.clearRateLimit(rateKey);
    return { ok: true, user };
  }

  public getPermissionVersion(): number {
    return this.permissionVersion;
  }

  public bumpPermissionVersion(): number {
    this.permissionVersion += 1;
    return this.permissionVersion;
  }

  public setPermissionProvider(provider: PermissionProvider | undefined): void {
    this.permissionProvider = provider;
    this.permissionVersion += 1;
  }

  public setUserActive(identifier: string, active: boolean): boolean {
    const normalized = normalizeIdentifier(identifier);
    if (!normalized) return false;
    const user = this.users.get(normalized);
    if (!user) return false;
    user.active = active;
    this.permissionVersion += 1;
    if (!active) {
      this.revokeUserSessions(user.id);
    }
    return true;
  }

  public setUserRole(identifier: string, role: RoleId): boolean {
    const normalized = normalizeIdentifier(identifier);
    if (!normalized || !Object.prototype.hasOwnProperty.call(ROLES, role)) return false;
    const user = this.users.get(normalized);
    if (!user) return false;
    user.role = role;
    this.permissionVersion += 1;
    return true;
  }

  public revokeUserSessions(userId: string): number {
    let removed = 0;
    for (const [tokenHash, session] of this.sessions.entries()) {
      if (session.userId === userId) {
        this.sessions.delete(tokenHash);
        removed += 1;
      }
    }
    return removed;
  }

  public invalidateSessionRecord(session: SessionRecord): void {
    this.sessions.delete(session.tokenHash);
  }

  public resolveEffectivePermissions(session: SessionRecord): EffectivePermissions {
    const user = this.users.get(session.identifier);
    if (!user || !user.active || user.id !== session.userId) {
      throw new SessionInvalidError('Conta inactiva ou sessão invalidada.');
    }

    const role = user.role;
    if (!Object.prototype.hasOwnProperty.call(ROLES, role)) {
      throw new PermissionsProviderError('Perfil de autorização inválido.');
    }
    const roleDef = ROLES[role];
    if (!roleDef || typeof roleDef !== 'object' || typeof roleDef.label !== 'string') {
      throw new PermissionsProviderError('Definição de perfil indisponível.');
    }

    let rawPermissions: unknown;
    try {
      rawPermissions = this.permissionProvider
        ? this.permissionProvider(role, user.id, user.identifier)
        : roleDef.permissions;
    } catch (err) {
      if (err instanceof PermissionsProviderError) throw err;
      throw new PermissionsProviderError('Falha ao consultar fonte de permissões.');
    }

    if (!Array.isArray(rawPermissions)) {
      throw new PermissionsProviderError('Fonte de permissões devolveu formato inválido.');
    }

    const unique = new Set<Permission>();
    for (const entry of rawPermissions) {
      if (typeof entry !== 'string' || !CANONICAL_PERMISSIONS.has(entry as Permission)) {
        throw new PermissionsProviderError('Fonte de permissões devolveu permissão inválida.');
      }
      unique.add(entry as Permission);
    }

    return {
      role,
      roleLabel: roleDef.label,
      permissions: Array.from(unique),
      permissionVersion: this.permissionVersion,
    };
  }

  public createSession(user: UserRecord, ip: string): { rawToken: string; session: SessionRecord } {
    const rawToken = crypto.randomBytes(32).toString('base64url');
    const tokenHash = hashToken(rawToken);
    const now = Date.now();
    const session: SessionRecord = {
      id: crypto.randomUUID(),
      tokenHash,
      userId: user.id,
      identifier: user.identifier,
      role: user.role,
      permissionVersion: this.permissionVersion,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(now + SESSION_TTL_MS).toISOString(),
      ip,
    };
    this.sessions.set(tokenHash, session);
    return { rawToken, session };
  }

  public getSessionFromToken(rawToken: string | undefined): SessionRecord | null {
    if (!rawToken) return null;
    const tokenHash = hashToken(rawToken);
    const session = this.sessions.get(tokenHash);
    if (!session) return null;
    if (Date.now() >= new Date(session.expiresAt).getTime()) {
      this.sessions.delete(tokenHash);
      this.recordAudit({
        event: 'SESSION_EXPIRED',
        actor: session.identifier,
        outcome: 'INFO',
        ip: session.ip,
        detail: 'Sessão expirada e removida.',
      });
      return null;
    }
    return session;
  }

  public revokeSession(rawToken: string | undefined, ip: string): boolean {
    if (!rawToken) return false;
    const tokenHash = hashToken(rawToken);
    const existing = this.sessions.get(tokenHash);
    if (!existing) return false;
    this.sessions.delete(tokenHash);
    try {
      this.recordAuditFailClosed({
        event: 'AUTH_LOGOUT',
        actor: existing.identifier,
        outcome: 'ALLOWED',
        ip,
        detail: 'Sessão encerrada pelo utilizador.',
      });
    } catch (err) {
      this.sessions.set(tokenHash, existing);
      throw err;
    }
    return true;
  }

  public activeSessionCount(): number {
    const now = Date.now();
    for (const [key, session] of this.sessions.entries()) {
      if (now >= new Date(session.expiresAt).getTime()) {
        this.sessions.delete(key);
      }
    }
    return this.sessions.size;
  }

  public registeredUserCount(): number {
    return this.users.size;
  }
}

export interface AuthedRequest extends Request {
  sinseSession?: SessionRecord;
  effectivePermissions?: Permission[];
  effectiveRole?: RoleId;
  effectiveRoleLabel?: string;
  effectivePermissionVersion?: number;
}

function recordProviderFailureBestEffort(
  store: SecurityStore,
  req: AuthedRequest,
  actor: string,
  detail: string,
): void {
  try {
    store.recordAudit({
      event: 'ACCESS_DENIED',
      actor,
      outcome: 'DENIED',
      ip: getClientIp(req),
      detail,
    });
  } catch {
    // Do not mask 503 RBAC_PROVIDER_UNAVAILABLE if audit logging also fails.
  }
}

export function attachSession(store: SecurityStore) {
  return (req: AuthedRequest, _res: Response, next: NextFunction): void => {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    const session = store.getSessionFromToken(rawToken);
    if (session) {
      req.sinseSession = session;
    }
    next();
  };
}

function resolveRequestPermissionsOrRespond(
  store: SecurityStore,
  req: AuthedRequest,
  res: Response,
): EffectivePermissions | null {
  const session = req.sinseSession;
  if (!session) {
    res.status(401).json({ error: 'Sessão não autenticada.' });
    return null;
  }
  try {
    const effective = store.resolveEffectivePermissions(session);
    req.effectivePermissions = effective.permissions;
    req.effectiveRole = effective.role;
    req.effectiveRoleLabel = effective.roleLabel;
    req.effectivePermissionVersion = effective.permissionVersion;
    return effective;
  } catch (err) {
    if (err instanceof SessionInvalidError) {
      store.invalidateSessionRecord(session);
      clearSessionCookie(req, res);
      recordProviderFailureBestEffort(
        store,
        req,
        session.identifier,
        `Sessão invalidada durante validação de conta em ${req.method} ${req.path}.`,
      );
      res.status(401).json({ error: 'Sessão inválida ou revogada.' });
      return null;
    }
    if (err instanceof PermissionsProviderError) {
      recordProviderFailureBestEffort(
        store,
        req,
        session.identifier,
        `Falha fail-closed na leitura de permissões para ${req.method} ${req.path}.`,
      );
      res.status(503).json({
        error: err.message,
        code: RBAC_PROVIDER_UNAVAILABLE_CODE,
      });
      return null;
    }
    throw err;
  }
}

export function requireAuth(store: SecurityStore) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    if (!req.sinseSession) {
      store.recordAudit({
        event: 'ACCESS_DENIED',
        actor: 'anonymous',
        outcome: 'DENIED',
        ip: getClientIp(req),
        detail: `Acesso não autenticado a ${req.method} ${req.path}.`,
      });
      res.status(401).json({ error: 'Sessão não autenticada.' });
      return;
    }
    const effective = resolveRequestPermissionsOrRespond(store, req, res);
    if (!effective) return;
    next();
  };
}

export function requirePermission(store: SecurityStore, permission: Permission) {
  return (req: AuthedRequest, res: Response, next: NextFunction): void => {
    const session = req.sinseSession;
    if (!session) {
      res.status(401).json({ error: 'Sessão não autenticada.' });
      return;
    }
    const effective = resolveRequestPermissionsOrRespond(store, req, res);
    if (!effective) return;
    if (!effective.permissions.includes(permission)) {
      store.recordAuditFailClosed({
        event: 'ACCESS_DENIED',
        actor: session.identifier,
        outcome: 'DENIED',
        ip: getClientIp(req),
        detail: `Permissão insuficiente (${permission}) para ${req.path}.`,
      });
      res.status(403).json({ error: 'Permissão insuficiente.' });
      return;
    }
    next();
  };
}
