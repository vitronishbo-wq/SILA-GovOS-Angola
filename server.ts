import crypto from 'node:crypto';
import express from 'express';
import path from 'path';
import {
  AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER,
  AUDIT_GLOBAL_PERMISSION,
  AUDIT_LOG_FAILED_CODE,
  AuditLogFailedError,
  COMMAND_CATALOG,
  PermissionsProviderError,
  RBAC_PROVIDER_UNAVAILABLE_CODE,
  ROLES,
  SESSION_COOKIE_NAME,
  SESSION_TTL_MS,
  SecurityStore,
  SessionInvalidError,
  attachSession,
  clearSessionCookie,
  getClientIp,
  isDossiersStorageEnabled,
  isRequestCsrfSafe,
  normalizeIdentifier,
  parseAllowedOrigins,
  parseCookies,
  requireAuth,
  requirePermission,
  resolveCanonicalAllowedOrigin,
  setSessionCookie,
  validateNewPassword,
  type AuditScope,
  type AuthedRequest,
} from './server/core.js';
import {
  CORE_CONTRACT,
  DomainValidationError,
  PersistenceConfigError,
  buildPreviewRepository,
  buildCrossLinkGraphProjection,
  computeCrossLinks,
  correlateMetadata,
  validateMetadataInput,
  type CoreRepository,
  type CrossLinkQuery,
  type MetadataInput,
} from './server/repositories.js';
import { registerOsintPreviewRoutes } from './server/connectorsPreview.js';
import { registerDossierPreviewRoutes } from './server/dossiersPreview.js';
import { registerMediaPreviewRoutes, type MediaPreviewService } from './server/mediaPreview.js';
import { registerWatchlistRoutes } from './server/watchlists.js';
import {
  buildStorageUnavailablePayload,
  isEligibleForOperationalSearch,
  isSyntheticDemoDocumentsEnabled,
  matchesDocumentQuery,
  resolveDocumentsSource,
} from './server/demoDocuments.js';

const isProd = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT) || 3000;

function tryInitDefaultRepository(): { repo: CoreRepository | null; error: string | null } {
  try {
    return { repo: buildPreviewRepository(), error: null };
  } catch (err) {
    const message =
      err instanceof PersistenceConfigError
        ? err.message
        : 'Persistência não configurada neste ambiente.';
    return { repo: null, error: message };
  }
}

export function createApp(
  store = new SecurityStore(),
  injectedRepo?: CoreRepository | null,
  injectedMediaService?: MediaPreviewService,
) {
  const defaultInit = injectedRepo === undefined ? tryInitDefaultRepository() : { repo: injectedRepo, error: null };
  const repo = defaultInit.repo;
  const repoErrorMessage =
    defaultInit.error ??
    'Persistência não configurada: defina SINSE_ALLOW_MEMORY_REPO=true (apenas DEV/TEST) ou utilize FastAPI + PostgreSQL.';

  const envelope = <T>(data: T, meta?: Record<string, unknown>) => ({
    contractVersion: CORE_CONTRACT.meta.contractVersion,
    requestId: crypto.randomUUID(),
    data,
    ...(meta ? { meta } : {}),
  });

  const requireRepo = (_req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!repo) {
      res.status(503).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        error: repoErrorMessage,
        code: 'PERSISTENCE_NOT_CONFIGURED',
        requestId: crypto.randomUUID(),
      });
      return;
    }
    next();
  };
  const app = express();
  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  const defaultJsonParser = express.json({ limit: '64kb' });
  const mediaIngestJsonParser = express.json({ limit: '16mb' });
  app.use((req, res, next) => {
    const normalizedPath = req.path.replace(/\/+$/, '').toLowerCase();
    if (req.method === 'POST' && normalizedPath === '/api/media/ingest') {
      mediaIngestJsonParser(req, res, next);
      return;
    }
    defaultJsonParser(req, res, next);
  });
  app.use(attachSession(store));

  // Unified CORS + preflight handling for Local, Preview, and Production origins
  const allowedOrigins = parseAllowedOrigins();
  if (!isProd && process.env.APP_URL) {
    try {
      const appOrigin = new URL(process.env.APP_URL.trim().replace(/\/+$/, ''));
      if (appOrigin.protocol === 'http:' || appOrigin.protocol === 'https:') {
        allowedOrigins.add(appOrigin.origin);
        if (/^ais-dev-[a-z0-9.-]+\.run\.app$/i.test(appOrigin.hostname)) {
          const pairedHost = appOrigin.hostname.replace(/^ais-dev-/i, 'ais-pre-');
          allowedOrigins.add(`${appOrigin.protocol}//${pairedHost}`);
        }
      }
    } catch {
      // ignore malformed APP_URL
    }
  }
  app.use('/api', (req, res, next) => {
    const origin = req.get('origin');
    const host = req.get('x-forwarded-host') || req.get('host');
    const canonicalOrigin = resolveCanonicalAllowedOrigin(origin, host, allowedOrigins);

    if (canonicalOrigin) {
      res.setHeader('Access-Control-Allow-Origin', canonicalOrigin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader(
        'Access-Control-Allow-Headers',
        'Content-Type, X-Requested-With, X-Bootstrap-Token, Authorization',
      );
      res.setHeader('Vary', 'Origin');
    }

    if (req.method === 'OPTIONS') {
      if (origin && !canonicalOrigin) {
        res.setHeader('Vary', 'Origin');
        res.status(403).json({ error: 'Origem não autorizada.' });
        return;
      }
      res.status(204).end();
      return;
    }
    next();
  });

  // CSRF check for all state-changing API routes
  app.use('/api', (req, res, next) => {
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
      if (!isRequestCsrfSafe(req, allowedOrigins)) {
        if (req.get('origin')) {
          res.setHeader('Vary', 'Origin');
        }
        res.status(403).json({ error: 'Origem ou cabeçalho de segurança inválido.' });
        return;
      }
    }
    next();
  });

  // 1. Minimal health ping
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      service: 'SINSE',
      legalDesignation: 'Serviço de Informações e Segurança do Estado',
      apiContractVersion: store.apiContractVersion,
      timestamp: new Date().toISOString(),
    });
  });

  // 2. Session introspection (never leaks secrets)
  app.get('/api/auth/session', (req: AuthedRequest, res) => {
    const session = req.sinseSession;
    if (!session) {
      res.json({
        authenticated: false,
        bootstrapRequired: store.isBootstrapRequired(),
      });
      return;
    }
    let effective;
    try {
      effective = store.resolveEffectivePermissions(session);
    } catch (err) {
      if (err instanceof SessionInvalidError) {
        store.invalidateSessionRecord(session);
        clearSessionCookie(req, res);
        res.json({
          authenticated: false,
          bootstrapRequired: store.isBootstrapRequired(),
        });
        return;
      }
      if (err instanceof PermissionsProviderError) {
        res.status(503).json({
          error: err.message,
          code: RBAC_PROVIDER_UNAVAILABLE_CODE,
        });
        return;
      }
      throw err;
    }
    res.json({
      authenticated: true,
      bootstrapRequired: false,
      user: {
        id: session.userId,
        identifier: session.identifier,
        role: effective.role,
        roleLabel: effective.roleLabel,
        permissions: effective.permissions,
        permissionVersion: effective.permissionVersion,
      },
      session: {
        id: session.id,
        createdAt: session.createdAt,
        expiresAt: session.expiresAt,
      },
    });
  });

  // 3. Step 01: Identifier acknowledgement (never reveals whether account exists)
  app.post('/api/auth/identify', (req, res) => {
    const identifier = normalizeIdentifier(req.body?.identifier);
    if (!identifier) {
      res.status(400).json({ error: 'Identificador inválido (mínimo 3 caracteres alfanuméricos).' });
      return;
    }
    const ip = getClientIp(req);
    const limit = store.checkRateLimit(`${ip}:${identifier}`);
    if (!limit.allowed) {
      res.setHeader('Retry-After', String(limit.retryAfterSeconds));
      res.status(429).json({
        error: 'Demasiadas tentativas. Aguarde antes de repetir.',
        retryAfterSeconds: limit.retryAfterSeconds,
      });
      return;
    }
    store.recordAuditFailClosed({
      event: 'AUTH_IDENTIFY_SUBMITTED',
      actor: identifier,
      outcome: 'INFO',
      ip,
      detail: 'Passo 01 submetido.',
    });
    res.json({
      accepted: true,
      identifier,
      bootstrapRequired: store.isBootstrapRequired(),
    });
  });

  // 4. First-run one-time administrator credential setup (closed unless explicit flag + token)
  app.post('/api/auth/bootstrap', (req, res) => {
    const identifier = normalizeIdentifier(req.body?.identifier);
    const password = validateNewPassword(req.body?.password);
    const bootstrapToken = req.get('x-bootstrap-token') ?? req.body?.bootstrapToken;
    const ip = getClientIp(req);

    if (!identifier) {
      res.status(400).json({ error: 'Identificador inválido.' });
      return;
    }
    if (!password) {
      res.status(400).json({ error: 'A credencial deve ter pelo menos 10 caracteres.' });
      return;
    }

    const result = store.bootstrapAdmin(identifier, password, bootstrapToken, ip);
    if (!result.user) {
      res.status(result.status).json({
        error:
          result.status === 403
            ? 'Configuração inicial não autorizada.'
            : 'A configuração inicial já foi concluída.',
      });
      return;
    }

    const { rawToken, session } = store.createSession(result.user, ip);
    let effective;
    try {
      effective = store.resolveEffectivePermissions(session);
    } catch (err) {
      store.invalidateSessionRecord(session);
      if (err instanceof PermissionsProviderError) {
        res.status(503).json({
          error: err.message,
          code: RBAC_PROVIDER_UNAVAILABLE_CODE,
        });
        return;
      }
      throw err;
    }
    setSessionCookie(req, res, rawToken, Math.floor(SESSION_TTL_MS / 1000));
    res.status(201).json({
      authenticated: true,
      user: {
        id: result.user.id,
        identifier: result.user.identifier,
        role: effective.role,
        roleLabel: effective.roleLabel,
        permissions: effective.permissions,
        permissionVersion: effective.permissionVersion,
      },
      session: {
        id: session.id,
        createdAt: session.createdAt,
        expiresAt: session.expiresAt,
      },
    });
  });

  // 5. Step 02: Credential verification against server-side scrypt hash
  app.post('/api/auth/login', (req, res) => {
    const identifier = normalizeIdentifier(req.body?.identifier);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const ip = getClientIp(req);

    if (!identifier || !password) {
      res.status(400).json({ error: 'Identificador e credencial obrigatórios.' });
      return;
    }

    if (store.isBootstrapRequired()) {
      res.status(409).json({
        error: 'Configuração inicial de credencial necessária.',
        bootstrapRequired: true,
      });
      return;
    }

    const result = store.authenticate(identifier, password, ip);
    if (!result.ok || !result.user) {
      if (result.reason === 'rate_limited') {
        const limit = store.checkRateLimit(`${ip}:${identifier}`);
        res.setHeader('Retry-After', String(limit.retryAfterSeconds));
        res.status(429).json({
          error: 'Limite de tentativas excedido. Tente novamente mais tarde.',
          retryAfterSeconds: limit.retryAfterSeconds,
        });
        return;
      }
      res.status(401).json({ error: 'Credenciais inválidas.' });
      return;
    }

    const { rawToken, session } = store.createSession(result.user, ip);
    let effective;
    try {
      effective = store.resolveEffectivePermissions(session);
    } catch (err) {
      store.invalidateSessionRecord(session);
      if (err instanceof PermissionsProviderError) {
        res.status(503).json({
          error: err.message,
          code: RBAC_PROVIDER_UNAVAILABLE_CODE,
        });
        return;
      }
      throw err;
    }
    setSessionCookie(req, res, rawToken, Math.floor(SESSION_TTL_MS / 1000));
    res.json({
      authenticated: true,
      user: {
        id: result.user.id,
        identifier: result.user.identifier,
        role: effective.role,
        roleLabel: effective.roleLabel,
        permissions: effective.permissions,
        permissionVersion: effective.permissionVersion,
      },
      session: {
        id: session.id,
        createdAt: session.createdAt,
        expiresAt: session.expiresAt,
      },
    });
  });

  // 6. Logout
  app.post('/api/auth/logout', (req, res) => {
    const cookies = parseCookies(req.headers.cookie);
    store.revokeSession(cookies[SESSION_COOKIE_NAME], getClientIp(req));
    clearSessionCookie(req, res);
    res.json({ authenticated: false });
  });

  // 7. Minimal verifiable system status
  app.get('/api/system/status', (req: AuthedRequest, res) => {
    const uptimeSeconds = Math.floor((Date.now() - store.startedAt.getTime()) / 1000);
    const base = {
      status: 'operational',
      service: 'SINSE',
      legalDesignation: 'Serviço de Informações e Segurança do Estado',
      legalReference: 'Decreto Presidencial n.º 114/19',
      runtime: 'node-preview',
      apiContractVersion: store.apiContractVersion,
      persistenceTarget: 'postgresql+postgis (fastapi-alembic)',
      activePersistence: 'in-memory-preview',
      dossiersStorageEnabled: isDossiersStorageEnabled(),
      identityMode: 'local-scrypt-httponly',
      futureIdentityProvider: 'keycloak',
      uptimeSeconds,
      serverTime: new Date().toISOString(),
      authenticated: Boolean(req.sinseSession),
      bootstrapRequired: store.isBootstrapRequired(),
    };
    if (req.sinseSession) {
      try {
        const effective = store.resolveEffectivePermissions(req.sinseSession);
        if (effective.permissions.includes('system:read')) {
          res.json({
            ...base,
            activeSessions: store.activeSessionCount(),
            registeredAccounts: store.registeredUserCount(),
          });
          return;
        }
      } catch (err) {
        if (err instanceof SessionInvalidError) {
          store.invalidateSessionRecord(req.sinseSession);
          res.json({ ...base, authenticated: false });
          return;
        }
        // Fail closed on provider error: omit privileged status fields
        res.json(base);
        return;
      }
    }
    res.json(base);
  });

  // 8. Authorized commands catalog
  app.get('/api/commands', requireAuth(store), (req: AuthedRequest, res) => {
    const perms = new Set(req.effectivePermissions ?? []);
    const commands = COMMAND_CATALOG.filter((cmd) => perms.has(cmd.requiredPermission));
    res.json({ commands });
  });

  const resolveDocumentStoreOr503 = (res: express.Response) => {
    const allowDemo = isSyntheticDemoDocumentsEnabled();
    if (!repo) {
      const source = resolveDocumentsSource(null, { allowSyntheticFallback: allowDemo });
      if (!source.available) {
        res.status(503).json(buildStorageUnavailablePayload(source.error));
        return null;
      }
      return source;
    }
    try {
      const repoRecords = repo.listMetadata(undefined, false);
      const source = resolveDocumentsSource(repoRecords, { allowSyntheticFallback: false });
      if (!source.available) {
        res.status(503).json(buildStorageUnavailablePayload(source.error));
        return null;
      }
      return source;
    } catch {
      res.status(503).json(buildStorageUnavailablePayload());
      return null;
    }
  };

  // 9. Search endpoint (real metadata store -> 200; explicit non-prod demo -> demo-synthetic; failure -> 503 STORAGE_UNAVAILABLE)
  app.get('/api/search', requirePermission(store, 'search:execute'), (req: AuthedRequest, res) => {
    const query = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
    const scope = typeof req.query.scope === 'string' ? req.query.scope.trim().slice(0, 40) : 'all';

    const source = resolveDocumentStoreOr503(res);
    if (!source) return;

    const items = source.docs
      .filter(
        (doc) =>
          isEligibleForOperationalSearch(doc, { allowSyntheticSource: source.isSynthetic }) &&
          matchesDocumentQuery(doc, query, scope),
      )
      .map((doc) => ({
        id: doc.id,
        title: doc.title,
        scope: doc.scope,
        updatedAt: doc.updatedAt,
        excerpt: doc.excerpt,
        entityType: doc.entityType,
        sourceRef: doc.sourceRef,
        isSynthetic: doc.isSynthetic,
        sourceBadge: doc.sourceBadge,
      }));

    store.recordAudit({
      event: 'SEARCH_EXECUTED',
      actor: req.sinseSession!.identifier,
      outcome: 'ALLOWED',
      ip: getClientIp(req),
      detail: `Pesquisa executada (âmbito: ${scope}, resultados: ${items.length}, origem: ${source.origin}, sintético: ${source.isSynthetic}).`,
    });

    res.json({
      query,
      scope,
      items,
      total: items.length,
      sourceConnected: source.sourceConnected,
      isSynthetic: source.isSynthetic,
      sourceBadge: source.sourceBadge,
      origin: source.origin,
      objectStorageStatus: source.objectStorageStatus,
      message: source.isSynthetic
        ? 'Modo de demonstração explícito — a apresentar registos sintéticos de Angola (DADOS FICTÍCIOS).'
        : items.length === 0
          ? 'Consulta concluída sem resultados na fonte documental activa.'
          : 'Resultados obtidos a partir dos registos activos de metadados.',
      executedAt: new Date().toISOString(),
    });
  });

  // 9b. Document source listing & reader (real metadata records; 503 on storage failure; explicit demo-synthetic opt-in)
  app.get('/api/documents', requirePermission(store, 'documents:read'), (req: AuthedRequest, res) => {
    const query = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 120) : '';
    const scope = typeof req.query.scope === 'string' ? req.query.scope.trim().slice(0, 40) : 'all';

    const source = resolveDocumentStoreOr503(res);
    if (!source) return;

    const items = source.docs.filter((doc) => matchesDocumentQuery(doc, query, scope));

    store.recordAudit({
      event: 'DOCUMENT_LIST_VIEWED',
      actor: req.sinseSession!.identifier,
      outcome: 'ALLOWED',
      ip: getClientIp(req),
      detail: `Lista documental consultada (${items.length} documentos, origem: ${source.origin}, sintético: ${source.isSynthetic}).`,
    });

    res.json({
      items,
      total: items.length,
      sourceConnected: source.sourceConnected,
      isSynthetic: source.isSynthetic,
      sourceBadge: source.sourceBadge,
      origin: source.origin,
      objectStorageStatus: source.objectStorageStatus,
    });
  });

  app.get('/api/documents/:docId', requirePermission(store, 'documents:read'), (req: AuthedRequest, res) => {
    const docId = String(req.params.docId ?? '').trim();
    const source = resolveDocumentStoreOr503(res);
    if (!source) return;

    const found = source.docs.find((doc) => doc.id === docId);

    if (!found) {
      res.status(404).json({ error: 'Documento não encontrado.' });
      return;
    }

    store.recordAudit({
      event: 'DOCUMENT_VIEWED',
      actor: req.sinseSession!.identifier,
      outcome: 'ALLOWED',
      ip: getClientIp(req),
      detail: `Documento consultado (${found.sourceRef}, origem: ${source.origin}, sintético: ${found.isSynthetic}).`,
    });

    res.json({
      document: found,
      sourceConnected: source.sourceConnected,
      isSynthetic: Boolean(found.isSynthetic),
      origin: source.origin,
      objectStorageStatus: source.objectStorageStatus,
    });
  });

  // 10. Audit events endpoint (read-only, server-enforced scope & explicit global permission)
  app.get('/api/audit', requirePermission(store, 'audit:read'), (req: AuthedRequest, res) => {
    const session = req.sinseSession!;
    const ip = getClientIp(req);
    const rawScope = req.query.scope;
    let scope: AuditScope = 'operational';
    if (rawScope !== undefined) {
      if (Array.isArray(rawScope) || typeof rawScope !== 'string') {
        res.status(400).json({ error: 'Escopo de auditoria inválido.', code: 'INVALID_AUDIT_SCOPE' });
        return;
      }
      const norm = rawScope.trim().toLowerCase();
      if (norm === 'operational' || norm === 'admin') {
        scope = norm;
      } else {
        res.status(400).json({ error: 'Escopo de auditoria inválido.', code: 'INVALID_AUDIT_SCOPE' });
        return;
      }
    }

    const hasActorParam = Object.keys(req.query).some((key) =>
      AUDIT_ACTOR_OVERRIDE_PARAMS_LOWER.has(key.toLowerCase()),
    );
    if (scope === 'operational' && hasActorParam) {
      store.recordAuditFailClosed({
        event: 'ACCESS_DENIED',
        actor: session.identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Tentativa bloqueada de especificar actor no âmbito operacional de auditoria.',
      });
      res.status(403).json({
        error: 'Não é permitido consultar eventos de outro actor no âmbito operacional.',
        code: 'AUDIT_SCOPE_FORBIDDEN',
      });
      return;
    }

    // Never assume role === 'administrator' implies global audit access: require explicit live permission
    const effectivePermissions = req.effectivePermissions ?? [];
    if (scope === 'admin' && !effectivePermissions.includes(AUDIT_GLOBAL_PERMISSION)) {
      store.recordAuditFailClosed({
        event: 'ACCESS_DENIED',
        actor: session.identifier,
        outcome: 'DENIED',
        ip,
        detail: 'Permissão explícita audit:read:global ausente para leitura global de auditoria.',
      });
      res.status(403).json({
        error: 'Permissão insuficiente para leitura global de auditoria.',
        code: 'AUDIT_GLOBAL_SCOPE_FORBIDDEN',
      });
      return;
    }

    let adminActorFilter: string | undefined;
    if (scope === 'admin' && req.query.actor !== undefined) {
      if (Array.isArray(req.query.actor) || typeof req.query.actor !== 'string') {
        res.status(400).json({ error: 'Parâmetro actor inválido.', code: 'INVALID_AUDIT_ACTOR' });
        return;
      }
      const trimmed = req.query.actor.trim().toLowerCase();
      if (trimmed) {
        adminActorFilter = trimmed;
      }
    }

    const rawOffset = req.query.offset;
    let offset = 0;
    if (rawOffset !== undefined) {
      if (Array.isArray(rawOffset) || typeof rawOffset !== 'string') {
        res.status(400).json({ error: 'Parâmetro offset inválido.', code: 'INVALID_AUDIT_OFFSET' });
        return;
      }
      const parsedOffset = Number(rawOffset);
      if (!Number.isFinite(parsedOffset) || parsedOffset < 0) {
        res.status(400).json({ error: 'Parâmetro offset inválido.', code: 'INVALID_AUDIT_OFFSET' });
        return;
      }
      offset = Math.floor(parsedOffset);
    }

    const rawLimit = req.query.limit;
    let limit = 100;
    if (rawLimit !== undefined) {
      if (Array.isArray(rawLimit) || typeof rawLimit !== 'string' || rawLimit.trim() === '') {
        res.status(400).json({ error: 'Parâmetro limit inválido.', code: 'INVALID_AUDIT_LIMIT' });
        return;
      }
      const parsedLimit = Number(rawLimit);
      if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 200) {
        res.status(400).json({ error: 'Parâmetro limit inválido (1–200).', code: 'INVALID_AUDIT_LIMIT' });
        return;
      }
      limit = parsedLimit;
    }

    const actorFilter = scope === 'operational' ? session.identifier : adminActorFilter;
    const result = store.queryAuditEvents({
      limit,
      offset,
      actor: actorFilter,
    });
    const hasMore = result.offset + result.events.length < result.total;

    // Record a single non-recursive audit event after reading the snapshot
    store.recordAuditFailClosed({
      event: 'AUDIT_VIEWED',
      actor: session.identifier,
      outcome: 'ALLOWED',
      ip,
      detail: `Consulta de auditoria (scope=${scope}, ${result.events.length}/${result.total} eventos devolvidos).`,
    });
    res.json({
      events: result.events,
      total: result.total,
      hasMore,
      scope,
      limit: result.limit,
      offset: result.offset,
    });
  });

  // 11. Matrix of RBAC definitions (restricted)
  app.get('/api/access/roles', requirePermission(store, 'access:read'), (_req, res) => {
    res.json({
      roles: Object.values(ROLES),
    });
  });

  // 12. Single-source contract schema (core.v1.json)
  app.get('/api/contracts/core.v1', (_req, res) => {
    res.json(CORE_CONTRACT.raw);
  });

  // 13. Metadata Registry (CRUD + versioning + provenance + history + RBAC + audit)
  app.get(
    '/api/metadata',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const entityType = typeof req.query.entityType === 'string' ? req.query.entityType : null;
      const includeArchived = req.query.includeArchived === 'true';
      const records = repo!.listMetadata(entityType, includeArchived);
      res.json(envelope(records, { total: records.length, storageMode: repo!.mode }));
    },
  );

  app.post(
    '/api/metadata',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      try {
        const valid = validateMetadataInput(req.body, false) as MetadataInput;
        const created = repo!.createMetadata(valid, actor);
        store.recordAudit({
          event: 'METADATA_CREATED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Metadado criado (${created.recordKey} v${created.version}, prov: ${created.provenance}).`,
        });
        res.status(201).json(envelope(created));
      } catch (err) {
        if (err instanceof DomainValidationError) {
          store.recordAudit({
            event: 'METADATA_REJECTED_PII',
            actor,
            outcome: 'DENIED',
            ip,
            detail: err.message,
          });
          res.status(400).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            error: err.message,
            code: err.code,
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  app.post(
    '/api/metadata/correlate',
    requirePermission(store, 'crosslink:execute'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const raw = (req.body ?? {}) as Record<string, unknown>;
      const entityTypeFilter =
        typeof raw.entityType === 'string' && raw.entityType.trim() ? raw.entityType.trim() : null;
      try {
        const records = repo!.listMetadata(entityTypeFilter, false);
        const result = correlateMetadata(records, raw);
        store.recordAudit({
          event: 'METADATA_CORRELATED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Correlação síncrona ${result.rule_version}: ${result.total_matches} correspondências (${result.evaluated_records} avaliados).`,
        });
        res.json(envelope(result));
      } catch (err) {
        if (err instanceof DomainValidationError) {
          store.recordAudit({
            event: 'CORRELATION_REJECTED',
            actor,
            outcome: 'DENIED',
            ip,
            detail: err.message,
          });
          res.status(400).json({
            contractVersion: CORE_CONTRACT.meta.contractVersion,
            error: err.message,
            code: 'CORRELATION_VALIDATION_ERROR',
            requestId: crypto.randomUUID(),
          });
          return;
        }
        throw err;
      }
    },
  );

  app.get(
    '/api/metadata/:id',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const record = repo!.getMetadata(req.params.id);
      if (!record) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: 'Registo de metadados não encontrado.',
          code: 'NOT_FOUND',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      res.json(envelope(record));
    },
  );

  const handleUpdateMetadata = (req: AuthedRequest, res: express.Response) => {
    const actor = req.sinseSession!.identifier;
    const ip = getClientIp(req);
    try {
      const patch = validateMetadataInput(req.body, true);
      const updated = repo!.updateMetadata(req.params.id, patch, actor);
      if (!updated) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: 'Registo de metadados não encontrado.',
          code: 'NOT_FOUND',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      store.recordAudit({
        event: 'METADATA_UPDATED',
        actor,
        outcome: 'ALLOWED',
        ip,
        detail: `Metadado actualizado (${updated.recordKey} v${updated.version}).`,
      });
      res.json(envelope(updated));
    } catch (err) {
      if (err instanceof DomainValidationError) {
        store.recordAudit({
          event: 'METADATA_REJECTED_PII',
          actor,
          outcome: 'DENIED',
          ip,
          detail: err.message,
        });
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: err.message,
          code: err.code,
          requestId: crypto.randomUUID(),
        });
        return;
      }
      throw err;
    }
  };

  app.put(
    '/api/metadata/:id',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    handleUpdateMetadata,
  );

  app.patch(
    '/api/metadata/:id',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    handleUpdateMetadata,
  );

  app.delete(
    '/api/metadata/:id',
    requirePermission(store, 'metadata:write'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const archived = repo!.archiveMetadata(req.params.id, actor);
      if (!archived) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: 'Registo de metadados não encontrado.',
          code: 'NOT_FOUND',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      store.recordAudit({
        event: 'METADATA_ARCHIVED',
        actor,
        outcome: 'ALLOWED',
        ip: getClientIp(req),
        detail: `Metadado arquivado (${archived.recordKey} v${archived.version}).`,
      });
      res.json(envelope(archived));
    },
  );

  const handleGetMetadataHistory = (req: AuthedRequest, res: express.Response) => {
    const history = repo!.listMetadataHistory(req.params.id);
    if (history.length === 0) {
      res.status(404).json({
        contractVersion: CORE_CONTRACT.meta.contractVersion,
        error: 'Histórico não encontrado.',
        code: 'NOT_FOUND',
        requestId: crypto.randomUUID(),
      });
      return;
    }
    res.json(envelope(history, { recordId: req.params.id, total: history.length }));
  };

  app.get(
    '/api/metadata/:id/history',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    handleGetMetadataHistory,
  );

  app.get(
    '/api/metadata/:id/versions',
    requirePermission(store, 'metadata:read'),
    requireRepo,
    handleGetMetadataHistory,
  );

  // 14. Deterministic Cross-Link Correlation backed by TaskJob lifecycle
  app.post(
    '/api/cross-link/query',
    requirePermission(store, 'crosslink:execute'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const actor = req.sinseSession!.identifier;
      const ip = getClientIp(req);
      const raw = (req.body ?? {}) as Record<string, unknown>;
      const query: CrossLinkQuery = {
        keys: Array.isArray(raw.keys) ? raw.keys.filter((k): k is string => typeof k === 'string') : [],
        entityType: typeof raw.entityType === 'string' && raw.entityType.trim() ? raw.entityType.trim() : null,
        entityRef: typeof raw.entityRef === 'string' && raw.entityRef.trim() ? raw.entityRef.trim() : null,
        windowStart: typeof raw.windowStart === 'string' && raw.windowStart.trim() ? raw.windowStart.trim() : null,
        windowEnd: typeof raw.windowEnd === 'string' && raw.windowEnd.trim() ? raw.windowEnd.trim() : null,
        ruleVersion:
          typeof raw.ruleVersion === 'string' && raw.ruleVersion.trim()
            ? raw.ruleVersion.trim()
            : CORE_CONTRACT.meta.defaultRuleVersion,
        minScore: typeof raw.minScore === 'number' && Number.isFinite(raw.minScore) ? raw.minScore : 0.35,
      };

      const job = repo!.createJob('crosslink.correlate', actor);
      try {
        repo!.updateJob(job.id, { status: 'running', progress: 25 });
        const records = repo!.listMetadata(query.entityType, false);
        const rawResult = computeCrossLinks(records, query);
        const graphProjection = buildCrossLinkGraphProjection(records, rawResult);
        const result = { ...rawResult, graphProjection };
        const completed = repo!.updateJob(job.id, {
          status: 'completed',
          progress: 100,
          result,
        });
        store.recordAudit({
          event: 'CROSSLINK_EXECUTED',
          actor,
          outcome: 'ALLOWED',
          ip,
          detail: `Correlação ${result.ruleVersion}: ${result.evaluatedRecords} registos, ${result.matchCount} correspondências, ${graphProjection.contestedCount} contestadas, persisted=false (job ${job.id}).`,
        });
        res.status(202).json(envelope(completed));
      } catch (err) {
        const message =
          err instanceof DomainValidationError ? err.message : 'Falha na execução de correlação.';
        const failed = repo!.updateJob(job.id, { status: 'failed', error: message });
        res.status(400).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: message,
          code: err instanceof DomainValidationError ? err.code : 'CORRELATION_FAILED',
          requestId: crypto.randomUUID(),
          job: failed,
        });
      }
    },
  );

  // 15. TaskJob endpoints
  app.get(
    '/api/jobs',
    requirePermission(store, 'jobs:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const limit = Number(req.query.limit ?? 50);
      const jobs = repo!.listJobs(Number.isFinite(limit) ? limit : 50);
      res.json(envelope(jobs, { total: jobs.length }));
    },
  );

  app.get(
    '/api/jobs/:id',
    requirePermission(store, 'jobs:read'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const job = repo!.getJob(req.params.id);
      if (!job) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: 'Tarefa não encontrada.',
          code: 'NOT_FOUND',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      res.json(envelope(job));
    },
  );

  app.post(
    '/api/jobs/:id/cancel',
    requirePermission(store, 'jobs:cancel'),
    requireRepo,
    (req: AuthedRequest, res) => {
      const job = repo!.cancelJob(req.params.id);
      if (!job) {
        res.status(404).json({
          contractVersion: CORE_CONTRACT.meta.contractVersion,
          error: 'Tarefa não encontrada.',
          code: 'NOT_FOUND',
          requestId: crypto.randomUUID(),
        });
        return;
      }
      store.recordAudit({
        event: 'TASKJOB_CANCELLED',
        actor: req.sinseSession!.identifier,
        outcome: 'ALLOWED',
        ip: getClientIp(req),
        detail: `Tarefa ${job.id} no estado ${job.status}.`,
      });
      res.json(envelope(job));
    },
  );

  // 16. Additive OSINT preview & triage routes (isolated from v1 /api/connectors/* contracts)
  registerOsintPreviewRoutes(app, { store, repo });

  // 17. Additive B1 Dossier, Graph & Timeline preview routes (fail-closed)
  registerDossierPreviewRoutes(app, { store, repo });

  // 18. Controlled vertical slice: PDF media reception (EPHEMERAL, fail-closed)
  registerMediaPreviewRoutes(app, { store, repo, mediaService: injectedMediaService });

  // 19. Watchlists & Alerts preview routes (cursor polling, deduplication, live RBAC)
  registerWatchlistRoutes(app, { store, repo });

  // Reject unknown API endpoints with JSON 404
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'Endpoint não encontrado.' });
  });

  // Suppress stack traces and sensitive details from JSON error responses
  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    if (err instanceof AuditLogFailedError) {
      res.status(503).json({
        error: err.message,
        code: AUDIT_LOG_FAILED_CODE,
      });
      return;
    }
    if (err instanceof PermissionsProviderError) {
      res.status(503).json({
        error: err.message,
        code: RBAC_PROVIDER_UNAVAILABLE_CODE,
      });
      return;
    }
    const isSyntaxError =
      err instanceof SyntaxError &&
      typeof (err as { status?: number }).status === 'number' &&
      (err as { status?: number }).status === 400;
    if (isSyntaxError) {
      res.status(400).json({ error: 'Pedido JSON inválido.' });
      return;
    }
    const bodyErr = err as { type?: string; status?: number };
    if (bodyErr?.type === 'entity.too.large' || bodyErr?.status === 413) {
      res.status(413).json({
        error: 'Payload excede o limite máximo permitido.',
        code: 'PAYLOAD_TOO_LARGE',
      });
      return;
    }
    res.status(500).json({ error: 'Erro interno do servidor.' });
  });

  return app;
}

async function startServer() {
  const app = createApp();

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    const assetsDir = path.join(distPath, 'assets');
    const applyNoStore = (res: express.Response) => {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.setHeader('Pragma', 'no-cache');
      res.setHeader('Expires', '0');
    };
    app.use(
      express.static(distPath, {
        index: false,
        setHeaders(res, filePath) {
          if (filePath.endsWith('.html') || filePath.endsWith('version.json') || filePath.endsWith('sw.js')) {
            applyNoStore(res);
          } else if (filePath.startsWith(assetsDir + path.sep)) {
            res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
          }
        },
      }),
    );
    app.get('*', (_req, res) => {
      applyNoStore(res);
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SINSE server running on port ${PORT} (${isProd ? 'production' : 'development'})`);
  });
}

// Only start listener when executed directly (allows unit testing createApp without binding a port)
const isDirectRun =
  typeof process.argv[1] === 'string' &&
  (process.argv[1].endsWith('server.ts') || process.argv[1].endsWith('server.cjs'));

if (isDirectRun) {
  startServer().catch((err) => {
    console.error('Failed to start SINSE server:', err);
    process.exit(1);
  });
}
