import { apiClient } from './client';

/**
 * Single deterministic URL normalization rule for Local, Preview, and Production.
 * Strips trailing slashes, rejects non-http(s) absolute URLs, and returns ''
 * when unset or matching the current browser origin (avoiding redundant CORS).
 */
export function normalizeBaseUrl(raw: string | null | undefined): string {
  const cleaned = typeof raw === 'string' ? raw.trim().replace(/\/+$/, '') : '';
  if (!cleaned) return '';
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned);
      const pathname = parsed.pathname.replace(/\/+$/, '');
      return `${parsed.origin}${pathname === '/' ? '' : pathname}`;
    } catch {
      return '';
    }
  }
  return '';
}

const PREVIEW_HOST_PATTERN = /^ais-(?:dev|pre)-[a-z0-9.-]+\.run\.app$/i;

function isCoLocatedPreviewOrigin(origin: string): boolean {
  if (!origin) return false;
  try {
    return PREVIEW_HOST_PATTERN.test(new URL(origin).hostname);
  } catch {
    return false;
  }
}

export function resolveApiBaseUrl(options?: {
  envApiUrl?: string | null;
  currentOrigin?: string | null;
}): string {
  const rawEnv =
    options?.envApiUrl !== undefined
      ? options.envApiUrl
      : typeof import.meta !== 'undefined' && typeof import.meta.env?.VITE_API_URL === 'string'
        ? import.meta.env.VITE_API_URL
        : '';
  const normalized = normalizeBaseUrl(rawEnv);
  if (!normalized) return '';

  const pageOrigin =
    options?.currentOrigin !== undefined
      ? normalizeBaseUrl(options.currentOrigin)
      : typeof window !== 'undefined' && window.location?.origin
        ? normalizeBaseUrl(window.location.origin)
        : '';

  if (pageOrigin && normalized === pageOrigin) {
    return '';
  }
  // Keep co-located AI Studio preview runtimes bound to their local Express preview server (/api/*)
  // even when VITE_API_URL is set to the remote production API in shared environment Secrets.
  if (isCoLocatedPreviewOrigin(pageOrigin)) {
    return '';
  }
  return normalized;
}

export function buildApiUrl(path: string, baseUrl?: string): string {
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  const resolvedBase = baseUrl !== undefined ? normalizeBaseUrl(baseUrl) : resolveApiBaseUrl();
  return resolvedBase ? `${resolvedBase}${normalizedPath}` : normalizedPath;
}

export type BackendRuntime = 'node-preview' | 'fastapi-postgresql' | 'unknown';

export interface RouteSupport {
  fastapiConnectors: boolean;
  fastapiOsintAndTriage: boolean;
  fastapiDossiers: boolean;
  fastapiGeoCatalog: boolean;
  fastapiWatchlists: boolean;
  expressPreviewOsint: boolean;
  expressPreviewDossiers: boolean;
  expressPreviewWatchlists: boolean;
}

export interface RouteSpec {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: string;
}

/**
 * Canonical route ownership matrix between FastAPI (backend/app/main.py)
 * and Express Preview (server.ts + server/connectorsPreview.ts + server/dossiersPreview.ts).
 * Path parameters are normalized to ":param" for runtime-agnostic contract checks.
 */
export const ROUTE_OWNERSHIP_MATRIX: {
  readonly shared: readonly RouteSpec[];
  readonly fastapiOnly: readonly RouteSpec[];
  readonly expressOnly: readonly RouteSpec[];
} = {
  shared: [
    { method: 'DELETE', path: '/api/metadata/:param' },
    { method: 'GET', path: '/api/access/roles' },
    { method: 'GET', path: '/api/audit' },
    { method: 'GET', path: '/api/auth/session' },
    { method: 'GET', path: '/api/commands' },
    { method: 'GET', path: '/api/contracts/core.v1' },
    { method: 'GET', path: '/api/documents' },
    { method: 'GET', path: '/api/documents/:param' },
    { method: 'GET', path: '/api/health' },
    { method: 'GET', path: '/api/jobs' },
    { method: 'GET', path: '/api/jobs/:param' },
    { method: 'GET', path: '/api/media' },
    { method: 'GET', path: '/api/media/:param' },
    { method: 'GET', path: '/api/metadata' },
    { method: 'GET', path: '/api/metadata/:param' },
    { method: 'GET', path: '/api/metadata/:param/history' },
    { method: 'GET', path: '/api/metadata/:param/versions' },
    { method: 'GET', path: '/api/search' },
    { method: 'GET', path: '/api/system/status' },
    { method: 'PATCH', path: '/api/metadata/:param' },
    { method: 'POST', path: '/api/auth/bootstrap' },
    { method: 'POST', path: '/api/auth/identify' },
    { method: 'POST', path: '/api/auth/login' },
    { method: 'POST', path: '/api/auth/logout' },
    { method: 'POST', path: '/api/cross-link/query' },
    { method: 'POST', path: '/api/jobs/:param/cancel' },
    { method: 'POST', path: '/api/media/:param/promote' },
    { method: 'POST', path: '/api/media/ingest' },
    { method: 'POST', path: '/api/metadata' },
    { method: 'POST', path: '/api/metadata/correlate' },
    { method: 'PUT', path: '/api/metadata/:param' },
  ],
  fastapiOnly: [
    { method: 'GET', path: '/api/connectors/osint/status' },
    { method: 'GET', path: '/api/connectors/status' },
    { method: 'GET', path: '/api/dossiers' },
    { method: 'GET', path: '/api/dossiers/:param' },
    { method: 'GET', path: '/api/dossiers/:param/briefing.pdf' },
    { method: 'GET', path: '/api/geo/catalog' },
    { method: 'GET', path: '/api/triage' },
    { method: 'GET', path: '/api/watchlists' },
    { method: 'GET', path: '/api/watchlists/:param' },
    { method: 'GET', path: '/api/watchlists/alerts' },
    { method: 'PATCH', path: '/api/dossiers/:param' },
    { method: 'PATCH', path: '/api/watchlists/:param' },
    { method: 'POST', path: '/api/connectors/:param/query' },
    { method: 'POST', path: '/api/connectors/osint/:param/query' },
    { method: 'POST', path: '/api/dossiers' },
    { method: 'POST', path: '/api/dossiers/:param/artifacts' },
    { method: 'POST', path: '/api/dossiers/:param/compartments' },
    { method: 'POST', path: '/api/dossiers/:param/edges' },
    { method: 'POST', path: '/api/dossiers/:param/nodes' },
    { method: 'POST', path: '/api/dossiers/:param/nodes/:param/artifacts' },
    { method: 'POST', path: '/api/dossiers/:param/timeline' },
    { method: 'POST', path: '/api/triage' },
    { method: 'POST', path: '/api/triage/:param/discard' },
    { method: 'POST', path: '/api/triage/:param/promote' },
    { method: 'POST', path: '/api/watchlists' },
    { method: 'POST', path: '/api/watchlists/:param/evaluate' },
    { method: 'POST', path: '/api/watchlists/:param/toggle' },
    { method: 'POST', path: '/api/watchlists/alerts/:param/ack' },
  ],
  expressOnly: [
    { method: 'GET', path: '/api/preview/dossiers' },
    { method: 'GET', path: '/api/preview/osint/status' },
    { method: 'GET', path: '/api/preview/triage' },
    { method: 'GET', path: '/api/preview/watchlists' },
    { method: 'GET', path: '/api/preview/watchlists/:param' },
    { method: 'GET', path: '/api/preview/watchlists/alerts' },
    { method: 'PATCH', path: '/api/preview/watchlists/:param' },
    { method: 'POST', path: '/api/preview/dossiers' },
    { method: 'POST', path: '/api/preview/osint/:param/query' },
    { method: 'POST', path: '/api/preview/triage/:param/discard' },
    { method: 'POST', path: '/api/preview/triage/:param/promote' },
    { method: 'POST', path: '/api/preview/watchlists' },
    { method: 'POST', path: '/api/preview/watchlists/:param/evaluate' },
    { method: 'POST', path: '/api/preview/watchlists/:param/toggle' },
    { method: 'POST', path: '/api/preview/watchlists/alerts/:param/ack' },
  ],
};

export function classifyBackendRuntime(rawRuntime: string | null | undefined): BackendRuntime {
  if (rawRuntime === 'node-preview') return 'node-preview';
  if (rawRuntime === 'fastapi-postgresql') return 'fastapi-postgresql';
  return 'unknown';
}

export function resolveRouteSupport(runtime: BackendRuntime): RouteSupport {
  return {
    fastapiConnectors: runtime === 'fastapi-postgresql',
    fastapiOsintAndTriage: runtime === 'fastapi-postgresql',
    fastapiDossiers: runtime === 'fastapi-postgresql',
    fastapiGeoCatalog: runtime === 'fastapi-postgresql',
    fastapiWatchlists: runtime === 'fastapi-postgresql',
    expressPreviewOsint: runtime === 'node-preview',
    expressPreviewDossiers: runtime === 'node-preview',
    expressPreviewWatchlists: runtime === 'node-preview',
  };
}

let cachedRuntime: BackendRuntime | null = null;
let inflightRuntime: Promise<BackendRuntime> | null = null;

export function getCachedBackendRuntime(): BackendRuntime | null {
  return cachedRuntime;
}

/**
 * Resolves the active backend runtime via GET /api/system/status.
 * Caches known runtimes ('node-preview' | 'fastapi-postgresql').
 * Fails closed to 'unknown' on errors without caching the failure permanently.
 */
export async function fetchBackendRuntime(options?: {
  forceRefresh?: boolean;
}): Promise<BackendRuntime> {
  const forceRefresh = Boolean(options?.forceRefresh);
  if (!forceRefresh && cachedRuntime && cachedRuntime !== 'unknown') {
    return cachedRuntime;
  }
  if (!forceRefresh && inflightRuntime) {
    return inflightRuntime;
  }

  const request = apiClient
    .getSystemStatus()
    .then((status) => {
      const detected = classifyBackendRuntime(status?.runtime);
      if (detected !== 'unknown') {
        cachedRuntime = detected;
      }
      return detected;
    })
    .catch(() => 'unknown' as BackendRuntime)
    .finally(() => {
      if (inflightRuntime === request) {
        inflightRuntime = null;
      }
    });

  inflightRuntime = request;
  return request;
}

export function resetRuntimeCacheForTests(): void {
  cachedRuntime = null;
  inflightRuntime = null;
}
