export interface VersionManifest {
  app: 'sinse';
  buildId: string;
  builtAt?: string;
}

export interface ReloadAttempt {
  buildId: string;
  at: number;
}

export interface ReloadHistoryState {
  attempts: ReloadAttempt[];
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export interface EditableCheckInput {
  visibilityState: string;
  activeElement: {
    tagName?: string;
    type?: string;
    isContentEditable?: boolean;
    value?: string;
  } | null;
  lastInputAt: number;
  now: number;
  idleGraceMs?: number;
}

export interface AutoUpdateOptions {
  currentBuildId?: string;
  manifestUrl?: string;
  healthUrl?: string;
  initialDelayMs?: number;
  pollIntervalMs?: number;
  healthPollIntervalMs?: number;
  pendingRetryMs?: number;
  idleGraceMs?: number;
  reloadCooldownMs?: number;
  maxAttemptsWindowMs?: number;
  maxAttempts?: number;
  requestTimeoutMs?: number;
  channelName?: string;
  fetchImpl?: typeof fetch;
  storage?: StorageLike | null;
  onReload?: () => Promise<void> | void;
}

export const AUTO_UPDATE_STORAGE_KEY = 'sinse.autoUpdate.history';
export const AUTO_UPDATE_CHANNEL_NAME = 'sinse.auto-update';
export const DEFAULT_POLL_INTERVAL_MS = 30_000;
export const DEFAULT_HEALTH_POLL_INTERVAL_MS = 120_000;
export const DEFAULT_INITIAL_DELAY_MS = 4_000;
export const DEFAULT_PENDING_RETRY_MS = 2_000;
export const DEFAULT_IDLE_GRACE_MS = 15_000;
export const DEFAULT_RELOAD_COOLDOWN_MS = 60_000;
export const DEFAULT_MAX_ATTEMPTS_WINDOW_MS = 300_000;
export const DEFAULT_MAX_ATTEMPTS = 2;
export const DEFAULT_REQUEST_TIMEOUT_MS = 5_000;

const SAFE_BUILD_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,80}$/;
const NON_TEXT_INPUT_TYPES = new Set([
  'button',
  'submit',
  'reset',
  'checkbox',
  'radio',
  'file',
  'hidden',
  'range',
  'color',
  'image',
]);

export function getEmbeddedBuildId(): string {
  if (typeof __SINSE_BUILD_ID__ === 'string' && __SINSE_BUILD_ID__.trim()) {
    return __SINSE_BUILD_ID__.trim();
  }
  return 'dev';
}

export function isSafeVersionManifest(raw: unknown): VersionManifest | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const candidate = raw as Record<string, unknown>;
  if (candidate.app !== 'sinse') return null;
  if (typeof candidate.buildId !== 'string') return null;
  const buildId = candidate.buildId.trim();
  if (!SAFE_BUILD_ID_PATTERN.test(buildId)) return null;
  return {
    app: 'sinse',
    buildId,
    builtAt: typeof candidate.builtAt === 'string' ? candidate.builtAt : undefined,
  };
}

export function hasBuildChanged(currentBuildId: string, remoteBuildId: string): boolean {
  const current = currentBuildId.trim();
  const remote = remoteBuildId.trim();
  if (!current || !remote) return false;
  if (current === 'dev' || remote === 'dev') return false;
  return current !== remote;
}

export function extractApiContractVersion(raw: unknown): string | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const candidate = raw as Record<string, unknown>;
  if (typeof candidate.apiContractVersion !== 'string') return null;
  const version = candidate.apiContractVersion.trim();
  return SAFE_BUILD_ID_PATTERN.test(version) ? version : null;
}

function readHistory(storage: StorageLike | null, now: number, windowMs: number): ReloadAttempt[] {
  if (!storage) return [];
  try {
    const raw = storage.getItem(AUTO_UPDATE_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Partial<ReloadHistoryState>;
    if (!Array.isArray(parsed.attempts)) return [];
    return parsed.attempts.filter(
      (entry): entry is ReloadAttempt =>
        Boolean(entry) &&
        typeof entry.buildId === 'string' &&
        typeof entry.at === 'number' &&
        Number.isFinite(entry.at) &&
        now - entry.at <= windowMs &&
        entry.at <= now + 5_000,
    );
  } catch {
    return [];
  }
}

export function canAttemptReload(
  storage: StorageLike | null,
  targetBuildId: string,
  now: number,
  cooldownMs = DEFAULT_RELOAD_COOLDOWN_MS,
  windowMs = DEFAULT_MAX_ATTEMPTS_WINDOW_MS,
  maxAttempts = DEFAULT_MAX_ATTEMPTS,
): boolean {
  const recent = readHistory(storage, now, windowMs);
  if (recent.length >= maxAttempts) return false;
  return !recent.some(
    (entry) => entry.buildId === targetBuildId && now - entry.at < cooldownMs,
  );
}

export function recordReloadAttempt(
  storage: StorageLike | null,
  targetBuildId: string,
  now: number,
  windowMs = DEFAULT_MAX_ATTEMPTS_WINDOW_MS,
): void {
  if (!storage) return;
  try {
    const recent = readHistory(storage, now, windowMs);
    recent.push({ buildId: targetBuildId, at: now });
    storage.setItem(AUTO_UPDATE_STORAGE_KEY, JSON.stringify({ attempts: recent }));
  } catch {
    // ignore quota / privacy mode storage errors
  }
}

function isEditableElement(el: EditableCheckInput['activeElement']): boolean {
  if (!el) return false;
  if (el.isContentEditable) return true;
  const tag = (el.tagName ?? '').toUpperCase();
  if (tag === 'TEXTAREA' || tag === 'SELECT') return true;
  if (tag === 'INPUT') {
    const inputType = (el.type ?? 'text').toLowerCase();
    return !NON_TEXT_INPUT_TYPES.has(inputType);
  }
  return false;
}

export function shouldDeferReload(input: EditableCheckInput): boolean {
  const idleGraceMs = input.idleGraceMs ?? DEFAULT_IDLE_GRACE_MS;
  if (input.lastInputAt > 0 && input.now - input.lastInputAt < idleGraceMs) {
    return true;
  }
  const focusedEditable = isEditableElement(input.activeElement);
  if (!focusedEditable) return false;
  if (input.visibilityState === 'hidden') {
    const value = typeof input.activeElement?.value === 'string' ? input.activeElement.value : '';
    return value.trim().length > 0;
  }
  return true;
}

async function clearStaleCachesAndWorkers(): Promise<void> {
  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
    try {
      const registrations = await navigator.serviceWorker.getRegistrations();
      await Promise.allSettled(registrations.map((reg) => reg.unregister()));
    } catch {
      // ignore unsupported or restricted contexts
    }
  }
  if (typeof window !== 'undefined' && 'caches' in window) {
    try {
      const keys = await window.caches.keys();
      await Promise.allSettled(keys.map((key) => window.caches.delete(key)));
    } catch {
      // ignore unsupported or restricted contexts
    }
  }
}

async function performSilentHardReload(
  fetchImpl: typeof fetch,
  timeoutMs: number,
): Promise<void> {
  await clearStaleCachesAndWorkers();
  if (typeof window === 'undefined') return;

  const pageUrl = window.location.href.split('#')[0];
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    await fetchImpl(pageUrl, {
      method: 'GET',
      cache: 'reload',
      credentials: 'same-origin',
      headers: {
        'Cache-Control': 'no-cache',
        Pragma: 'no-cache',
      },
      signal: controller.signal,
    });
  } catch {
    // proceed to standard reload even if pre-refresh fetch fails
  } finally {
    globalThis.clearTimeout(timer);
  }

  window.location.reload();
}

function resolveDefaultHealthUrl(): string {
  const apiBase =
    typeof import.meta !== 'undefined' && typeof import.meta.env?.VITE_API_URL === 'string'
      ? import.meta.env.VITE_API_URL.trim().replace(/\/+$/, '')
      : '';
  return apiBase ? `${apiBase}/api/health` : '/api/health';
}

function appendCacheBuster(url: string, nonce: number): string {
  const sep = url.includes('?') ? '&' : '?';
  return `${url}${sep}_=${nonce}`;
}

async function fetchJsonNoStore(
  fetchImpl: typeof fetch,
  url: string,
  timeoutMs: number,
  credentials: RequestCredentials,
  includeCacheHeaders: boolean,
): Promise<unknown | null> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(appendCacheBuster(url, Date.now()), {
      method: 'GET',
      cache: 'no-store',
      credentials,
      ...(includeCacheHeaders
        ? {
            headers: {
              'Cache-Control': 'no-cache',
              Pragma: 'no-cache',
            },
          }
        : {}),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export interface AutoUpdateController {
  checkNow(reason?: string): Promise<boolean>;
  stop(): void;
  getPendingTarget(): string | null;
}

export function createAutoUpdateController(options: AutoUpdateOptions = {}): AutoUpdateController {
  const currentBuildId = options.currentBuildId ?? getEmbeddedBuildId();
  const manifestUrl = options.manifestUrl ?? '/version.json';
  const healthUrl = options.healthUrl ?? resolveDefaultHealthUrl();
  const initialDelayMs = options.initialDelayMs ?? DEFAULT_INITIAL_DELAY_MS;
  const pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const healthPollIntervalMs = options.healthPollIntervalMs ?? DEFAULT_HEALTH_POLL_INTERVAL_MS;
  const pendingRetryMs = options.pendingRetryMs ?? DEFAULT_PENDING_RETRY_MS;
  const idleGraceMs = options.idleGraceMs ?? DEFAULT_IDLE_GRACE_MS;
  const cooldownMs = options.reloadCooldownMs ?? DEFAULT_RELOAD_COOLDOWN_MS;
  const windowMs = options.maxAttemptsWindowMs ?? DEFAULT_MAX_ATTEMPTS_WINDOW_MS;
  const maxAttempts = options.maxAttempts ?? DEFAULT_MAX_ATTEMPTS;
  const requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const channelName = options.channelName ?? AUTO_UPDATE_CHANNEL_NAME;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const storage: StorageLike | null =
    options.storage !== undefined
      ? options.storage
      : typeof window !== 'undefined'
        ? (() => {
            try {
              return window.sessionStorage;
            } catch {
              return null;
            }
          })()
        : null;

  let stopped = false;
  let inFlight = false;
  let reloading = false;
  let lastInputAt = 0;
  let lastHealthCheckAt = 0;
  let baselineContractVersion: string | null = null;
  let pendingTarget: string | null = null;
  let pendingTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
  let initialTimer: ReturnType<typeof globalThis.setTimeout> | null = null;
  let pollTimer: ReturnType<typeof globalThis.setInterval> | null = null;
  let channel: BroadcastChannel | null = null;

  const isDevMode = !currentBuildId || currentBuildId === 'dev';

  const broadcastTarget = (targetBuildId: string) => {
    try {
      channel?.postMessage({ type: 'sinse:new-build', buildId: targetBuildId });
    } catch {
      // ignore closed channel errors
    }
  };

  const clearPendingTimer = () => {
    if (pendingTimer !== null) {
      globalThis.clearTimeout(pendingTimer);
      pendingTimer = null;
    }
  };

  const runReload = async (targetId: string) => {
    if (stopped || reloading) return;
    if (typeof navigator !== 'undefined' && navigator.onLine === false) return;

    const now = Date.now();
    if (!canAttemptReload(storage, targetId, now, cooldownMs, windowMs, maxAttempts)) {
      pendingTarget = null;
      clearPendingTimer();
      return;
    }

    reloading = true;
    clearPendingTimer();
    recordReloadAttempt(storage, targetId, now, windowMs);

    try {
      if (options.onReload) {
        await options.onReload();
      } else {
        await performSilentHardReload(fetchImpl, requestTimeoutMs);
      }
    } finally {
      reloading = false;
    }
  };

  const evaluatePendingReload = () => {
    if (stopped || !pendingTarget || reloading) return;
    if (typeof navigator !== 'undefined' && navigator.onLine === false) return;

    const doc = typeof document !== 'undefined' ? document : null;
    const active = doc?.activeElement as EditableCheckInput['activeElement'] | null;
    const deferred = shouldDeferReload({
      visibilityState: doc?.visibilityState ?? 'visible',
      activeElement: active,
      lastInputAt,
      now: Date.now(),
      idleGraceMs,
    });

    if (deferred) {
      clearPendingTimer();
      pendingTimer = globalThis.setTimeout(evaluatePendingReload, pendingRetryMs);
      return;
    }

    void runReload(pendingTarget);
  };

  const scheduleTargetUpdate = (targetId: string, broadcast: boolean) => {
    if (stopped || isDevMode) return;
    if (!canAttemptReload(storage, targetId, Date.now(), cooldownMs, windowMs, maxAttempts)) {
      return;
    }
    pendingTarget = targetId;
    if (broadcast) broadcastTarget(targetId);
    evaluatePendingReload();
  };

  const checkHealthContract = async (force: boolean): Promise<string | null> => {
    if (!healthUrl) return null;
    const now = Date.now();
    if (!force && now - lastHealthCheckAt < healthPollIntervalMs) return null;
    lastHealthCheckAt = now;

    const isCrossOrigin =
      typeof window !== 'undefined' &&
      /^https?:\/\//i.test(healthUrl) &&
      !healthUrl.startsWith(window.location.origin);

    const payload = await fetchJsonNoStore(
      fetchImpl,
      healthUrl,
      requestTimeoutMs,
      isCrossOrigin ? 'omit' : 'same-origin',
      !isCrossOrigin,
    );
    const version = extractApiContractVersion(payload);
    if (!version) return null;
    if (baselineContractVersion === null) {
      baselineContractVersion = version;
      return null;
    }
    if (version !== baselineContractVersion) {
      return `contract:${version}`;
    }
    return null;
  };

  const checkNow = async (reason = 'manual'): Promise<boolean> => {
    if (stopped || isDevMode || inFlight || reloading) return false;
    if (typeof navigator !== 'undefined' && navigator.onLine === false) return false;

    inFlight = true;
    try {
      const manifestRaw = await fetchJsonNoStore(
        fetchImpl,
        manifestUrl,
        requestTimeoutMs,
        'same-origin',
        true,
      );
      const manifest = isSafeVersionManifest(manifestRaw);
      if (manifest && hasBuildChanged(currentBuildId, manifest.buildId)) {
        scheduleTargetUpdate(manifest.buildId, true);
        return true;
      }

      const forceHealth = reason === 'boot' || reason === 'visibility' || reason === 'online';
      const contractTarget = await checkHealthContract(forceHealth);
      if (contractTarget) {
        scheduleTargetUpdate(contractTarget, true);
        return true;
      }
      return false;
    } finally {
      inFlight = false;
    }
  };

  const onInputActivity = () => {
    lastInputAt = Date.now();
  };

  const onFocusOut = () => {
    if (pendingTarget) evaluatePendingReload();
  };

  const onVisibilityChange = () => {
    if (typeof document === 'undefined') return;
    if (document.visibilityState === 'hidden') {
      if (pendingTarget) evaluatePendingReload();
      return;
    }
    if (document.visibilityState === 'visible') {
      void checkNow('visibility');
    }
  };

  const onPageShow = () => {
    void checkNow('pageshow');
  };

  const onFocus = () => {
    void checkNow('focus');
  };

  const onOnline = () => {
    if (pendingTarget) {
      evaluatePendingReload();
    }
    void checkNow('online');
  };

  const onPreloadError = () => {
    void checkNow('preload-error').then((found) => {
      if (!found && !isDevMode) {
        scheduleTargetUpdate(`preload:${currentBuildId}`, false);
      }
    });
  };

  if (!isDevMode && typeof window !== 'undefined' && typeof document !== 'undefined') {
    document.addEventListener('input', onInputActivity, { passive: true, capture: true });
    document.addEventListener('keydown', onInputActivity, { passive: true, capture: true });
    document.addEventListener('focusout', onFocusOut, { passive: true, capture: true });
    document.addEventListener('visibilitychange', onVisibilityChange);
    window.addEventListener('pageshow', onPageShow);
    window.addEventListener('focus', onFocus);
    window.addEventListener('online', onOnline);
    window.addEventListener('vite:preloadError', onPreloadError as EventListener);

    if (typeof BroadcastChannel !== 'undefined') {
      try {
        channel = new BroadcastChannel(channelName);
        channel.onmessage = (event: MessageEvent) => {
          const data = event.data as { type?: unknown; buildId?: unknown } | null;
          if (
            data &&
            data.type === 'sinse:new-build' &&
            typeof data.buildId === 'string' &&
            SAFE_BUILD_ID_PATTERN.test(data.buildId) &&
            data.buildId !== currentBuildId
          ) {
            scheduleTargetUpdate(data.buildId, false);
          }
        };
      } catch {
        channel = null;
      }
    }

    initialTimer = globalThis.setTimeout(() => {
      void checkNow('boot');
    }, initialDelayMs);

    pollTimer = globalThis.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void checkNow('poll');
      }
    }, pollIntervalMs);
  }

  return {
    checkNow,
    getPendingTarget: () => pendingTarget,
    stop() {
      stopped = true;
      clearPendingTimer();
      if (initialTimer !== null) {
        globalThis.clearTimeout(initialTimer);
        initialTimer = null;
      }
      if (pollTimer !== null) {
        globalThis.clearInterval(pollTimer);
        pollTimer = null;
      }
      if (typeof window !== 'undefined' && typeof document !== 'undefined') {
        document.removeEventListener('input', onInputActivity, true);
        document.removeEventListener('keydown', onInputActivity, true);
        document.removeEventListener('focusout', onFocusOut, true);
        document.removeEventListener('visibilitychange', onVisibilityChange);
        window.removeEventListener('pageshow', onPageShow);
        window.removeEventListener('focus', onFocus);
        window.removeEventListener('online', onOnline);
        window.removeEventListener('vite:preloadError', onPreloadError as EventListener);
      }
      try {
        channel?.close();
      } catch {
        // ignore
      }
      channel = null;
    },
  };
}

let activeController: AutoUpdateController | null = null;

export function startAutoUpdate(options?: AutoUpdateOptions): AutoUpdateController {
  if (activeController) return activeController;
  activeController = createAutoUpdateController(options);
  return activeController;
}
