import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { Check, Copy, Lock, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import type { AuthUser, Permission, RoleDefinition, SessionMeta } from '../types/sinse';

interface AccessControlContextValue {
  authenticated: boolean;
  sessionVerified: boolean;
  sessionError: string | null;
  loading: boolean;
  bootstrapRequired: boolean;
  user: AuthUser | null;
  session: SessionMeta | null;
  refreshSession: () => Promise<boolean>;
  applyAuthenticatedSession: (user: AuthUser, session: SessionMeta) => void;
  logout: () => Promise<void>;
  hasPermission: (permission: Permission) => boolean;
}

const AccessControlContext = createContext<AccessControlContextValue | null>(null);

function maskSessionId(sessionId: string): string {
  const trimmed = sessionId.trim();
  if (trimmed.length <= 12) return trimmed;
  return `${trimmed.slice(0, 8)}…${trimmed.slice(-4)}`;
}

function formatServerExpiry(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString('pt-AO', { hour12: false });
}

export function AccessControlProvider({ children }: { children: ReactNode }) {
  const [authenticated, setAuthenticated] = useState(false);
  const [sessionVerified, setSessionVerified] = useState(false);
  const [sessionError, setSessionError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [session, setSession] = useState<SessionMeta | null>(null);

  const refreshSession = useCallback(async (): Promise<boolean> => {
    setSessionError(null);
    try {
      const data = await apiClient.getSession();
      const verified = Boolean(data.authenticated && data.user && data.session);
      setAuthenticated(verified);
      setSessionVerified(verified);
      setBootstrapRequired(data.bootstrapRequired);
      setUser(verified && data.user ? data.user : null);
      setSession(verified && data.session ? data.session : null);
      return verified;
    } catch (err) {
      // Fail-closed: clear any previously cached session state and expose real error
      setAuthenticated(false);
      setSessionVerified(false);
      setUser(null);
      setSession(null);
      setSessionError(err instanceof ApiError ? err.message : 'Falha ao verificar sessão no servidor.');
      return false;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const applyAuthenticatedSession = useCallback((nextUser: AuthUser, nextSession: SessionMeta) => {
    setAuthenticated(true);
    setSessionVerified(true);
    setSessionError(null);
    setBootstrapRequired(false);
    setUser(nextUser);
    setSession(nextSession);
    setLoading(false);
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiClient.logout();
    } finally {
      setAuthenticated(false);
      setSessionVerified(false);
      setSessionError(null);
      setUser(null);
      setSession(null);
      void refreshSession();
    }
  }, [refreshSession]);

  const hasPermission = useCallback(
    (permission: Permission) => {
      if (!authenticated || !user) return false;
      return user.permissions.includes(permission);
    },
    [authenticated, user],
  );

  return (
    <AccessControlContext.Provider
      value={{
        authenticated,
        sessionVerified,
        sessionError,
        loading,
        bootstrapRequired,
        user,
        session,
        refreshSession,
        applyAuthenticatedSession,
        logout,
        hasPermission,
      }}
    >
      {children}
    </AccessControlContext.Provider>
  );
}

export function useAccessControl(): AccessControlContextValue {
  const ctx = useContext(AccessControlContext);
  if (!ctx) {
    throw new Error('useAccessControl deve ser usado dentro de AccessControlProvider.');
  }
  return ctx;
}

export type AccessControlScope = 'operational' | 'admin';

export function resolveAccessControlTab(
  scope: AccessControlScope,
  requestedTab: 'session' | 'tear-line' = 'session',
): 'session' | 'tear-line' {
  return scope === 'operational' ? 'session' : requestedTab;
}

export function AccessControlView({
  initialTab = 'session',
  scope = 'admin',
}: {
  initialTab?: 'session' | 'tear-line';
  scope?: AccessControlScope;
} = {}) {
  const {
    authenticated,
    sessionVerified,
    sessionError,
    user,
    session,
    hasPermission,
    refreshSession,
  } = useAccessControl();

  const effectiveInitialTab = resolveAccessControlTab(scope, initialTab);
  const [activeTab, setActiveTab] = useState<'session' | 'tear-line'>(effectiveInitialTab);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState(false);

  useEffect(() => {
    setActiveTab(resolveAccessControlTab(scope, initialTab));
  }, [scope, initialTab]);

  const loadRoles = useCallback(async () => {
    if (scope === 'operational' || !authenticated || !hasPermission('access:read')) {
      setRoles([]);
      return;
    }
    setError(null);
    try {
      const data = await apiClient.getRoles();
      setRoles(data.roles);
    } catch (err) {
      // Fail-closed: clear stale role matrix on any server failure
      setRoles([]);
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar matriz de perfis.');
    }
  }, [scope, authenticated, hasPermission]);

  const handleRefresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const ok = await refreshSession();
      if (!ok || scope === 'operational') {
        setRoles([]);
        return;
      }
      await loadRoles();
    } finally {
      setLoading(false);
    }
  }, [refreshSession, loadRoles, scope]);

  useEffect(() => {
    if (scope === 'operational' || !authenticated || !hasPermission('access:read')) {
      setRoles([]);
      setError(null);
      return;
    }
    setLoading(true);
    void loadRoles().finally(() => setLoading(false));
  }, [scope, authenticated, hasPermission, loadRoles]);

  const handleCopySessionId = useCallback(async () => {
    if (!session?.id) return;
    try {
      await navigator.clipboard.writeText(session.id);
      setCopiedId(true);
      window.setTimeout(() => setCopiedId(false), 1600);
    } catch {
      setCopiedId(false);
    }
  }, [session?.id]);

  if (!authenticated || !user || !session) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-6 text-center text-zinc-400 gap-2.5">
        {sessionError ? (
          <ShieldAlert className="w-5 h-5 text-red-400" aria-hidden="true" />
        ) : (
          <Lock className="w-5 h-5 text-zinc-500" aria-hidden="true" />
        )}
        <p className="text-xs text-zinc-300">
          {sessionError ? sessionError : 'Sessão não autenticada.'}
        </p>
        <button
          type="button"
          onClick={() => void handleRefresh()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] border border-[#2c3038] text-zinc-300 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>
    );
  }

  const activeError = sessionError ?? error;

  const effectiveTab = resolveAccessControlTab(scope, activeTab);

  return (
    <div
      className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden bg-[#0e0f12]"
      data-access-scope={scope}
    >
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] shrink-0 bg-[#111215]">
        {scope === 'operational' ? (
          <span className="font-mono text-[10px] text-zinc-400 whitespace-nowrap">
            Sessão actual · permissões efectivas (só leitura)
          </span>
        ) : (
          <div className="flex items-center gap-2 min-w-0">
            <button
              type="button"
              onClick={() => setActiveTab('session')}
              className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
                effectiveTab === 'session'
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-500 hover:text-zinc-300'
              }`}
            >
              Access Control
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('tear-line')}
              className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
                effectiveTab === 'tear-line'
                  ? 'bg-zinc-800 text-zinc-100'
                  : 'text-zinc-500 hover:text-zinc-300'
              }`}
            >
              Tear-Line &amp; ABAC
            </button>
          </div>
        )}

        <button
          type="button"
          onClick={() => void handleRefresh()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer shrink-0 disabled:opacity-50"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-5 text-[11px]">
        {effectiveTab === 'session' ? (
          <>
            {/* Bloco 1 — Sessão actual */}
            <section aria-label="Sessão actual" className="space-y-2 border-b border-[#23262c] pb-4">
              <h3 className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Sessão actual
              </h3>
              <dl className="grid grid-cols-[130px_1fr] gap-y-1.5 gap-x-3 items-center">
                <dt className="text-zinc-500">Identificador</dt>
                <dd className="font-mono text-zinc-100 break-all">{user.identifier}</dd>

                <dt className="text-zinc-500">Perfil</dt>
                <dd className="text-zinc-200">
                  {user.roleLabel}{' '}
                  <span className="font-mono text-zinc-500">({user.role})</span>
                </dd>

                <dt className="text-zinc-500">Estado</dt>
                <dd className="font-mono text-[11px]">
                  {sessionVerified ? (
                    <span className="text-emerald-400">Sessão verificada</span>
                  ) : (
                    <span className="text-amber-300">Por verificar no servidor</span>
                  )}
                </dd>

                <dt className="text-zinc-500">ID da sessão</dt>
                <dd className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-zinc-300 tabular-nums" title={session.id}>
                    {maskSessionId(session.id)}
                  </span>
                  <button
                    type="button"
                    onClick={() => void handleCopySessionId()}
                    aria-label="Copiar ID da sessão"
                    className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-mono text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 border border-[#23262c] rounded transition-colors cursor-pointer shrink-0"
                  >
                    {copiedId ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                        <span>Copiado</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" aria-hidden="true" />
                        <span>Copiar</span>
                      </>
                    )}
                  </button>
                </dd>

                <dt className="text-zinc-500">Expiração</dt>
                <dd className="font-mono text-zinc-300 tabular-nums">
                  {formatServerExpiry(session.expiresAt)}
                </dd>
              </dl>
            </section>

            {/* Bloco 2 — Permissões activas (não editável) */}
            <section
              aria-label="Permissões activas"
              className="space-y-2 border-b border-[#23262c] pb-4"
            >
              <h3 className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                Permissões activas — não editável
              </h3>
              <p className="font-mono text-[11px] leading-relaxed text-zinc-200 break-words">
                {user.permissions.length > 0 ? user.permissions.join(' · ') : '—'}
              </p>
            </section>

            {/* Bloco 3 — Matriz de perfis do servidor (apenas escopo administrativo) */}
            {scope === 'admin' && (
              <section aria-label="Matriz de perfis do servidor" className="space-y-2">
                <h3 className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                  Matriz de perfis do servidor
                </h3>

                {activeError && (
                  <p role="alert" className="text-[11px] text-red-400 font-mono">
                    {activeError}
                  </p>
                )}

                {!hasPermission('access:read') ? (
                  <p className="text-[11px] text-zinc-500">
                    Leitura da matriz completa requer permissão{' '}
                    <span className="font-mono text-zinc-400">access:read</span>.
                  </p>
                ) : roles.length > 0 ? (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[420px] border-collapse text-left text-[11px]">
                      <thead>
                        <tr className="border-b border-[#23262c] text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                          <th className="py-1.5 pr-3 font-medium whitespace-nowrap">Perfil</th>
                          <th className="py-1.5 pr-3 font-medium whitespace-nowrap">Designação</th>
                          <th className="py-1.5 font-medium">Permissões</th>
                        </tr>
                      </thead>
                      <tbody>
                        {roles.map((role) => (
                          <tr
                            key={role.id}
                            className="border-b border-[#1b1e24] last:border-b-0 align-top"
                          >
                            <td className="py-2 pr-3 font-mono text-zinc-100 whitespace-nowrap">
                              {role.id}
                            </td>
                            <td className="py-2 pr-3 text-zinc-400 whitespace-nowrap">
                              {role.label}
                            </td>
                            <td className="py-2 font-mono text-zinc-300 leading-relaxed break-words">
                              {role.permissions.join(' · ')}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : !loading && !activeError ? (
                  <p className="text-[11px] text-zinc-500 font-mono">Sem dados devolvidos pela API.</p>
                ) : null}
              </section>
            )}
          </>
        ) : (
          <section aria-label="Estado Tear-Line e ABAC/MAC" className="space-y-3 text-[11px]">
            <p className="font-mono text-[#e0bd6d] border-b border-[#23262c] pb-2.5">
              CLEARANCE_PROVIDER_UNCONFIGURED (fail-closed) — divulgação acima de PUBLICO e
              persistência Tear-Line bloqueadas (HTTP 503).
            </p>

            <dl className="grid grid-cols-[160px_1fr] gap-y-1.5 gap-x-3 font-mono text-[10px] border-b border-[#23262c] pb-3">
              <dt className="text-zinc-500">Tecto efectivo</dt>
              <dd className="text-zinc-100">PUBLICO</dd>
              <dt className="text-zinc-500">Provedor</dt>
              <dd className="text-zinc-300">UnconfiguredClearanceProvider()</dd>
              <dt className="text-zinc-500">Revisão _parse_rows</dt>
              <dd className="text-zinc-400">ADR pendente (inalterado, fail-closed)</dd>
              <dt className="text-zinc-500">Escritas persistentes</dt>
              <dd className="text-zinc-300">HTTP 503 (DOSSIER_STORAGE_NOT_CONFIGURED)</dd>
              <dt className="text-zinc-500">Divulgação &gt; PUBLICO</dt>
              <dd className="text-zinc-300">DISCLOSURE_ABOVE_PUBLICO_BLOCKED</dd>
            </dl>

            <p className="text-[10px] font-mono text-zinc-500">
              Modo estritamente isolado de leitura. Nenhuma acção de mutação ou exportação
              disponível.
            </p>
          </section>
        )}
      </div>
    </div>
  );
}
