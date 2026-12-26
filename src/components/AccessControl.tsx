import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { Lock, RefreshCw, ShieldCheck } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import type { AuthUser, Permission, RoleDefinition, SessionMeta } from '../types/sinse';

interface AccessControlContextValue {
  authenticated: boolean;
  loading: boolean;
  bootstrapRequired: boolean;
  user: AuthUser | null;
  session: SessionMeta | null;
  refreshSession: () => Promise<void>;
  applyAuthenticatedSession: (user: AuthUser, session: SessionMeta) => void;
  logout: () => Promise<void>;
  hasPermission: (permission: Permission) => boolean;
}

const AccessControlContext = createContext<AccessControlContextValue | null>(null);

export function AccessControlProvider({ children }: { children: ReactNode }) {
  const [authenticated, setAuthenticated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [session, setSession] = useState<SessionMeta | null>(null);

  const refreshSession = useCallback(async () => {
    try {
      const data = await apiClient.getSession();
      setAuthenticated(data.authenticated);
      setBootstrapRequired(data.bootstrapRequired);
      setUser(data.authenticated && data.user ? data.user : null);
      setSession(data.authenticated && data.session ? data.session : null);
    } catch {
      setAuthenticated(false);
      setUser(null);
      setSession(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const applyAuthenticatedSession = useCallback((nextUser: AuthUser, nextSession: SessionMeta) => {
    setAuthenticated(true);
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

export function AccessControlView({
  initialTab = 'session',
}: {
  initialTab?: 'session' | 'tear-line';
} = {}) {
  const { authenticated, user, session, hasPermission, refreshSession } = useAccessControl();
  const [activeTab, setActiveTab] = useState<'session' | 'tear-line'>(initialTab);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  const loadRoles = useCallback(async () => {
    if (!authenticated || !hasPermission('access:read')) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getRoles();
      setRoles(data.roles);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar matriz de acesso.');
    } finally {
      setLoading(false);
    }
  }, [authenticated, hasPermission]);

  useEffect(() => {
    void loadRoles();
  }, [loadRoles]);

  if (!authenticated || !user || !session) {
    return (
      <div className="h-full flex flex-col items-center justify-center p-6 text-center text-zinc-400">
        <Lock className="w-5 h-5 mb-2 text-zinc-500" aria-hidden="true" />
        <p className="text-xs">Sessão não autenticada.</p>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] shrink-0 bg-[#121418]">
        <div className="flex items-center gap-1.5 min-w-0">
          <ShieldCheck className="w-3.5 h-3.5 text-[#c9a24b] shrink-0" aria-hidden="true" />
          <button
            type="button"
            onClick={() => setActiveTab('session')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              activeTab === 'session'
                ? 'bg-zinc-800 text-zinc-100'
                : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Sessão &amp; Perfis
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('tear-line')}
            className={`px-2 py-0.5 text-[11px] rounded transition-colors cursor-pointer whitespace-nowrap ${
              activeTab === 'tear-line'
                ? 'bg-zinc-800 text-zinc-100'
                : 'text-zinc-500 hover:text-zinc-300'
            }`}
          >
            Tear-Line &amp; ABAC
          </button>
        </div>
        <button
          type="button"
          onClick={() => {
            void refreshSession();
            void loadRoles();
          }}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer shrink-0"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4">
        {activeTab === 'session' ? (
          <>
            <section className="space-y-1.5 border-b border-[#23262c] pb-4">
              <div className="grid grid-cols-[120px_1fr] gap-y-1.5 items-center text-[11px]">
                <span className="text-zinc-500">Identificador</span>
                <span className="font-mono text-zinc-100">{user.identifier}</span>
                <span className="text-zinc-500">Perfil</span>
                <span className="inline-flex flex-wrap items-center gap-2 text-zinc-200">
                  <span>{user.roleLabel}</span>
                  <span className="inline-flex items-center gap-1 border border-emerald-500/40 bg-emerald-950/60 text-emerald-300 px-2 py-0.5 rounded text-[10px] font-mono tracking-wide uppercase whitespace-nowrap">
                    <ShieldCheck className="w-3 h-3 shrink-0" aria-hidden="true" />
                    SESSÃO VERIFICADA
                  </span>
                </span>
                <span className="text-zinc-500">ID Sessão</span>
                <span className="font-mono text-zinc-400 truncate">{session.id}</span>
                <span className="text-zinc-500">Expira em</span>
                <span className="font-mono text-zinc-400 tabular-nums">
                  {new Date(session.expiresAt).toLocaleString('pt-AO', { hour12: false })}
                </span>
              </div>
            </section>

            <section className="space-y-2">
              <h3 className="text-[11px] font-medium text-zinc-400">Permissões activas</h3>
              <div className="flex flex-wrap gap-1.5">
                {user.permissions.map((perm) => (
                  <span
                    key={perm}
                    className="border border-slate-700/70 bg-slate-900/80 px-2 py-0.5 rounded text-xs font-mono text-zinc-200"
                  >
                    {perm}
                  </span>
                ))}
              </div>
            </section>

            {error && <p className="text-[11px] text-red-400">{error}</p>}

            {roles.length > 0 && (
              <section className="space-y-2 pt-2 border-t border-[#23262c]">
                <h3 className="text-[11px] font-medium text-zinc-400">Matriz de perfis (servidor)</h3>
                <div className="overflow-x-auto">
                  <div className="min-w-[360px] text-[11px]">
                    <div className="grid grid-cols-[140px_1fr] gap-x-3 items-center py-1.5 border-b border-[#23262c] text-zinc-500 font-medium">
                      <span>Perfil</span>
                      <span>Permissões</span>
                    </div>
                    <div>
                      {roles.map((role) => (
                        <div
                          key={role.id}
                          className="grid grid-cols-[140px_1fr] gap-x-3 items-start py-2 border-b border-[#1c1f24] last:border-b-0"
                        >
                          <span className="font-mono text-zinc-200 whitespace-nowrap pt-0.5">
                            {role.id}
                          </span>
                          <div className="flex flex-wrap gap-1.5">
                            {role.permissions.map((perm) => (
                              <span
                                key={`${role.id}-${perm}`}
                                className="border border-slate-700/70 bg-slate-900/80 px-2 py-0.5 rounded text-xs font-mono text-zinc-300"
                              >
                                {perm}
                              </span>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              </section>
            )}
          </>
        ) : (
          <section
            aria-label="Estado Tear-Line e ABAC/MAC"
            className="space-y-3 text-[11px]"
          >
            <div className="p-2.5 border border-[#c9a24b]/35 bg-[#1a160f] rounded text-[#e0bd6d] font-mono flex items-start gap-2">
              <Lock className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1">
                <p className="font-medium">CLEARANCE_PROVIDER_UNCONFIGURED (fail-closed)</p>
                <p className="text-[10px] text-[#e0bd6d]/90">
                  O provedor activo permanece UnconfiguredClearanceProvider(). Toda divulgação acima
                  de PUBLICO e qualquer persistência Tear-Line permanecem bloqueadas (HTTP 503).
                </p>
              </div>
            </div>

            <div className="grid grid-cols-[150px_1fr] gap-y-1.5 font-mono text-[10px] border-b border-[#23262c] pb-3">
              <span className="text-zinc-500">Tecto efectivo</span>
              <span className="text-zinc-100">PUBLICO</span>
              <span className="text-zinc-500">Provedor</span>
              <span className="text-zinc-300">UnconfiguredClearanceProvider()</span>
              <span className="text-zinc-500">Revisão _parse_rows</span>
              <span className="text-zinc-400">ADR pendente (inalterado, fail-closed)</span>
              <span className="text-zinc-500">Escritas persistentes</span>
              <span className="text-zinc-300">HTTP 503 (DOSSIER_STORAGE_NOT_CONFIGURED)</span>
              <span className="text-zinc-500">Divulgação &gt; PUBLICO</span>
              <span className="text-zinc-300">DISCLOSURE_ABOVE_PUBLICO_BLOCKED</span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled
                title="Bloqueado até homologação da migração 0004 e decisão ADR de _parse_rows."
                className="h-7 px-2.5 text-[10px] font-mono border border-[#2c3038] text-zinc-500 bg-zinc-900/60 rounded cursor-not-allowed opacity-60"
              >
                Solicitar divulgação Tear-Line (503)
              </button>
              <button
                type="button"
                disabled
                title="Bloqueado: CLEARANCE_PROVIDER não homologado."
                className="h-7 px-2.5 text-[10px] font-mono border border-[#2c3038] text-zinc-500 bg-zinc-900/60 rounded cursor-not-allowed opacity-60"
              >
                Activar credenciação 0004 (ADR)
              </button>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
