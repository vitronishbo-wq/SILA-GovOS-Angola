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

export function AccessControlView() {
  const { authenticated, user, session, hasPermission, refreshSession } = useAccessControl();
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
    <div className="h-full flex flex-col text-xs text-zinc-200 sinse-scroll overflow-y-auto">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c]">
        <div className="flex items-center gap-2 text-zinc-300">
          <ShieldCheck className="w-3.5 h-3.5 text-[#c9a24b]" aria-hidden="true" />
          <span className="font-medium">Sessão e Permissões</span>
        </div>
        <button
          type="button"
          onClick={() => {
            void refreshSession();
            void loadRoles();
          }}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="p-4 space-y-4">
        <section className="space-y-1.5 border-b border-[#23262c] pb-4">
          <div className="grid grid-cols-[120px_1fr] gap-y-1.5 text-[11px]">
            <span className="text-zinc-500">Identificador</span>
            <span className="font-mono text-zinc-100">{user.identifier}</span>
            <span className="text-zinc-500">Perfil</span>
            <span className="text-zinc-200">{user.roleLabel}</span>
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
          <div className="flex flex-wrap gap-x-3 gap-y-1 font-mono text-[11px] text-zinc-200">
            {user.permissions.map((perm, idx) => (
              <span key={perm} className="inline-flex items-center gap-2">
                {idx > 0 && <span className="text-zinc-700" aria-hidden="true">·</span>}
                <span>{perm}</span>
              </span>
            ))}
          </div>
        </section>

        {error && <p className="text-[11px] text-red-400">{error}</p>}

        {roles.length > 0 && (
          <section className="space-y-2 pt-2 border-t border-[#23262c]">
            <h3 className="text-[11px] font-medium text-zinc-400">Matriz de perfis (servidor)</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-[11px]">
                <thead>
                  <tr className="border-b border-[#23262c] text-zinc-500">
                    <th className="py-1.5 pr-3 font-medium">Perfil</th>
                    <th className="py-1.5 font-medium">Permissões</th>
                  </tr>
                </thead>
                <tbody>
                  {roles.map((role) => (
                    <tr key={role.id} className="border-b border-[#1c1f24] last:border-b-0">
                      <td className="py-1.5 pr-3 font-mono text-zinc-200 whitespace-nowrap align-top">
                        {role.id}
                      </td>
                      <td className="py-1.5 font-mono text-zinc-400">
                        {role.permissions.join(', ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
