import { useCallback, useEffect, useState, type ReactNode } from 'react';
import {
  Activity,
  ArrowLeft,
  Ban,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import { canAccessAdminConsole } from '../services/adminRouting';
import type { RoleDefinition, SystemStatusData } from '../types/sinse';
import { AccessControlView, useAccessControl } from './AccessControl';
import { AuditServiceView } from './AuditService';
import { SystemStatusView } from './SystemStatus';

type AdminSectionId =
  | 'access-control'
  | 'audit'
  | 'system-status'
  | 'operator-accounts'
  | 'session-management'
  | 'authorization-policies'
  | 'system-configuration';

interface AdminNavItem {
  id: AdminSectionId;
  label: string;
  badge?: 'READ-ONLY' | 'UNAVAILABLE';
  icon: ReactNode;
}

const ADMIN_NAV_ITEMS: readonly AdminNavItem[] = [
  {
    id: 'access-control',
    label: 'Access Control',
    icon: <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'audit',
    label: 'Audit',
    icon: <ScrollText className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'system-status',
    label: 'System Status',
    icon: <Activity className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'operator-accounts',
    label: 'Operator Accounts',
    badge: 'UNAVAILABLE',
    icon: <Users className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'session-management',
    label: 'Session Management',
    badge: 'UNAVAILABLE',
    icon: <KeyRound className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'authorization-policies',
    label: 'Authorization Policies',
    badge: 'READ-ONLY',
    icon: <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
  {
    id: 'system-configuration',
    label: 'System Configuration',
    badge: 'READ-ONLY',
    icon: <Settings2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  },
];

function AuthorizationPoliciesPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    if (!authenticated || !hasPermission('access:read')) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getRoles();
      setRoles(data.roles);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao consultar políticas.');
    } finally {
      setLoading(false);
    }
  }, [authenticated, hasPermission]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c] bg-[#121418] shrink-0">
        <div className="flex items-center gap-2">
          <span className="font-medium text-zinc-200">Authorization Policies</span>
          <span className="border border-slate-700/70 bg-slate-900/80 px-2 py-0.5 rounded text-[10px] font-mono text-zinc-400">
            READ-ONLY
          </span>
        </div>
        <button
          type="button"
          onClick={() => void loadPolicies()}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4 text-[11px]">
        <div className="p-2.5 border border-[#c9a24b]/35 bg-[#1a160f] rounded text-[#e0bd6d] flex items-start gap-2">
          <Lock className="w-3.5 h-3.5 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="space-y-0.5">
            <p className="font-medium">Política estática aplicada pelo servidor (PEP fail-closed)</p>
            <p className="text-[10px] text-[#e0bd6d]/90">
              Mutação em runtime desactivada. O perfil administrator não concede acesso acima de
              PUBLICO, não atribui clearance e não elimina registos de auditoria.
            </p>
          </div>
        </div>

        {error && <p className="text-red-400">{error}</p>}

        <div className="overflow-x-auto">
          <div className="min-w-[360px]">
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
      </div>
    </div>
  );
}

function SystemConfigurationPanel() {
  const { authenticated } = useAccessControl();
  const [status, setStatus] = useState<SystemStatusData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getSystemStatus();
      setStatus(data);
    } catch {
      setError('Não foi possível consultar as flags públicas de configuração.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig, authenticated]);

  const rows: Array<{ label: string; value: string }> = [
    { label: 'Runtime activo', value: status?.runtime ?? 'indisponível' },
    { label: 'Persistência activa', value: status?.activePersistence ?? 'indisponível' },
    { label: 'Alvo de migração', value: status?.persistenceTarget ?? 'indisponível' },
    {
      label: 'DOSSIERS_STORAGE_ENABLED',
      value: status ? String(Boolean(status.dossiersStorageEnabled)) : 'indisponível',
    },
    { label: 'OSINT_LIVE_ENABLED', value: 'false (fail-closed)' },
    { label: 'CLEARANCE_PROVIDER', value: 'UnconfiguredClearanceProvider() (tecto: PUBLICO)' },
    { label: 'Modo de identidade', value: status?.identityMode ?? 'indisponível' },
    { label: 'Provedor futuro', value: status?.futureIdentityProvider ?? 'indisponível' },
    {
      label: 'Versão de contrato',
      value: status ? `v${status.apiContractVersion}` : 'indisponível',
    },
  ];

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c] bg-[#121418] shrink-0">
        <div className="flex items-center gap-2">
          <span className="font-medium text-zinc-200">System Configuration</span>
          <span className="border border-slate-700/70 bg-slate-900/80 px-2 py-0.5 rounded text-[10px] font-mono text-zinc-400">
            READ-ONLY
          </span>
        </div>
        <button
          type="button"
          onClick={() => void loadConfig()}
          className="inline-flex items-center gap-1.5 px-2 py-1 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4 text-[11px]">
        <p className="text-zinc-400">
          Flags públicas de leitura sem exposição de credenciais ou secrets. Alterações de
          configuração são feitas exclusivamente fora da UI via ambiente/infraestrutura.
        </p>
        {error && <p className="text-red-400">{error}</p>}
        <div className="grid grid-cols-[190px_1fr] gap-y-2 gap-x-3 border-t border-[#23262c] pt-3">
          {rows.map((row) => (
            <div key={row.label} className="contents">
              <span className="text-zinc-500 font-mono text-[10px] pt-0.5">{row.label}</span>
              <span className="font-mono text-zinc-200 break-words">{row.value}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function UnavailablePanel({
  title,
  detail,
}: {
  title: string;
  detail: string;
}) {
  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c] bg-[#121418] shrink-0">
        <span className="font-medium text-zinc-200">{title}</span>
        <span className="border border-amber-500/40 bg-amber-950/50 text-amber-300 px-2 py-0.5 rounded text-[10px] font-mono">
          UNAVAILABLE / 503
        </span>
      </div>
      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-6">
        <div className="max-w-lg p-4 border border-[#2c3038] bg-[#121418] rounded space-y-2">
          <div className="flex items-center gap-2 text-amber-300">
            <Ban className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span className="font-medium text-xs">Capacidade não disponível no servidor</span>
          </div>
          <p className="text-[11px] text-zinc-400 leading-relaxed">{detail}</p>
        </div>
      </div>
    </div>
  );
}

function SessionManagementPanel() {
  const { user, session, logout } = useAccessControl();

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-[#23262c] bg-[#121418] shrink-0">
        <span className="font-medium text-zinc-200">Session Management</span>
        <span className="border border-amber-500/40 bg-amber-950/50 text-amber-300 px-2 py-0.5 rounded text-[10px] font-mono">
          UNAVAILABLE (MULTI-SESSÃO)
        </span>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4 text-[11px]">
        <section className="p-3 border border-[#23262c] bg-[#121418] rounded space-y-2.5">
          <h3 className="font-medium text-zinc-300">Sessão activa (real)</h3>
          <div className="grid grid-cols-[120px_1fr] gap-y-1.5">
            <span className="text-zinc-500">Identificador</span>
            <span className="font-mono text-zinc-100">{user?.identifier}</span>
            <span className="text-zinc-500">ID Sessão</span>
            <span className="font-mono text-zinc-400 truncate">{session?.id}</span>
            <span className="text-zinc-500">Expira em</span>
            <span className="font-mono text-zinc-400 tabular-nums">
              {session ? new Date(session.expiresAt).toLocaleString('pt-AO', { hour12: false }) : '—'}
            </span>
          </div>
          <div className="pt-1">
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] bg-zinc-900 hover:bg-zinc-800 border border-[#2f343e] text-zinc-200 rounded transition-colors cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Revogar sessão actual (POST /api/auth/logout)</span>
            </button>
          </div>
        </section>

        <section className="p-3 border border-[#2c3038] bg-[#111215] rounded space-y-1.5">
          <div className="flex items-center gap-2 text-amber-300">
            <Ban className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span className="font-medium">Listagem e revogação remota de sessões: UNAVAILABLE</span>
          </div>
          <p className="text-zinc-400 leading-relaxed">
            Não existem endpoints de administração multi-sessão (`/api/sessions`) no backend
            actual. Apenas a revogação da própria sessão via `POST /api/auth/logout` está activa.
          </p>
        </section>
      </div>
    </div>
  );
}

export function AdminConsoleView({ onExitAdmin }: { onExitAdmin: () => void }) {
  const { authenticated, user } = useAccessControl();
  const [section, setSection] = useState<AdminSectionId>('access-control');

  // Strict fail-closed boundary: never render admin navigation or content for non-admin sessions.
  if (!canAccessAdminConsole(authenticated, user?.role)) {
    return (
      <div
        id="admin-console-denied"
        className="flex-1 min-h-0 flex flex-col items-center justify-center p-6 text-center bg-[#0c0d0f] text-zinc-400 gap-3"
      >
        <ShieldAlert className="w-6 h-6 text-red-400" aria-hidden="true" />
        <p className="text-xs text-zinc-200 font-medium">Acesso negado (403)</p>
        <p className="text-[11px] text-zinc-500 max-w-sm">
          A consola administrativa exige sessão autenticada confirmada pelo servidor com perfil
          `administrator`.
        </p>
        <button
          type="button"
          onClick={onExitAdmin}
          className="px-3 py-1.5 text-[11px] bg-zinc-900 border border-[#2f343e] text-zinc-200 hover:bg-zinc-800 rounded transition-colors cursor-pointer"
        >
          Voltar ao Operacional
        </button>
      </div>
    );
  }

  return (
    <div id="admin-console-shell" className="flex-1 min-h-0 flex flex-col md:flex-row overflow-hidden bg-[#0c0d0f]">
      {/* Zone B — Admin Navigation composing real modules & explicit unavailable states */}
      <aside
        aria-label="Navegação administrativa"
        className="shrink-0 w-full md:w-56 border-b md:border-b-0 md:border-r border-[#23262c] bg-[#111215] flex flex-col"
      >
        <div className="px-3 py-2.5 border-b border-[#23262c] flex items-center justify-between gap-2">
          <div className="flex items-center gap-1.5 min-w-0">
            <ShieldCheck className="w-3.5 h-3.5 text-[#c9a24b] shrink-0" aria-hidden="true" />
            <span className="text-[11px] font-medium text-zinc-200 truncate">Consola Admin</span>
          </div>
          <button
            type="button"
            onClick={onExitAdmin}
            title="Voltar ao shell operacional"
            className="inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 rounded transition-colors cursor-pointer shrink-0"
          >
            <ArrowLeft className="w-3 h-3" aria-hidden="true" />
            <span>Operacional</span>
          </button>
        </div>

        <nav className="p-2 flex md:flex-col gap-1 overflow-x-auto md:overflow-y-auto sinse-scroll">
          {ADMIN_NAV_ITEMS.map((item) => {
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded text-[11px] text-left transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-zinc-800 text-zinc-100'
                    : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/50'
                }`}
              >
                <span className="inline-flex items-center gap-2 min-w-0">
                  {item.icon}
                  <span className="truncate">{item.label}</span>
                </span>
                {item.badge && (
                  <span
                    className={`hidden md:inline px-1 py-0.5 rounded font-mono text-[9px] border shrink-0 ${
                      item.badge === 'UNAVAILABLE'
                        ? 'border-amber-500/35 text-amber-300/90'
                        : 'border-slate-700/70 text-zinc-500'
                    }`}
                  >
                    {item.badge === 'UNAVAILABLE' ? 'N/D' : 'RO'}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </aside>

      {/* Zone C — Active Admin Module Content */}
      <main id="admin-workspace-surface" className="flex-1 min-h-0 min-w-0 overflow-hidden bg-[#0e0f12]">
        {section === 'access-control' && <AccessControlView initialTab="session" />}
        {section === 'audit' && <AuditServiceView />}
        {section === 'system-status' && <SystemStatusView />}
        {section === 'operator-accounts' && (
          <UnavailablePanel
            title="Operator Accounts"
            detail="Não existe endpoint CRUD persistido para criação, suspensão ou edição de contas de operadores no backend actual (/api/users ou /api/operators ausentes). Nenhuma acção simulada é exposta."
          />
        )}
        {section === 'session-management' && <SessionManagementPanel />}
        {section === 'authorization-policies' && <AuthorizationPoliciesPanel />}
        {section === 'system-configuration' && <SystemConfigurationPanel />}
      </main>
    </div>
  );
}
