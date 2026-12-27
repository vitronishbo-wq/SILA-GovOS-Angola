import { Fragment, useCallback, useEffect, useState } from 'react';
import { ArrowLeft, LogOut, RefreshCw } from 'lucide-react';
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
  | 'authorization-policies'
  | 'system-configuration'
  | 'operator-accounts'
  | 'session-management'
  | 'tear-line-abac';

type AdminRowStatus = 'ACTIVO' | 'RO' | 'N/D' | 'ISOLADO';

interface AdminSkeletonRow {
  id: AdminSectionId;
  label: string;
  status: AdminRowStatus;
  substatus?: 'UNAVAILABLE';
  note?: string;
}

interface AdminSkeletonGroup {
  group:
    | '1. Controlo de Acesso'
    | '2. Auditoria'
    | '3. Governação'
    | '4. Estado do Sistema';
  rows: readonly AdminSkeletonRow[];
}

// Menu admin principal — 4 áreas (7 módulos; zero botões falsos)
const ADMIN_MAIN_GROUPS: readonly AdminSkeletonGroup[] = [
  {
    group: '1. Controlo de Acesso',
    rows: [
      { id: 'access-control', label: 'Access Control', status: 'ACTIVO', note: 'supervisão técnica' },
      {
        id: 'session-management',
        label: 'Session Management',
        status: 'N/D',
        substatus: 'UNAVAILABLE',
        note: 'multi-sessão',
      },
    ],
  },
  {
    group: '2. Auditoria',
    rows: [{ id: 'audit', label: 'Audit', status: 'ACTIVO', note: 'supervisão / registos' }],
  },
  {
    group: '3. Governação',
    rows: [
      { id: 'authorization-policies', label: 'Authorization Policies', status: 'RO' },
      {
        id: 'operator-accounts',
        label: 'Operator Accounts',
        status: 'N/D',
        substatus: 'UNAVAILABLE',
        note: 'CRUD',
      },
      { id: 'system-configuration', label: 'System Configuration', status: 'RO' },
    ],
  },
  {
    group: '4. Estado do Sistema',
    rows: [{ id: 'system-status', label: 'System Status', status: 'ACTIVO', note: 'diagnóstico técnico' }],
  },
];

// Domínio isolado — fora do menu admin principal (8.º módulo, separação deliberada)
const ADMIN_ISOLATED_ROW: AdminSkeletonRow = {
  id: 'tear-line-abac',
  label: 'Tear-Line & ABAC',
  status: 'ISOLADO',
};

function statusTone(status: AdminRowStatus): string {
  switch (status) {
    case 'ACTIVO':
      return 'text-emerald-400';
    case 'RO':
      return 'text-zinc-300';
    case 'N/D':
      return 'text-amber-300/70';
    case 'ISOLADO':
      return 'text-[#e0bd6d]';
  }
}

function isPrimaryStatus(status: AdminRowStatus): boolean {
  return status === 'ACTIVO' || status === 'RO';
}

function maskSessionId(sessionId: string): string {
  const trimmed = sessionId.trim();
  if (trimmed.length <= 12) return trimmed;
  return `${trimmed.slice(0, 8)}…${trimmed.slice(-4)}`;
}

function AuthorizationPoliciesPanel() {
  const { authenticated, hasPermission } = useAccessControl();
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadPolicies = useCallback(async () => {
    if (!authenticated || !hasPermission('access:read')) {
      setRoles([]);
      setError(null);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const data = await apiClient.getRoles();
      setRoles(data.roles);
    } catch (err) {
      // Fail-closed: clear stale policies on error
      setRoles([]);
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
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] bg-[#111215] shrink-0">
        <div className="flex items-center gap-2">
          <span className="font-medium text-zinc-200">Authorization Policies</span>
          <span className="font-mono text-[10px] text-zinc-500">READ-ONLY</span>
        </div>
        <button
          type="button"
          onClick={() => void loadPolicies()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4 text-[11px]">
        <p className="text-zinc-400 border-b border-[#23262c] pb-2.5">
          Política estática aplicada pelo servidor (PEP fail-closed). Leitura exclusiva: sem
          operação de mutação ou exportação em runtime.
        </p>

        {error && (
          <p role="alert" className="font-mono text-red-400">
            {error}
          </p>
        )}

        {roles.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[420px] border-collapse text-left text-[11px]">
              <thead>
                <tr className="border-b border-[#23262c] text-[10px] font-mono uppercase tracking-wider text-zinc-500">
                  <th className="py-1.5 pr-3 font-medium whitespace-nowrap">Perfil</th>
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
                    <td className="py-2 font-mono text-zinc-300 leading-relaxed break-words">
                      {role.permissions.join(' · ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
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
      // Fail-closed: clear stale configuration on error
      setStatus(null);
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
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] bg-[#111215] shrink-0">
        <div className="flex items-center gap-2">
          <span className="font-medium text-zinc-200">System Configuration</span>
          <span className="font-mono text-[10px] text-zinc-500">READ-ONLY</span>
        </div>
        <button
          type="button"
          onClick={() => void loadConfig()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 rounded transition-colors cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>Actualizar</span>
        </button>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-4 text-[11px]">
        <p className="text-zinc-400 border-b border-[#23262c] pb-2.5">
          Flags públicas de leitura sem exposição de credenciais ou secrets. Leitura exclusiva: sem
          operação de mutação ou exportação pela interface.
        </p>

        {error && (
          <p role="alert" className="font-mono text-red-400">
            {error}
          </p>
        )}

        <table className="w-full border-collapse text-left text-[11px]">
          <tbody>
            {rows.map((row) => (
              <tr key={row.label} className="border-b border-[#1b1e24] last:border-b-0">
                <th className="py-1.5 pr-4 font-mono text-[10px] font-normal text-zinc-500 whitespace-nowrap w-[200px]">
                  {row.label}
                </th>
                <td className="py-1.5 font-mono text-zinc-200 break-words">{row.value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function UnavailablePanel({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] bg-[#111215] shrink-0">
        <span className="font-medium text-zinc-200">{title}</span>
        <span className="font-mono text-[10px] text-amber-300/80">N/D · UNAVAILABLE / 503</span>
      </div>
      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-2 text-[11px]">
        <p className="font-medium text-amber-300">Capacidade não disponível no servidor</p>
        <p className="text-zinc-400 leading-relaxed max-w-xl">{detail}</p>
      </div>
    </div>
  );
}

function SessionManagementPanel() {
  const { user, session, logout } = useAccessControl();

  return (
    <div className="h-full flex flex-col text-xs text-zinc-200 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2 border-b border-[#23262c] bg-[#111215] shrink-0">
        <span className="font-medium text-zinc-200">Session Management</span>
        <span className="font-mono text-[10px] text-amber-300/80">N/D · UNAVAILABLE</span>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto sinse-scroll p-4 space-y-5 text-[11px]">
        <section className="space-y-2 border-b border-[#23262c] pb-4">
          <h3 className="text-[10px] font-mono uppercase tracking-wider text-zinc-500">
            Sessão actual
          </h3>
          <dl className="grid grid-cols-[130px_1fr] gap-y-1.5 gap-x-3 items-center">
            <dt className="text-zinc-500">Identificador</dt>
            <dd className="font-mono text-zinc-100">{user?.identifier}</dd>
            <dt className="text-zinc-500">ID da sessão</dt>
            <dd className="font-mono text-zinc-300" title={session?.id}>
              {session?.id ? maskSessionId(session.id) : '—'}
            </dd>
            <dt className="text-zinc-500">Expiração</dt>
            <dd className="font-mono text-zinc-300 tabular-nums">
              {session ? new Date(session.expiresAt).toLocaleString('pt-AO', { hour12: false }) : '—'}
            </dd>
          </dl>
          <div className="pt-2">
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] bg-zinc-900 hover:bg-zinc-800 border border-[#2f343e] text-zinc-200 rounded transition-colors cursor-pointer"
            >
              <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Terminar sessão actual</span>
            </button>
          </div>
        </section>

        <section className="space-y-1.5">
          <p className="font-medium text-amber-300">
            Listagem e revogação remota de sessões: UNAVAILABLE
          </p>
          <p className="text-zinc-400 leading-relaxed max-w-xl">
            Não existem endpoints de administração multi-sessão (`/api/sessions`) no backend
            actual. Apenas o logout da própria sessão está activo.
          </p>
        </section>
      </div>
    </div>
  );
}

export function AdminConsoleView({ onExitAdmin }: { onExitAdmin: () => void }) {
  const { authenticated, user } = useAccessControl();
  const [section, setSection] = useState<AdminSectionId>('access-control');

  const allowed = canAccessAdminConsole(authenticated, user?.role);

  // Strict immediate unmount boundary: exit admin mode immediately if not a verified administrator
  useEffect(() => {
    if (!allowed) {
      onExitAdmin();
    }
  }, [allowed, onExitAdmin]);

  if (!allowed) {
    return null;
  }

  return (
    <div id="admin-console-shell" className="flex-1 min-h-0 flex flex-col overflow-hidden bg-[#0c0d0f]">
      {/* Cabeçalho fixo do esqueleto congelado */}
      <header className="shrink-0 px-4 py-2 border-b border-[#23262c] bg-[#111215] flex items-center justify-between gap-3">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 min-w-0">
          <h1 className="text-xs font-semibold text-zinc-100 whitespace-nowrap">Consola Admin</h1>
          <span className="text-[11px] text-zinc-500 font-mono truncate">
            Governação técnica · Acesso controlado · Auditoria
          </span>
        </div>
        <button
          type="button"
          onClick={onExitAdmin}
          title="Voltar ao shell operacional"
          className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-mono text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80 border border-[#23262c] rounded transition-colors cursor-pointer shrink-0"
        >
          <ArrowLeft className="w-3 h-3" aria-hidden="true" />
          <span>Operacional</span>
        </button>
      </header>

      <div className="flex-1 min-h-0 flex flex-col md:flex-row overflow-hidden">
        {/* Navegação lateral: 4 áreas principais + domínio isolado separado */}
        <aside
          aria-label="Navegação administrativa"
          className="shrink-0 w-full md:w-64 border-b md:border-b-0 md:border-r border-[#23262c] bg-[#0f1013] flex flex-col justify-between overflow-y-auto sinse-scroll"
        >
          <table aria-label="Menu principal de administração" className="w-full border-collapse text-left text-[11px]">
            <tbody>
              {ADMIN_MAIN_GROUPS.map((grp) => (
                <Fragment key={grp.group}>
                  <tr className="bg-[#111215] border-y border-[#23262c] first:border-t-0">
                    <th
                      colSpan={2}
                      scope="colgroup"
                      className="px-3 py-1 font-mono text-[9px] font-medium tracking-wider uppercase text-zinc-400"
                    >
                      {grp.group}
                    </th>
                  </tr>
                  {grp.rows.map((row) => {
                    const active = section === row.id;
                    const primary = isPrimaryStatus(row.status);
                    return (
                      <tr
                        key={row.id}
                        className={`border-b border-[#1b1e24] last:border-b-0 transition-colors ${
                          active ? 'bg-zinc-800/80' : 'hover:bg-zinc-800/35'
                        }`}
                      >
                        <td className="p-0">
                          <button
                            type="button"
                            onClick={() => setSection(row.id)}
                            aria-current={active ? 'page' : undefined}
                            className={`w-full px-3 py-1.5 text-left cursor-pointer ${
                              active
                                ? primary
                                  ? 'text-zinc-100 font-medium'
                                  : 'text-zinc-300 font-medium'
                                : primary
                                  ? 'text-zinc-200'
                                  : 'text-zinc-500 hover:text-zinc-400'
                            }`}
                          >
                            <span className="block">{row.label}</span>
                            {(row.substatus || row.note) && (
                              <span className="block font-mono text-[9px] tracking-wide text-zinc-500/90 mt-0.5">
                                {row.substatus}
                                {row.substatus && row.note ? ' · ' : ''}
                                {row.note ?? ''}
                              </span>
                            )}
                          </button>
                        </td>
                        <td
                          className={`px-3 py-1.5 text-right font-mono text-[10px] whitespace-nowrap align-top ${statusTone(
                            row.status,
                          )}`}
                        >
                          {row.status}
                        </td>
                      </tr>
                    );
                  })}
                </Fragment>
              ))}
            </tbody>
          </table>

          {/* Domínio isolado — explicitamente fora do menu admin principal */}
          <div
            role="region"
            aria-label="Domínio isolado"
            className="mt-4 md:mt-auto border-t border-[#2c3038] bg-[#0c0d10] shrink-0"
          >
            <div className="px-3 py-1 border-b border-[#1f2229] flex items-center justify-between">
              <span className="font-mono text-[9px] font-medium tracking-wider uppercase text-[#e0bd6d]/90">
                Domínio Isolado
              </span>
              <span className="font-mono text-[9px] text-zinc-500">separado</span>
            </div>
            <button
              type="button"
              onClick={() => setSection(ADMIN_ISOLATED_ROW.id)}
              aria-current={section === ADMIN_ISOLATED_ROW.id ? 'page' : undefined}
              className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-left text-[11px] transition-colors cursor-pointer ${
                section === ADMIN_ISOLATED_ROW.id
                  ? 'bg-zinc-800/80 text-zinc-100 font-medium'
                  : 'text-zinc-300 hover:bg-zinc-800/35'
              }`}
            >
              <span>{ADMIN_ISOLATED_ROW.label}</span>
              <span className={`font-mono text-[10px] whitespace-nowrap ${statusTone('ISOLADO')}`}>
                {ADMIN_ISOLATED_ROW.status}
              </span>
            </button>
          </div>
        </aside>

        {/* Superfície do módulo seleccionado */}
        <main id="admin-workspace-surface" className="flex-1 min-h-0 min-w-0 overflow-hidden bg-[#0e0f12]">
          {section === 'access-control' && <AccessControlView initialTab="session" />}
          {section === 'audit' && <AuditServiceView scope="admin" />}
          {section === 'system-status' && <SystemStatusView />}
          {section === 'authorization-policies' && <AuthorizationPoliciesPanel />}
          {section === 'system-configuration' && <SystemConfigurationPanel />}
          {section === 'operator-accounts' && (
            <UnavailablePanel
              title="Operator Accounts"
              detail="Não existe endpoint CRUD persistido para criação, suspensão ou edição de contas de operadores no backend actual (/api/users ou /api/operators ausentes). Nenhuma acção de mutação ou exportação é exposta."
            />
          )}
          {section === 'session-management' && <SessionManagementPanel />}
          {section === 'tear-line-abac' && <AccessControlView initialTab="tear-line" />}
        </main>
      </div>
    </div>
  );
}
