import { useState } from 'react';
import {
  Activity,
  Bell,
  ChevronDown,
  ChevronRight,
  Command,
  FileText,
  GitBranch,
  Lock,
  MapPin,
  Plug,
  Search,
  ScrollText,
  ShieldCheck,
} from 'lucide-react';
import { useAccessControl } from './AccessControl';
import type { Permission, WindowType } from '../types/sinse';

interface CollapsibleSidebarProps {
  collapsed: boolean;
  onOpenWindow: (type: WindowType) => void;
  onOpenCommandSearch: () => void;
  onRequireAuth: () => void;
}

interface TreeNodeItem {
  id: string;
  label: string;
  icon: typeof Search;
  permission?: Permission;
  action: 'window' | 'command';
  windowType?: WindowType;
  shortcut?: string;
  description?: string;
}

interface TreeGroup {
  id: string;
  label: string;
  items: TreeNodeItem[];
}

const TREE_GROUPS: TreeGroup[] = [
  {
    id: 'operations',
    label: 'Operações',
    items: [
      {
        id: 'search',
        label: 'Pesquisa',
        icon: Search,
        permission: 'search:execute',
        action: 'window',
        windowType: 'search',
        shortcut: 'Ctrl+K',
        description: 'Pesquisa operacional (Ctrl+K)',
      },
      {
        id: 'document',
        label: 'Documentos',
        icon: FileText,
        permission: 'documents:read',
        action: 'window',
        windowType: 'document',
      },
      {
        id: 'connectors',
        label: 'Conectores & Triagem',
        icon: Plug,
        permission: 'search:execute',
        action: 'window',
        windowType: 'connectors',
      },
      {
        id: 'workspace',
        label: 'Dossiers & Grafo',
        icon: GitBranch,
        permission: 'search:execute',
        action: 'window',
        windowType: 'workspace',
      },
      {
        id: 'geo',
        label: 'Territorial (GEO)',
        icon: MapPin,
        permission: 'search:execute',
        action: 'window',
        windowType: 'geo',
        description: 'Mapa situacional provisório (21 províncias)',
      },
      {
        id: 'watchlists',
        label: 'Watchlists & Alertas',
        icon: Bell,
        permission: 'metadata:read',
        action: 'window',
        windowType: 'watchlists',
        description: 'Monitorização incremental por cursor',
      },
    ],
  },
  {
    id: 'security',
    label: 'Segurança',
    items: [
      {
        id: 'audit',
        label: 'Auditoria',
        icon: ScrollText,
        permission: 'audit:read',
        action: 'window',
        windowType: 'audit',
        description: 'Consulta operacional de registos',
      },
      {
        id: 'access',
        label: 'Controlo de Acesso',
        icon: ShieldCheck,
        permission: 'access:read',
        action: 'window',
        windowType: 'access',
        description: 'Sessão própria e permissões',
      },
    ],
  },
  {
    id: 'system',
    label: 'Sistema',
    items: [
      {
        id: 'command',
        label: 'Comandos',
        icon: Command,
        action: 'command',
        shortcut: 'Ctrl+Shift+K',
        description: 'Catálogo de comandos (Ctrl+Shift+K)',
      },
      {
        id: 'status',
        label: 'Estado',
        icon: Activity,
        action: 'window',
        windowType: 'status',
        description: 'Resumo operacional do sistema',
      },
    ],
  },
];

export function CollapsibleSidebar({
  collapsed,
  onOpenWindow,
  onOpenCommandSearch,
  onRequireAuth,
}: CollapsibleSidebarProps) {
  const { authenticated, hasPermission } = useAccessControl();
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({
    operations: true,
    security: true,
    system: true,
  });

  const toggleGroup = (id: string) => {
    setExpandedGroups((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleItemClick = (item: TreeNodeItem) => {
    if (item.action === 'command') {
      onOpenCommandSearch();
      return;
    }
    if (item.permission && !hasPermission(item.permission)) {
      if (!authenticated) {
        onRequireAuth();
      }
      return;
    }
    if (item.windowType) {
      onOpenWindow(item.windowType);
    }
  };

  return (
    <aside
      id="collapsible-sidebar"
      aria-label="Navegação estrutural"
      className={`shrink-0 flex flex-col bg-[#111215] border-r border-[#23262c] select-none transition-[width] duration-150 overflow-hidden ${
        collapsed ? 'w-11' : 'w-56'
      }`}
    >
      <nav className="flex-1 overflow-y-auto overflow-x-hidden sinse-scroll py-2">
        {collapsed ? (
          <div className="flex flex-col items-center gap-1 px-1">
            {TREE_GROUPS.flatMap((group) => group.items).map((item) => {
              const Icon = item.icon;
              const locked = Boolean(item.permission && !hasPermission(item.permission));
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleItemClick(item)}
                  title={locked ? `${item.label} (requer autorização)` : (item.description ?? item.label)}
                  aria-label={item.label}
                  className={`w-8 h-8 flex items-center justify-center rounded transition-colors cursor-pointer ${
                    locked
                      ? 'text-zinc-600 hover:text-zinc-400 hover:bg-zinc-800/40'
                      : 'text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70'
                  }`}
                >
                  <Icon className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
                </button>
              );
            })}
          </div>
        ) : (
          <div className="space-y-1 px-1.5">
            {TREE_GROUPS.map((group) => {
              const isOpen = expandedGroups[group.id];
              return (
                <div key={group.id}>
                  <button
                    type="button"
                    onClick={() => toggleGroup(group.id)}
                    className="w-full flex items-center gap-1.5 px-2 py-1.5 text-[11px] font-medium text-zinc-500 hover:text-zinc-300 rounded transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {isOpen ? (
                      <ChevronDown className="w-3 h-3 shrink-0" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="w-3 h-3 shrink-0" aria-hidden="true" />
                    )}
                    <span className="truncate">{group.label}</span>
                  </button>

                  {isOpen && (
                    <div className="mt-0.5 space-y-0.5 pl-3">
                      {group.items.map((item) => {
                        const Icon = item.icon;
                        const locked = Boolean(item.permission && !hasPermission(item.permission));
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => handleItemClick(item)}
                            title={locked ? 'Acesso condicionado a autenticação e permissão' : (item.description ?? item.label)}
                            className={`w-full flex items-center justify-between gap-2 px-2 py-1.5 text-xs rounded transition-colors cursor-pointer whitespace-nowrap ${
                              locked
                                ? 'text-zinc-500 hover:text-zinc-300 hover:bg-zinc-800/40'
                                : 'text-zinc-300 hover:text-zinc-50 hover:bg-zinc-800/70'
                            }`}
                          >
                            <span className="flex items-center gap-2 min-w-0">
                              <Icon className="w-3.5 h-3.5 shrink-0 text-zinc-500" strokeWidth={1.6} aria-hidden="true" />
                              <span className="truncate">{item.label}</span>
                            </span>
                            {locked ? (
                              <Lock className="w-3 h-3 shrink-0 text-zinc-600" aria-hidden="true" />
                            ) : item.shortcut ? (
                              <span className="font-mono text-[10px] text-zinc-600 shrink-0">
                                {item.shortcut}
                              </span>
                            ) : null}
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </nav>
    </aside>
  );
}
