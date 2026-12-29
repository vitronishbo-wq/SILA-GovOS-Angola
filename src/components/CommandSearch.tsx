import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  FileText,
  GitBranch,
  KeyRound,
  MapPin,
  Plug,
  ScrollText,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { useAccessControl } from './AccessControl';
import type { CommandItem, Permission, WindowType } from '../types/sinse';

const ISOLATED_COMMAND_IDS = new Set(['open-access-tearline']);

/**
 * Exclude isolated-domain commands from the operational command palette.
 * Backend authorization remains authoritative.
 */
export function filterOperationalCommands(commands: CommandItem[]): CommandItem[] {
  return commands.filter((cmd) => !ISOLATED_COMMAND_IDS.has(cmd.id));
}

export function canExecuteDirectSearch(
  authenticated: boolean,
  hasPermission: (permission: Permission) => boolean,
  query: string,
): boolean {
  return Boolean(authenticated && hasPermission('search:execute') && query.trim().length > 0);
}

interface CommandSearchProps {
  open: boolean;
  onClose: () => void;
  onOpenWindow: (
    type: WindowType,
    payload?: { initialQuery?: string; initialTab?: 'session' | 'tear-line' },
  ) => void;
  onOpenAuth: () => void;
}

interface DisplayCommand {
  id: string;
  label: string;
  category: string;
  shortcut?: string;
  icon: typeof Search;
  run: () => void;
}

function getWindowIcon(type: WindowType) {
  switch (type) {
    case 'search':
      return Search;
    case 'document':
      return FileText;
    case 'audit':
      return ScrollText;
    case 'access':
      return ShieldCheck;
    case 'status':
      return Activity;
    case 'connectors':
      return Plug;
    case 'workspace':
      return GitBranch;
    case 'geo':
      return MapPin;
    case 'watchlists':
      return Bell;
  }
}

export function CommandSearch({
  open,
  onClose,
  onOpenWindow,
  onOpenAuth,
}: CommandSearchProps) {
  const { authenticated, hasPermission } = useAccessControl();
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [serverCommands, setServerCommands] = useState<CommandItem[]>([]);
  const [catalogError, setCatalogError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    setQuery('');
    setSelectedIndex(0);
    setCatalogError(null);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 20);

    if (authenticated) {
      apiClient
        .getCommands()
        .then((data) => {
          if (cancelled) return;
          setServerCommands(filterOperationalCommands(data.commands));
          setCatalogError(null);
        })
        .catch(() => {
          if (cancelled) return;
          setServerCommands([]);
          setCatalogError('Catálogo de comandos indisponível no servidor.');
        });
    } else {
      setServerCommands([]);
      setCatalogError(null);
    }

    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [open, authenticated]);

  const allCommands = useMemo<DisplayCommand[]>(() => {
    const items: DisplayCommand[] = filterOperationalCommands(serverCommands).map((cmd) => ({
      id: cmd.id,
      label: cmd.label,
      category: cmd.category,
      shortcut: cmd.shortcut,
      icon: getWindowIcon(cmd.windowType),
      run: () => {
        onOpenWindow(cmd.windowType);
        onClose();
      },
    }));

    if (!authenticated) {
      items.push(
        {
          id: 'public-status',
          label: 'Estado do Sistema',
          category: 'Sistema',
          icon: Activity,
          run: () => {
            onOpenWindow('status');
            onClose();
          },
        },
        {
          id: 'public-auth',
          label: 'Abrir Autenticação',
          category: 'Segurança',
          shortcut: 'Ctrl+Shift+L',
          icon: KeyRound,
          run: () => {
            onClose();
            onOpenAuth();
          },
        },
      );
    }

    const q = query.trim().toLowerCase();
    const filtered = q
      ? items.filter(
          (item) =>
            item.label.toLowerCase().includes(q) || item.category.toLowerCase().includes(q),
        )
      : items;

    // Direct action: launch independent SearchWindow with typed query only when authorized
    if (canExecuteDirectSearch(authenticated, hasPermission, query)) {
      filtered.push({
        id: 'exec-search-query',
        label: `Pesquisar "${query.trim()}" em nova janela`,
        category: 'Operações',
        shortcut: '↵',
        icon: Search,
        run: () => {
          if (!canExecuteDirectSearch(authenticated, hasPermission, query)) return;
          onOpenWindow('search', { initialQuery: query.trim() });
          onClose();
        },
      });
    }

    return filtered;
  }, [serverCommands, authenticated, hasPermission, query, onOpenWindow, onOpenAuth, onClose]);

  useEffect(() => {
    if (selectedIndex >= allCommands.length) {
      setSelectedIndex(0);
    }
  }, [allCommands.length, selectedIndex]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        setSelectedIndex((prev) => (allCommands.length === 0 ? 0 : (prev + 1) % allCommands.length));
      } else if (event.key === 'ArrowUp') {
        event.preventDefault();
        setSelectedIndex((prev) =>
          allCommands.length === 0 ? 0 : (prev - 1 + allCommands.length) % allCommands.length,
        );
      } else if (event.key === 'Enter') {
        const active = allCommands[selectedIndex];
        if (active) {
          event.preventDefault();
          active.run();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, allCommands, selectedIndex, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-[16vh] px-4 bg-black/45"
      role="dialog"
      aria-modal="true"
      aria-label="Catálogo de comandos (Ctrl+Shift+K)"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        id="command-search-palette"
        className="w-full max-w-lg bg-[#16181d] border border-[#2f343e] rounded-lg shadow-2xl overflow-hidden"
      >
        <div className="px-4 pt-3 pb-2 flex items-center justify-between border-b border-[#23262c]">
          <span className="font-mono text-[10px] text-zinc-500">
            SINSE · Comandos autorizados
          </span>
          <span className="font-mono text-[10px] text-zinc-600">Ctrl+Shift+K · Esc</span>
        </div>

        <div className="px-4 py-3 border-b border-[#23262c]">
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
            placeholder="Escreva um comando ou termo de pesquisa…"
            className="w-full bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
          />
        </div>

        <div className="max-h-72 overflow-y-auto sinse-scroll py-1">
          {catalogError && (
            <div
              role="status"
              className="px-4 py-2 text-[11px] font-mono text-amber-300 border-b border-[#23262c]"
            >
              {catalogError}
            </div>
          )}

          {allCommands.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-zinc-500">
              {catalogError
                ? 'Sem comandos disponíveis enquanto o catálogo está inacessível.'
                : 'Nenhum comando autorizado corresponde à pesquisa.'}
            </div>
          ) : (
            allCommands.map((cmd, idx) => {
              const Icon = cmd.icon;
              const active = idx === selectedIndex;
              return (
                <button
                  key={cmd.id}
                  type="button"
                  onMouseEnter={() => setSelectedIndex(idx)}
                  onClick={cmd.run}
                  className={`w-full px-4 py-2.5 flex items-center justify-between gap-3 text-left transition-colors cursor-pointer ${
                    active ? 'bg-[#22252d] text-zinc-50' : 'text-zinc-300 hover:bg-[#1d2027]'
                  }`}
                >
                  <span className="flex items-center gap-3 min-w-0">
                    <span
                      aria-hidden="true"
                      className={`w-0.5 h-4 rounded-full shrink-0 transition-opacity ${
                        active ? 'bg-[#c9a24b] opacity-100' : 'opacity-0'
                      }`}
                    />
                    <Icon
                      className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-zinc-200' : 'text-zinc-500'}`}
                      strokeWidth={1.6}
                      aria-hidden="true"
                    />
                    <span className="text-xs truncate">{cmd.label}</span>
                  </span>

                  {cmd.shortcut && (
                    <kbd className="font-mono text-[10px] text-zinc-400 bg-[#101216] border border-[#2c3038] rounded px-1.5 py-0.5 whitespace-nowrap shrink-0">
                      {cmd.shortcut}
                    </kbd>
                  )}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
