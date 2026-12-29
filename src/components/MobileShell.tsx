import { useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Bell,
  ChevronRight,
  ClipboardList,
  Command,
  Download,
  FileText,
  Folder,
  Home,
  KeyRound,
  Lock,
  LogOut,
  MapPin,
  Menu,
  Plug,
  ScrollText,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { AccessControlView, useAccessControl } from './AccessControl';
import { AuditServiceView } from './AuditService';
import { ConnectorsPanel } from './ConnectorsPanel';
import { DossiersWorkspacePanel } from './DossiersWorkspacePanel';
import { GeoSituationalPanel } from './GeoSituationalPanel';
import { SystemStatusView } from './SystemStatus';
import { WatchlistsPanel } from './WatchlistsPanel';
import { DocumentWindowBody, SearchWindowBody } from './WindowManager';
import type { OperationalWindow, Permission, WindowType } from '../types/sinse';

interface MobileShellProps {
  windows: OperationalWindow[];
  activeWindowId: string | null;
  onSelectWindow: (type: WindowType, payload?: OperationalWindow['payload']) => void;
  onShowHome: () => void;
  onCloseWindow: (id: string) => void;
  onOpenCommandSearch: () => void;
  onOpenAuth: () => void;
}

interface MoreMenuItem {
  id: string;
  label: string;
  description: string;
  icon: typeof Search;
  permission?: Permission;
  action: 'window' | 'command';
  windowType?: WindowType;
}

const MORE_ITEMS: MoreMenuItem[] = [
  {
    id: 'connectors',
    label: 'Triagem & Conectores',
    description: 'Consultar itens pendentes e fontes',
    icon: Plug,
    permission: 'search:execute',
    action: 'window',
    windowType: 'connectors',
  },
  {
    id: 'geo',
    label: 'Territorial (GEO)',
    description: 'Mapa situacional provisório (21 províncias)',
    icon: MapPin,
    permission: 'search:execute',
    action: 'window',
    windowType: 'geo',
  },
  {
    id: 'watchlists',
    label: 'Watchlists & Alertas',
    description: 'Alertas incrementais por cursor',
    icon: Bell,
    permission: 'metadata:read',
    action: 'window',
    windowType: 'watchlists',
  },
  {
    id: 'document',
    label: 'Documentos',
    description: 'Leitura documental local',
    icon: FileText,
    permission: 'documents:read',
    action: 'window',
    windowType: 'document',
  },
  {
    id: 'audit',
    label: 'Auditoria',
    description: 'Consulta operacional de registos',
    icon: ScrollText,
    permission: 'audit:read',
    action: 'window',
    windowType: 'audit',
  },
  {
    id: 'access',
    label: 'Controlo de Acesso',
    description: 'Sessão própria e permissões',
    icon: ShieldCheck,
    permission: 'access:read',
    action: 'window',
    windowType: 'access',
  },
  {
    id: 'command',
    label: 'Comandos',
    description: 'Catálogo rápido de acções',
    icon: Command,
    action: 'command',
  },
  {
    id: 'status',
    label: 'Estado do Sistema',
    description: 'Resumo operacional do sistema',
    icon: Activity,
    action: 'window',
    windowType: 'status',
  },
];

function getGreetingByHour(): string {
  const hour = new Date().getHours();
  if (hour >= 5 && hour < 12) return 'Bom dia';
  if (hour >= 12 && hour < 19) return 'Boa tarde';
  return 'Boa noite';
}

export function MobileShell({
  windows,
  activeWindowId,
  onSelectWindow,
  onShowHome,
  onCloseWindow,
  onOpenCommandSearch,
  onOpenAuth,
}: MobileShellProps) {
  const { authenticated, user, hasPermission, logout } = useAccessControl();
  const { state: pwaState, isInstalled, canPrompt, install } = usePWAInstall();
  const [moreOpen, setMoreOpen] = useState(false);
  const [showInstallGuide, setShowInstallGuide] = useState(false);

  const activeWindow =
    activeWindowId !== null
      ? windows.find((w) => w.id === activeWindowId && !w.minimized) ?? null
      : null;

  const canSearch = hasPermission('search:execute');

  useEffect(() => {
    if (!moreOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setMoreOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [moreOpen]);

  const handleOpenModule = (type: WindowType) => {
    setMoreOpen(false);
    onSelectWindow(type);
  };

  const handleMoreItem = (item: MoreMenuItem) => {
    setMoreOpen(false);
    if (item.action === 'command') {
      onOpenCommandSearch();
      return;
    }
    if (item.windowType) {
      onSelectWindow(item.windowType);
    }
  };

  const isHomeActive = activeWindow === null && !moreOpen;
  const isSearchActive = activeWindow?.type === 'search' && !moreOpen;
  const isDossiersActive = activeWindow?.type === 'workspace' && !moreOpen;

  return (
    <div
      id="mobile-shell"
      className="h-[100dvh] w-full flex flex-col overflow-hidden bg-[#0c0d0f] text-zinc-100"
    >
      {/* Mobile Header — single bar, safe-area top, >=44px targets */}
      <header className="shrink-0 bg-[#111215] border-b border-[#23262c] pt-[env(safe-area-inset-top)] z-40">
        {activeWindow ? (
          <div className="h-14 px-2 flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={onShowHome}
              aria-label="Voltar ao início"
              className="min-w-[44px] min-h-[44px] flex items-center justify-center rounded-lg text-zinc-300 active:bg-zinc-800/80 transition-colors cursor-pointer shrink-0"
            >
              <ArrowLeft className="w-5 h-5" strokeWidth={1.8} aria-hidden="true" />
            </button>

            <h1 className="flex-1 min-w-0 text-sm font-semibold text-zinc-100 truncate text-center">
              {activeWindow.title}
            </h1>

            <button
              type="button"
              onClick={() => onCloseWindow(activeWindow.id)}
              aria-label="Fechar vista actual"
              className="min-w-[44px] min-h-[44px] flex items-center justify-center rounded-lg text-zinc-400 active:text-red-300 active:bg-zinc-800/80 transition-colors cursor-pointer shrink-0"
            >
              <X className="w-5 h-5" strokeWidth={1.8} aria-hidden="true" />
            </button>
          </div>
        ) : (
          <div className="h-14 px-5 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <svg
                width="18"
                height="18"
                viewBox="0 0 24 24"
                fill="none"
                aria-hidden="true"
                className="text-[#c9a24b] shrink-0"
              >
                <path
                  d="M12 2.5L4.5 5.6V11.8C4.5 16.5 7.7 20.6 12 21.8C16.3 20.6 19.5 16.5 19.5 11.8V5.6L12 2.5Z"
                  stroke="currentColor"
                  strokeWidth="1.5"
                />
                <path d="M12 7V15M9 11H15" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
              </svg>
              <div className="min-w-0">
                <div className="font-mono text-xs font-semibold tracking-[0.22em] text-zinc-100 leading-tight truncate">
                  SINSE
                </div>
                <div className="text-[11px] text-zinc-400 leading-tight truncate">
                  Centro operacional
                </div>
              </div>
            </div>
          </div>
        )}
      </header>

      {/* Main Content — either Home overview OR single active operational view */}
      {activeWindow ? (
        <main
          id="mobile-view-surface"
          aria-label={activeWindow.title}
          className="flex-1 min-h-0 flex flex-col overflow-hidden bg-[#14161a]"
        >
          {activeWindow.type === 'search' && (
            <SearchWindowBody
              initialQuery={activeWindow.payload?.initialQuery}
              initialTab={activeWindow.payload?.initialSearchTab}
              initialCorrelationKeys={activeWindow.payload?.initialCorrelationKeys}
              initialEntityType={activeWindow.payload?.initialEntityType}
              initialEntityRef={activeWindow.payload?.initialEntityRef}
              onOpenWindow={onSelectWindow}
            />
          )}
          {activeWindow.type === 'document' && (
            <DocumentWindowBody
              initialName={activeWindow.payload?.documentName}
              initialContent={activeWindow.payload?.documentContent}
              initialMetadata={activeWindow.payload?.documentMetadata}
            />
          )}
          {activeWindow.type === 'audit' && <AuditServiceView scope="operational" />}
          {activeWindow.type === 'access' && (
            <AccessControlView scope="operational" initialTab="session" />
          )}
          {activeWindow.type === 'status' && <SystemStatusView scope="operational" />}
          {activeWindow.type === 'connectors' && (
            <div className="h-full flex flex-col overflow-hidden" data-window="ConnectorsTriageWindow">
              <ConnectorsPanel onOpenWindow={onSelectWindow} />
            </div>
          )}
          {activeWindow.type === 'workspace' && (
            <div
              className="h-full flex flex-col overflow-auto sinse-scroll p-3"
              data-window="GothamWorkspaceWindow"
            >
              <DossiersWorkspacePanel
                defaultExpanded
                initialDossierId={activeWindow.payload?.initialDossierId}
                initialCorrelationContext={activeWindow.payload?.correlationContext}
                onOpenWindow={onSelectWindow}
              />
            </div>
          )}
          {activeWindow.type === 'geo' && (
            <div className="h-full flex flex-col overflow-hidden" data-window="GeoSituationalWindow">
              <GeoSituationalPanel onOpenWindow={onSelectWindow} />
            </div>
          )}
          {activeWindow.type === 'watchlists' && (
            <div className="h-full flex flex-col overflow-hidden" data-window="WatchlistsWindow">
              <WatchlistsPanel />
            </div>
          )}
        </main>
      ) : (
        <main
          id="mobile-home-surface"
          aria-label="Início"
          className="relative flex-1 min-h-0 flex flex-col overflow-hidden sinse-dot-canvas"
        >
          {/* Visual identity background — strictly non-interactive, masked into dark canvas */}
          <div
            aria-hidden="true"
            className="absolute inset-0 z-0 pointer-events-none select-none overflow-hidden flex items-center justify-center"
          >
            <img
              src="/assets/aistudio/image_129e36ff.png"
              alt=""
              draggable={false}
              aria-hidden="true"
              className="w-[170%] max-w-none h-auto object-contain opacity-58 translate-y-[88px] [mask-image:radial-gradient(ellipse_82%_78%_at_50%_50%,#000_52%,transparent_100%)] [-webkit-mask-image:radial-gradient(ellipse_82%_78%_at_50%_50%,#000_52%,transparent_100%)]"
            />
            <div className="absolute inset-0 bg-gradient-to-b from-[#0c0d0f]/80 via-[#0c0d0f]/12 to-[#0c0d0f]/28" />
          </div>

          <div className="relative z-10 flex-1 min-h-0 overflow-y-auto overscroll-contain sinse-scroll flex flex-col px-5 pt-7 pb-6">
          {/* Editorial greeting — SINSE typographic hierarchy, zero cards */}
          <section className="space-y-1.5 shrink-0">
            <p className="font-mono text-[10px] uppercase tracking-[0.18em] text-[#c9a24b]/90">
              Ambiente operacional
            </p>
            <h1 className="text-[28px] font-semibold tracking-[-0.02em] text-zinc-50 leading-tight">
              {getGreetingByHour()}
            </h1>
            {authenticated && user ? (
              <p className="font-mono text-xs text-zinc-400 truncate">{user.identifier}</p>
            ) : (
              <div className="flex items-center gap-2 text-xs text-zinc-400">
                <span>Sessão não iniciada</span>
                <span className="text-zinc-700" aria-hidden="true">·</span>
                <button
                  type="button"
                  onClick={onOpenAuth}
                  className="text-[#e0bd6d] active:text-[#f0d592] font-medium cursor-pointer"
                >
                  Autenticar
                </button>
              </div>
            )}
          </section>

          {/* Suspended crystal glass blades — decoupled transparent nav with live emblem gaps */}
          <section className="mt-auto">
            <nav
              aria-label="Navegação operacional"
              className="relative bg-transparent flex flex-col gap-2.5"
            >
              <button
                type="button"
                onClick={() => handleOpenModule('search')}
                className="sinse-glass-blade sinse-glass-blade-1 w-full min-h-[60px] px-5 py-3 rounded-lg flex items-center justify-between gap-3 text-left text-zinc-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#c9a24b]/80 cursor-pointer"
              >
                <span className="flex items-center gap-3.5 min-w-0">
                  <Search className="w-[18px] h-[18px] text-zinc-200 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                  <span className="min-w-0 sinse-glass-label-shadow">
                    <span className="block text-[15px] font-medium text-zinc-50 leading-tight truncate">
                      Pesquisa
                    </span>
                    <span className="block text-xs text-zinc-300/90 leading-tight truncate">
                      Consulta autorizada
                    </span>
                  </span>
                </span>
                {canSearch ? (
                  <ChevronRight className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                ) : (
                  <Lock className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                )}
              </button>

              <button
                type="button"
                onClick={() => handleOpenModule('workspace')}
                className="sinse-glass-blade sinse-glass-blade-2 w-full min-h-[60px] px-5 py-3 rounded-lg flex items-center justify-between gap-3 text-left text-zinc-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#c9a24b]/80 cursor-pointer"
              >
                <span className="flex items-center gap-3.5 min-w-0">
                  <Folder className="w-[18px] h-[18px] text-zinc-200 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                  <span className="min-w-0 sinse-glass-label-shadow">
                    <span className="block text-[15px] font-medium text-zinc-50 leading-tight truncate">
                      Dossiers
                    </span>
                    <span className="block text-xs text-zinc-300/90 leading-tight truncate">
                      Grafo e linha temporal
                    </span>
                  </span>
                </span>
                {canSearch ? (
                  <ChevronRight className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                ) : (
                  <Lock className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                )}
              </button>

              <button
                type="button"
                onClick={() => handleOpenModule('connectors')}
                className="sinse-glass-blade sinse-glass-blade-3 w-full min-h-[60px] px-5 py-3 rounded-lg flex items-center justify-between gap-3 text-left text-zinc-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[#c9a24b]/80 cursor-pointer"
              >
                <span className="flex items-center gap-3.5 min-w-0">
                  <ClipboardList className="w-[18px] h-[18px] text-zinc-200 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                  <span className="min-w-0 sinse-glass-label-shadow">
                    <span className="block text-[15px] font-medium text-zinc-50 leading-tight truncate">
                      Triagem
                    </span>
                    <span className="block text-xs text-zinc-300/90 leading-tight truncate">
                      Conectores e itens pendentes
                    </span>
                  </span>
                </span>
                {canSearch ? (
                  <ChevronRight className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                ) : (
                  <Lock className="w-4 h-4 text-zinc-400 shrink-0" aria-hidden="true" />
                )}
              </button>
            </nav>
          </section>
          </div>
        </main>
      )}

      {/* Bottom Navigation — 4 primary actions, one-handed ergonomics, subtle gold active rule */}
      <nav
        aria-label="Navegação principal mobile"
        className="shrink-0 bg-[#111215] border-t border-[#23262c] pb-[env(safe-area-inset-bottom)] z-40"
      >
        <div className="grid grid-cols-4">
          <button
            type="button"
            onClick={() => {
              setMoreOpen(false);
              onShowHome();
            }}
            aria-current={isHomeActive ? 'page' : undefined}
            className={`relative min-h-[58px] flex flex-col items-center justify-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
              isHomeActive ? 'text-zinc-50' : 'text-zinc-400 active:text-zinc-200'
            }`}
          >
            {isHomeActive && (
              <span aria-hidden="true" className="absolute top-0 left-4 right-4 h-[2px] bg-[#c9a24b]" />
            )}
            <Home className="w-[19px] h-[19px]" strokeWidth={isHomeActive ? 2 : 1.6} aria-hidden="true" />
            <span>Início</span>
          </button>

          <button
            type="button"
            onClick={() => handleOpenModule('search')}
            aria-current={isSearchActive ? 'page' : undefined}
            className={`relative min-h-[58px] flex flex-col items-center justify-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
              isSearchActive ? 'text-zinc-50' : 'text-zinc-400 active:text-zinc-200'
            }`}
          >
            {isSearchActive && (
              <span aria-hidden="true" className="absolute top-0 left-4 right-4 h-[2px] bg-[#c9a24b]" />
            )}
            <Search className="w-[19px] h-[19px]" strokeWidth={isSearchActive ? 2 : 1.6} aria-hidden="true" />
            <span>Pesquisa</span>
          </button>

          <button
            type="button"
            onClick={() => handleOpenModule('workspace')}
            aria-current={isDossiersActive ? 'page' : undefined}
            className={`relative min-h-[58px] flex flex-col items-center justify-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
              isDossiersActive ? 'text-zinc-50' : 'text-zinc-400 active:text-zinc-200'
            }`}
          >
            {isDossiersActive && (
              <span aria-hidden="true" className="absolute top-0 left-4 right-4 h-[2px] bg-[#c9a24b]" />
            )}
            <Folder
              className="w-[19px] h-[19px]"
              strokeWidth={isDossiersActive ? 2 : 1.6}
              aria-hidden="true"
            />
            <span>Dossiers</span>
          </button>

          <button
            type="button"
            onClick={() => setMoreOpen((prev) => !prev)}
            aria-expanded={moreOpen}
            aria-controls="mobile-more-sheet"
            className={`relative min-h-[58px] flex flex-col items-center justify-center gap-1 text-[11px] font-medium transition-colors cursor-pointer ${
              moreOpen ? 'text-zinc-50' : 'text-zinc-400 active:text-zinc-200'
            }`}
          >
            {moreOpen && (
              <span aria-hidden="true" className="absolute top-0 left-4 right-4 h-[2px] bg-[#c9a24b]" />
            )}
            <Menu className="w-[19px] h-[19px]" strokeWidth={moreOpen ? 2 : 1.6} aria-hidden="true" />
            <span>Mais</span>
          </button>
        </div>
      </nav>

      {/* Bottom Sheet "Mais" — authorized modules & session actions */}
      {moreOpen && (
        <div
          className="fixed inset-0 z-50 flex flex-col justify-end bg-black/60"
          role="dialog"
          aria-modal="true"
          aria-label="Mais módulos"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) {
              setMoreOpen(false);
            }
          }}
        >
          <div
            id="mobile-more-sheet"
            className="w-full max-h-[82dvh] bg-[#14161a] border-t border-[#2b303a] rounded-t-2xl overflow-hidden flex flex-col pb-[calc(0.75rem+env(safe-area-inset-bottom))]"
          >
            <div className="pt-2 flex justify-center shrink-0" aria-hidden="true">
              <span className="w-9 h-1 bg-zinc-700/80 rounded-full" />
            </div>
            <div className="pt-1 pb-2 px-5 flex items-center justify-between border-b border-[#23262c] shrink-0">
              <span className="font-mono text-[11px] uppercase tracking-[0.14em] text-zinc-400">
                Mais módulos
              </span>
              <button
                type="button"
                onClick={() => setMoreOpen(false)}
                aria-label="Fechar menu Mais"
                className="min-w-[44px] min-h-[44px] -mr-2 flex items-center justify-center rounded-lg text-zinc-400 active:text-zinc-100 active:bg-zinc-800/80 cursor-pointer"
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto overscroll-contain sinse-scroll px-5 divide-y divide-[#1c1f24]">
              {MORE_ITEMS.map((item) => {
                const Icon = item.icon;
                const locked = Boolean(item.permission && !hasPermission(item.permission));
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleMoreItem(item)}
                    className={`w-full min-h-[54px] py-2.5 flex items-center justify-between gap-3 text-left active:bg-zinc-900/60 transition-colors cursor-pointer ${
                      locked ? 'text-zinc-400' : 'text-zinc-100'
                    }`}
                  >
                    <span className="flex items-center gap-3.5 min-w-0">
                      <Icon className="w-[18px] h-[18px] shrink-0 text-zinc-400" strokeWidth={1.6} aria-hidden="true" />
                      <span className="min-w-0">
                        <span className="block text-[15px] font-medium leading-tight truncate">
                          {item.label}
                        </span>
                        <span className="block text-xs text-zinc-400 leading-tight truncate">
                          {locked ? 'Requer autorização' : item.description}
                        </span>
                      </span>
                    </span>
                    {locked ? (
                      <Lock className="w-4 h-4 shrink-0 text-zinc-600" aria-hidden="true" />
                    ) : (
                      <ChevronRight className="w-4 h-4 shrink-0 text-zinc-600" aria-hidden="true" />
                    )}
                  </button>
                );
              })}

              {!isInstalled && (
                <div className="border-t border-[#23262c]">
                  <button
                    type="button"
                    onClick={() => {
                      if (canPrompt) {
                        setMoreOpen(false);
                        setShowInstallGuide(false);
                        void install();
                        return;
                      }
                      setShowInstallGuide((prev) => !prev);
                    }}
                    className="w-full min-h-[54px] py-2.5 flex items-center justify-between gap-3 text-left text-zinc-100 active:bg-zinc-900/60 transition-colors cursor-pointer"
                  >
                    <span className="flex items-center gap-3.5 min-w-0">
                      <Download className="w-[18px] h-[18px] shrink-0 text-[#c9a24b]" strokeWidth={1.6} aria-hidden="true" />
                      <span className="min-w-0">
                        <span className="block text-[15px] font-medium leading-tight truncate">
                          Instalar aplicação
                        </span>
                        <span className="block text-xs text-zinc-400 leading-tight truncate">
                          {canPrompt ? 'Adicionar ao ecrã inicial' : 'Ver instruções para este dispositivo'}
                        </span>
                      </span>
                    </span>
                    <ChevronRight className="w-4 h-4 shrink-0 text-zinc-600" aria-hidden="true" />
                  </button>
                  {showInstallGuide && (
                    <p className="pb-3 pl-8 text-xs text-zinc-400 leading-relaxed">
                      {pwaState === 'ios'
                        ? 'No Safari, toque em Partilhar e depois em Adicionar ao ecrã principal.'
                        : 'Abra o menu do navegador e seleccione Instalar aplicação ou Adicionar ao ecrã inicial.'}
                    </p>
                  )}
                </div>
              )}

              {authenticated && user ? (
                <button
                  type="button"
                  onClick={() => {
                    setMoreOpen(false);
                    void logout();
                  }}
                  className="w-full min-h-[54px] py-2.5 flex items-center justify-between gap-3 text-left text-zinc-200 active:bg-zinc-900/60 transition-colors cursor-pointer border-t border-[#23262c]"
                >
                  <span className="flex items-center gap-3.5 min-w-0">
                    <LogOut className="w-[18px] h-[18px] text-zinc-400 shrink-0" strokeWidth={1.6} aria-hidden="true" />
                    <span className="min-w-0">
                      <span className="block text-[15px] font-medium truncate">Terminar sessão</span>
                      <span className="block text-xs font-mono text-zinc-400 truncate">
                        {user.identifier}
                      </span>
                    </span>
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setMoreOpen(false);
                    onOpenAuth();
                  }}
                  className="w-full min-h-[54px] py-2.5 flex items-center gap-3.5 text-left text-[#e0bd6d] active:bg-zinc-900/60 font-medium text-[15px] transition-colors cursor-pointer border-t border-[#23262c]"
                >
                  <KeyRound className="w-[18px] h-[18px] shrink-0" strokeWidth={1.7} aria-hidden="true" />
                  <span>Autenticar</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
