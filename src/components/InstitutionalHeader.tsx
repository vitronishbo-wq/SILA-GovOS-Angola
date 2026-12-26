import { useEffect, useRef, useState } from 'react';
import { Download, KeyRound, LogOut, PanelLeft, PanelLeftClose, X } from 'lucide-react';
import { usePWAInstall } from '../hooks/usePWAInstall';
import { useAccessControl } from './AccessControl';

interface InstitutionalHeaderProps {
  sidebarCollapsed: boolean;
  onToggleSidebar: () => void;
  onOpenAuth: () => void;
}

export function InstitutionalHeader({
  sidebarCollapsed,
  onToggleSidebar,
  onOpenAuth,
}: InstitutionalHeaderProps) {
  const { authenticated, user, logout } = useAccessControl();
  const { state: pwaState, isInstalled, canPrompt, install } = usePWAInstall();
  const [guideOpen, setGuideOpen] = useState(false);
  const guideRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!guideOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setGuideOpen(false);
    };
    const onPointerDown = (event: MouseEvent) => {
      if (guideRef.current && !guideRef.current.contains(event.target as Node)) {
        setGuideOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('mousedown', onPointerDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('mousedown', onPointerDown);
    };
  }, [guideOpen]);

  const handleInstallClick = async () => {
    if (canPrompt) {
      await install();
      return;
    }
    setGuideOpen((prev) => !prev);
  };

  return (
    <header
      id="institutional-header"
      className="h-11 shrink-0 px-3 flex items-center justify-between gap-4 bg-[#111215] border-b border-[#23262c] select-none z-40"
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <button
          type="button"
          onClick={onToggleSidebar}
          aria-label={sidebarCollapsed ? 'Expandir navegação lateral' : 'Recolher navegação lateral'}
          title={sidebarCollapsed ? 'Expandir barra lateral' : 'Recolher barra lateral'}
          className="w-7 h-7 flex items-center justify-center rounded text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/70 transition-colors cursor-pointer shrink-0"
        >
          {sidebarCollapsed ? (
            <PanelLeft className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
          ) : (
            <PanelLeftClose className="w-4 h-4" strokeWidth={1.6} aria-hidden="true" />
          )}
        </button>

        {/* Discreet institutional geometric SVG emblem (official crest pending explicit upload) */}
        <svg
          width="18"
          height="18"
          viewBox="0 0 24 24"
          fill="none"
          aria-hidden="true"
          className="shrink-0 text-[#c9a24b]"
        >
          <path
            d="M12 2.5L4.5 5.6V11.8C4.5 16.5 7.7 20.6 12 21.8C16.3 20.6 19.5 16.5 19.5 11.8V5.6L12 2.5Z"
            stroke="currentColor"
            strokeWidth="1.5"
          />
          <path d="M12 7V15M9 11H15" stroke="currentColor" strokeWidth="1.4" strokeLinecap="square" />
        </svg>

        <div
          className="flex items-center gap-2 min-w-0"
          title="Decreto Presidencial n.º 114/19, de 22 de Abril — República de Angola"
        >
          <span className="font-mono text-xs font-semibold tracking-[0.18em] text-zinc-100 whitespace-nowrap shrink-0">
            SINSE
          </span>
          <span className="text-zinc-700 text-xs hidden sm:inline" aria-hidden="true">
            ·
          </span>
          <span className="text-xs text-zinc-400 truncate hidden sm:inline">
            Serviço de Informações e Segurança do Estado
          </span>
        </div>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        {!isInstalled && (
          <div ref={guideRef} className="relative">
            <button
              type="button"
              onClick={() => void handleInstallClick()}
              aria-label="Instalar aplicação SINSE"
              aria-expanded={guideOpen}
              title={canPrompt ? 'Instalar aplicação' : 'Como instalar a aplicação'}
              className="w-7 h-7 flex items-center justify-center rounded text-zinc-400 hover:text-[#e0bd6d] hover:bg-zinc-800/70 transition-colors cursor-pointer shrink-0"
            >
              <Download className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
            </button>

            {guideOpen && (
              <div
                role="dialog"
                aria-label="Instruções de instalação"
                className="absolute right-0 top-9 w-64 p-3 bg-[#14161a] border border-[#2b303a] rounded text-xs text-zinc-300 shadow-xl z-50 space-y-2 select-text"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#c9a24b]">
                    Instalar SINSE
                  </span>
                  <button
                    type="button"
                    onClick={() => setGuideOpen(false)}
                    aria-label="Fechar instruções de instalação"
                    className="text-zinc-400 hover:text-zinc-100 cursor-pointer"
                  >
                    <X className="w-3.5 h-3.5" aria-hidden="true" />
                  </button>
                </div>
                {pwaState === 'ios' ? (
                  <p className="text-[11px] leading-relaxed text-zinc-300">
                    1. Toque em <strong>Partilhar</strong> no Safari.<br />
                    2. Seleccione <strong>Adicionar ao ecrã principal</strong>.
                  </p>
                ) : (
                  <p className="text-[11px] leading-relaxed text-zinc-300">
                    Use o ícone de instalação na barra de endereço ou abra o menu do browser e
                    seleccione <strong>Instalar aplicação</strong>.
                  </p>
                )}
              </div>
            )}
          </div>
        )}

        {authenticated && user ? (
          <>
            <span className="font-mono text-[11px] text-zinc-400 whitespace-nowrap hidden sm:inline">
              {user.identifier}
            </span>
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] text-zinc-300 hover:text-zinc-50 hover:bg-zinc-800/80 border border-transparent hover:border-[#2e323b] rounded transition-colors cursor-pointer whitespace-nowrap shrink-0"
              title="Terminar sessão"
            >
              <LogOut className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
              <span>Terminar sessão</span>
            </button>
          </>
        ) : (
          <button
            type="button"
            onClick={onOpenAuth}
            aria-label="Abrir janela de autenticação (Ctrl+Shift+L)"
            title="Autenticação (Ctrl+Shift+L)"
            className="w-7 h-7 flex items-center justify-center rounded text-zinc-600 hover:text-zinc-300 hover:bg-zinc-800/60 transition-colors cursor-pointer shrink-0"
          >
            <KeyRound className="w-3.5 h-3.5" strokeWidth={1.6} aria-hidden="true" />
          </button>
        )}
      </div>
    </header>
  );
}
