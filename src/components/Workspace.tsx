import { useEffect, useRef, useState } from 'react';
import { WindowManager } from './WindowManager';
import type { OperationalWindow } from '../types/sinse';

interface WorkspaceProps {
  windows: OperationalWindow[];
  activeWindowId: string | null;
  onFocus: (id: string) => void;
  onClose: (id: string) => void;
  onMinimize: (id: string) => void;
  onRestore: (id: string) => void;
  onToggleMaximize: (id: string) => void;
  onUpdateGeometry: (id: string, patch: Partial<Pick<OperationalWindow, 'x' | 'y' | 'width' | 'height'>>) => void;
}

export function Workspace({
  windows,
  activeWindowId,
  onFocus,
  onClose,
  onMinimize,
  onRestore,
  onToggleMaximize,
  onUpdateGeometry,
}: WorkspaceProps) {
  const containerRef = useRef<HTMLElement>(null);
  const [size, setSize] = useState({ width: 1024, height: 640 });

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const measure = () => {
      setSize({ width: el.clientWidth, height: el.clientHeight });
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const minimizedWindows = windows.filter((w) => w.minimized);

  return (
    <main
      id="workspace-surface"
      ref={containerRef}
      aria-label="Área operacional"
      className="relative flex-1 min-w-0 min-h-0 overflow-hidden sinse-dot-canvas"
    >
      {/* Intentionally empty by default: no cards, charts, maps, or demo panels */}
      <WindowManager
        windows={windows}
        activeWindowId={activeWindowId}
        workspaceWidth={size.width}
        workspaceHeight={size.height}
        onFocus={onFocus}
        onClose={onClose}
        onMinimize={onMinimize}
        onToggleMaximize={onToggleMaximize}
        onUpdateGeometry={onUpdateGeometry}
      />

      {minimizedWindows.length > 0 && (
        <div
          aria-label="Janelas minimizadas"
          className="absolute bottom-2 left-2 right-2 flex items-center gap-1.5 flex-wrap pointer-events-none z-30"
        >
          {minimizedWindows.map((win) => (
            <button
              key={win.id}
              type="button"
              onClick={() => onRestore(win.id)}
              className="pointer-events-auto px-2.5 py-1 text-[11px] bg-[#14161a]/95 text-zinc-300 hover:text-zinc-50 border border-[#2c3038] hover:border-[#4a5160] rounded transition-colors cursor-pointer whitespace-nowrap"
            >
              {win.title}
            </button>
          ))}
        </div>
      )}
    </main>
  );
}
