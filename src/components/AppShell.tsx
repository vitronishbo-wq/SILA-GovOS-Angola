import { useCallback, useEffect, useRef, useState } from 'react';
import { AccessControlProvider, useAccessControl } from './AccessControl';
import { AdminConsoleView } from './AdminConsoleView';
import { AuthOverlay } from './AuthOverlay';
import { CollapsibleSidebar } from './CollapsibleSidebar';
import { CommandSearch } from './CommandSearch';
import { InstitutionalHeader } from './InstitutionalHeader';
import { MobileShell } from './MobileShell';
import { SystemStatus } from './SystemStatus';
import { Workspace } from './Workspace';
import { canAccessAdminConsole, resolveWorkspaceMode } from '../services/adminRouting';
import type { OperationalWindow, Permission, WindowType } from '../types/sinse';

const MOBILE_MEDIA_QUERY = '(max-width: 767px)';

function useIsMobile(): boolean {
  const [isMobile, setIsMobile] = useState<boolean>(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return false;
    }
    return window.matchMedia(MOBILE_MEDIA_QUERY).matches;
  });

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return;
    }
    const mq = window.matchMedia(MOBILE_MEDIA_QUERY);
    const onChange = (event: MediaQueryListEvent) => setIsMobile(event.matches);
    setIsMobile(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  return isMobile;
}

const SIDEBAR_STORAGE_KEY = 'sinse.ui.sidebarCollapsed';

export const WINDOW_DEFAULTS: Record<
  WindowType,
  { title: string; width: number; height: number; permission?: Permission; singleton?: boolean }
> = {
  search: { title: 'Pesquisa Operacional', width: 520, height: 380, permission: 'search:execute' },
  document: { title: 'Leitura Documental', width: 640, height: 480, permission: 'documents:read' },
  audit: { title: 'Auditoria (consulta operacional)', width: 760, height: 420, permission: 'audit:read', singleton: true },
  access: { title: 'Controlo de Acesso (sessão actual)', width: 620, height: 460, permission: 'access:read', singleton: true },
  status: { title: 'Estado (resumo operacional)', width: 480, height: 400, singleton: true },
  connectors: { title: 'Conectores & Triagem', width: 780, height: 560, permission: 'search:execute' },
  workspace: { title: 'Dossiers, Grafo & Linha Temporal', width: 900, height: 580, permission: 'search:execute' },
  geo: { title: 'Inteligência Territorial (GEO)', width: 960, height: 620, permission: 'search:execute' },
  watchlists: { title: 'Watchlists & Alertas', width: 760, height: 500, permission: 'metadata:read', singleton: true },
};

/**
 * Pure UX/state-hygiene filter for open operational windows.
 * Client-side pruning never replaces authoritative server-side authorization.
 */
export function pruneUnauthorizedWindows(
  openWindows: OperationalWindow[],
  authenticated: boolean,
  hasPermission: (permission: Permission) => boolean,
): OperationalWindow[] {
  return openWindows.filter((win) => {
    const required = WINDOW_DEFAULTS[win.type].permission;
    if (!required) return true;
    if (!authenticated) return false;
    return hasPermission(required);
  });
}

function AppShellInner() {
  const { authenticated, user, hasPermission } = useAccessControl();
  const isMobile = useIsMobile();

  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  });

  const [authOpen, setAuthOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const [preferAdmin, setPreferAdmin] = useState(false);
  const [windows, setWindows] = useState<OperationalWindow[]>([]);
  const [activeWindowId, setActiveWindowId] = useState<string | null>(null);
  const zCounterRef = useRef(10);
  const spawnCounterRef = useRef(0);

  const workspaceMode = resolveWorkspaceMode({
    authenticated,
    role: user?.role,
    preferredAdmin: preferAdmin,
  });

  useEffect(() => {
    try {
      window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(sidebarCollapsed));
    } catch {
      // ignore storage errors
    }
  }, [sidebarCollapsed]);

  // Clear privileged windows and admin mode immediately on logout, session change, or permission reduction.
  // Client-side pruning is UX/state hygiene only; backend authorization remains authoritative.
  useEffect(() => {
    if (!authenticated || user?.role !== 'administrator') {
      setPreferAdmin(false);
    }
    setWindows((prev) => {
      const next = pruneUnauthorizedWindows(prev, authenticated, hasPermission);
      return next.length === prev.length ? prev : next;
    });
  }, [authenticated, user?.id, user?.role, user?.permissions, hasPermission]);

  useEffect(() => {
    if (activeWindowId && !windows.some((w) => w.id === activeWindowId)) {
      setActiveWindowId(null);
    }
  }, [activeWindowId, windows]);

  const bringToFront = useCallback((id: string) => {
    zCounterRef.current += 1;
    const nextZ = zCounterRef.current;
    setWindows((prev) =>
      prev.map((w) => (w.id === id ? { ...w, zIndex: nextZ, minimized: false } : w)),
    );
    setActiveWindowId(id);
  }, []);

  const openWindow = useCallback(
    (type: WindowType, payload?: OperationalWindow['payload']) => {
      const def = WINDOW_DEFAULTS[type];
      if (def.permission && !hasPermission(def.permission)) {
        if (!authenticated) {
          setAuthOpen(true);
        }
        return;
      }

      if (def.singleton) {
        const existing = windows.find((w) => w.type === type);
        if (existing) {
          bringToFront(existing.id);
          return;
        }
      }

      spawnCounterRef.current += 1;
      zCounterRef.current += 1;
      const offset = ((spawnCounterRef.current - 1) % 6) * 28;
      const instanceLabel =
        !def.singleton && windows.some((w) => w.type === type)
          ? ` #${spawnCounterRef.current}`
          : '';

      const safePayload =
        type === 'access' && payload?.initialTab === 'tear-line'
          ? { ...payload, initialTab: 'session' as const }
          : payload;

      const newWindow: OperationalWindow = {
        id: `${type}-${Date.now()}-${spawnCounterRef.current}`,
        type,
        title: `${def.title}${instanceLabel}`,
        x: 32 + offset,
        y: 28 + offset,
        width: def.width,
        height: def.height,
        zIndex: zCounterRef.current,
        minimized: false,
        maximized: false,
        payload: safePayload,
      };

      setWindows((prev) => [...prev, newWindow]);
      setActiveWindowId(newWindow.id);
    },
    [authenticated, hasPermission, windows, bringToFront],
  );

  // Global keyboard shortcuts
  // Ctrl+Shift+L / Cmd+Shift+L -> reveal AuthOverlay (never authenticates)
  // Ctrl+Shift+K / Cmd+Shift+K -> toggle CommandSearch palette (commands)
  // Ctrl+K / Cmd+K -> open/focus operational Search window (operational mode only)
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const mod = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();
      if (mod && event.shiftKey && key === 'l') {
        event.preventDefault();
        setCommandOpen(false);
        setAuthOpen(true);
        return;
      }
      if (mod && event.shiftKey && key === 'k') {
        event.preventDefault();
        if (!authOpen) {
          setCommandOpen((prev) => !prev);
        }
        return;
      }
      if (mod && !event.shiftKey && key === 'k') {
        event.preventDefault();
        if (!authOpen && workspaceMode !== 'admin') {
          setCommandOpen(false);
          openWindow('search');
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [authOpen, workspaceMode, openWindow]);

  const closeWindow = useCallback((id: string) => {
    setWindows((prev) => prev.filter((w) => w.id !== id));
    setActiveWindowId((prev) => (prev === id ? null : prev));
  }, []);

  const minimizeWindow = useCallback((id: string) => {
    setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, minimized: true } : w)));
    setActiveWindowId((prev) => (prev === id ? null : prev));
  }, []);

  const toggleMaximize = useCallback((id: string) => {
    zCounterRef.current += 1;
    const nextZ = zCounterRef.current;
    setWindows((prev) =>
      prev.map((w) =>
        w.id === id ? { ...w, maximized: !w.maximized, minimized: false, zIndex: nextZ } : w,
      ),
    );
    setActiveWindowId(id);
  }, []);

  const updateGeometry = useCallback(
    (id: string, patch: Partial<Pick<OperationalWindow, 'x' | 'y' | 'width' | 'height'>>) => {
      setWindows((prev) => prev.map((w) => (w.id === id ? { ...w, ...patch } : w)));
    },
    [],
  );

  const selectMobileWindow = useCallback(
    (type: WindowType, payload?: OperationalWindow['payload']) => {
      const def = WINDOW_DEFAULTS[type];
      if (def.permission && !hasPermission(def.permission)) {
        if (!authenticated) {
          setAuthOpen(true);
        }
        return;
      }
      const existing = windows.find((w) => w.type === type);
      if (existing) {
        if (payload !== undefined) {
          const safePayload =
            type === 'access' && payload.initialTab === 'tear-line'
              ? { ...payload, initialTab: 'session' as const }
              : payload;
          setWindows((prev) =>
            prev.map((w) => (w.id === existing.id ? { ...w, payload: safePayload } : w)),
          );
        }
        bringToFront(existing.id);
        return;
      }
      openWindow(type, payload);
    },
    [authenticated, hasPermission, windows, bringToFront, openWindow],
  );

  const showMobileHome = useCallback(() => {
    setActiveWindowId(null);
  }, []);

  return (
    <>
      {workspaceMode === 'admin' && canAccessAdminConsole(authenticated, user?.role) ? (
        <div id="app-shell" className="h-screen w-screen flex flex-col overflow-hidden bg-[#0c0d0f]">
          {/* Zone A — InstitutionalHeader */}
          <InstitutionalHeader
            sidebarCollapsed={sidebarCollapsed}
            onToggleSidebar={() => setSidebarCollapsed((prev) => !prev)}
            onOpenAuth={() => setAuthOpen(true)}
          />

          {/* Zones B & C — Admin Console (reusing AccessControlView, AuditServiceView, SystemStatusView) */}
          <AdminConsoleView onExitAdmin={() => setPreferAdmin(false)} />

          {/* Zone D — SystemStatus */}
          <SystemStatus
            onOpenDetails={() => {
              setPreferAdmin(false);
              openWindow('status');
            }}
            openWindowCount={windows.length}
          />
        </div>
      ) : isMobile ? (
        <MobileShell
          windows={windows}
          activeWindowId={activeWindowId}
          onSelectWindow={selectMobileWindow}
          onShowHome={showMobileHome}
          onCloseWindow={closeWindow}
          onOpenCommandSearch={() => setCommandOpen(true)}
          onOpenAuth={() => setAuthOpen(true)}
        />
      ) : (
        <div id="app-shell" className="h-screen w-screen flex flex-col overflow-hidden bg-[#0c0d0f]">
          {/* Zone A — InstitutionalHeader */}
          <InstitutionalHeader
            sidebarCollapsed={sidebarCollapsed}
            onToggleSidebar={() => setSidebarCollapsed((prev) => !prev)}
            onOpenAuth={() => setAuthOpen(true)}
          />

          {/* Zones B & C — CollapsibleSidebar + Empty-by-default Workspace */}
          <div className="flex-1 min-h-0 flex overflow-hidden">
            <CollapsibleSidebar
              collapsed={sidebarCollapsed}
              onOpenWindow={(type) => openWindow(type)}
              onOpenCommandSearch={() => setCommandOpen(true)}
              onRequireAuth={() => setAuthOpen(true)}
            />
            <Workspace
              windows={windows}
              activeWindowId={activeWindowId}
              onFocus={bringToFront}
              onClose={closeWindow}
              onMinimize={minimizeWindow}
              onRestore={bringToFront}
              onToggleMaximize={toggleMaximize}
              onUpdateGeometry={updateGeometry}
              onOpenWindow={openWindow}
            />
          </div>

          {/* Zone D — SystemStatus */}
          <SystemStatus
            onOpenDetails={() => openWindow('status')}
            openWindowCount={windows.length}
          />
        </div>
      )}

      {/* Overlays triggered strictly by explicit intent */}
      <CommandSearch
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        onOpenWindow={openWindow}
        onOpenAuth={() => setAuthOpen(true)}
      />
      <AuthOverlay
        open={authOpen}
        onClose={() => setAuthOpen(false)}
        onAuthenticated={({ preferAdmin: wantAdmin, verifiedRole }) => {
          setPreferAdmin(wantAdmin && verifiedRole === 'administrator');
        }}
      />
    </>
  );
}

export function AppShell() {
  return (
    <AccessControlProvider>
      <AppShellInner />
    </AccessControlProvider>
  );
}
