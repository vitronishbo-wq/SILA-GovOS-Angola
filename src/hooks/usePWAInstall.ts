import { useCallback, useEffect, useRef, useState } from 'react';

export interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>;
  userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
}

interface NavigatorWithStandalone extends Navigator {
  standalone?: boolean;
  getInstalledRelatedApps?: () => Promise<Array<{ platform?: string; url?: string; id?: string }>>;
}

export type PWAInstallState = 'standalone' | 'installed' | 'prompt' | 'ios' | 'manual';

export interface UsePWAInstallResult {
  state: PWAInstallState;
  isStandalone: boolean;
  isInstalled: boolean;
  isIOS: boolean;
  canPrompt: boolean;
  install: () => Promise<'accepted' | 'dismissed' | 'unavailable'>;
}

export function detectStandaloneMode(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    if (
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(display-mode: standalone)').matches
    ) {
      return true;
    }
  } catch {
    // ignore unsupported matchMedia implementations
  }
  const nav = window.navigator as NavigatorWithStandalone;
  return nav.standalone === true;
}

export function detectIOSDevice(): boolean {
  if (typeof window === 'undefined') return false;
  const ua = window.navigator.userAgent || '';
  const platform = window.navigator.platform || '';
  const maxTouchPoints = window.navigator.maxTouchPoints ?? 0;
  return /iPhone|iPad|iPod/i.test(ua) || (platform === 'MacIntel' && maxTouchPoints > 1);
}

/**
 * Pure state resolver — zero localStorage persistence so uninstall/reinstall
 * always re-enables installation cleanly.
 */
export function resolvePWAInstallState(input: {
  isStandalone: boolean;
  hasRelatedInstalledApp: boolean;
  hasDeferredPrompt: boolean;
  isIOS: boolean;
}): PWAInstallState {
  if (input.isStandalone) return 'standalone';
  if (input.hasRelatedInstalledApp) return 'installed';
  if (input.hasDeferredPrompt) return 'prompt';
  if (input.isIOS) return 'ios';
  return 'manual';
}

export function usePWAInstall(): UsePWAInstallResult {
  const [isStandalone, setIsStandalone] = useState<boolean>(() => detectStandaloneMode());
  const [hasRelatedInstalledApp, setHasRelatedInstalledApp] = useState<boolean>(false);
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [isIOS] = useState<boolean>(() => detectIOSDevice());
  const promptInFlightRef = useRef(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const updateStandalone = () => {
      setIsStandalone(detectStandaloneMode());
    };
    updateStandalone();

    let mq: MediaQueryList | null = null;
    try {
      if (typeof window.matchMedia === 'function') {
        mq = window.matchMedia('(display-mode: standalone)');
        mq.addEventListener?.('change', updateStandalone);
      }
    } catch {
      mq = null;
    }

    // Progressive enhancement: detect already-installed state without storing flags in localStorage.
    let active = true;
    const nav = window.navigator as NavigatorWithStandalone;
    if (typeof nav.getInstalledRelatedApps === 'function') {
      nav
        .getInstalledRelatedApps()
        .then((apps) => {
          if (active && Array.isArray(apps) && apps.length > 0) {
            setHasRelatedInstalledApp(true);
          }
        })
        .catch(() => {
          // ignore restricted or unsupported contexts
        });
    }

    const onBeforeInstallPrompt = (event: Event) => {
      event.preventDefault();
      setDeferredPrompt(event as BeforeInstallPromptEvent);
      setHasRelatedInstalledApp(false);
    };

    const onAppInstalled = () => {
      setDeferredPrompt(null);
      setHasRelatedInstalledApp(true);
      setIsStandalone(detectStandaloneMode());
    };

    window.addEventListener('beforeinstallprompt', onBeforeInstallPrompt);
    window.addEventListener('appinstalled', onAppInstalled);

    return () => {
      active = false;
      mq?.removeEventListener?.('change', updateStandalone);
      window.removeEventListener('beforeinstallprompt', onBeforeInstallPrompt);
      window.removeEventListener('appinstalled', onAppInstalled);
    };
  }, []);

  const install = useCallback(async (): Promise<'accepted' | 'dismissed' | 'unavailable'> => {
    if (isStandalone || hasRelatedInstalledApp || !deferredPrompt || promptInFlightRef.current) {
      return 'unavailable';
    }
    promptInFlightRef.current = true;
    const activePrompt = deferredPrompt;
    setDeferredPrompt(null);
    try {
      await activePrompt.prompt();
      const { outcome } = await activePrompt.userChoice;
      if (outcome === 'accepted') {
        setHasRelatedInstalledApp(true);
      }
      return outcome;
    } catch {
      return 'unavailable';
    } finally {
      promptInFlightRef.current = false;
    }
  }, [deferredPrompt, hasRelatedInstalledApp, isStandalone]);

  const state = resolvePWAInstallState({
    isStandalone,
    hasRelatedInstalledApp,
    hasDeferredPrompt: deferredPrompt !== null,
    isIOS,
  });

  return {
    state,
    isStandalone,
    isInstalled: isStandalone || hasRelatedInstalledApp,
    isIOS,
    canPrompt: state === 'prompt',
    install,
  };
}
