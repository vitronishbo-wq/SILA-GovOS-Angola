import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { registerSW } from 'virtual:pwa-register';
import App from './App.tsx';
import { startAutoUpdate } from './services/autoUpdate.ts';
import './index.css';

// Single update & reload authority: autoUpdate.ts owns version checks,
// cache cleanup, deferral guards, and reloads.
startAutoUpdate();

// Register the Service Worker strictly in production with no competing reload callbacks.
if (import.meta.env.PROD && typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
  registerSW({ immediate: false });
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
