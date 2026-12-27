import { useEffect, useRef, useState, type FormEvent } from 'react';
import { ArrowLeft, Eye, EyeOff, KeyRound, ShieldAlert, X } from 'lucide-react';
import { apiClient, ApiError } from '../api/client';
import { useAccessControl } from './AccessControl';

interface AuthOverlayProps {
  open: boolean;
  onClose: () => void;
  onAuthenticated?: (result: { preferAdmin: boolean; verifiedRole?: 'administrator' | 'analyst' | 'auditor' }) => void;
}

type AuthStep = 'identify' | 'credential';

export function AuthOverlay({ open, onClose, onAuthenticated }: AuthOverlayProps) {
  const { bootstrapRequired: initialBootstrap, applyAuthenticatedSession, refreshSession } =
    useAccessControl();

  const [step, setStep] = useState<AuthStep>('identify');
  const [identifier, setIdentifier] = useState('');
  const [confirmedIdentifier, setConfirmedIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [bootstrapToken, setBootstrapToken] = useState('');
  const [bootstrapMode, setBootstrapMode] = useState(initialBootstrap);
  const [openAdminConsole, setOpenAdminConsole] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const idInputRef = useRef<HTMLInputElement>(null);
  const pwInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setStep('identify');
      setIdentifier('');
      setConfirmedIdentifier('');
      setPassword('');
      setConfirmPassword('');
      setBootstrapToken('');
      setOpenAdminConsole(false);
      setShowPassword(false);
      setError(null);
      setBootstrapMode(initialBootstrap);
      void refreshSession();
    }
  }, [open, initialBootstrap, refreshSession]);

  useEffect(() => {
    if (!open) return;
    const timer = window.setTimeout(() => {
      if (step === 'identify') {
        idInputRef.current?.focus();
      } else {
        pwInputRef.current?.focus();
      }
    }, 30);
    return () => window.clearTimeout(timer);
  }, [open, step]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleIdentifySubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    const trimmed = identifier.trim();
    if (trimmed.length < 3) {
      setError('Introduza um identificador válido (mínimo 3 caracteres).');
      return;
    }

    setSubmitting(true);
    try {
      const response = await apiClient.identify(trimmed);
      setConfirmedIdentifier(response.identifier);
      setBootstrapMode(response.bootstrapRequired);
      setPassword('');
      setConfirmPassword('');
      setStep('credential');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Falha ao validar identificador.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCredentialSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    if (bootstrapMode) {
      if (password.length < 10) {
        setError('A credencial inicial deve conter pelo menos 10 caracteres.');
        return;
      }
      if (password !== confirmPassword) {
        setError('As credenciais não coincidem.');
        return;
      }
      if (bootstrapToken.trim().length < 16) {
        setError('Token de bootstrap inválido ou ausente.');
        return;
      }
      setSubmitting(true);
      try {
        const res = await apiClient.bootstrapAdmin(
          confirmedIdentifier,
          password,
          bootstrapToken.trim(),
        );
        if (res.authenticated && res.user && res.session) {
          const verified = await apiClient.getSession();
          if (!verified.authenticated || !verified.user || !verified.session) {
            setError('Sessão não confirmada pelo servidor.');
            return;
          }
          applyAuthenticatedSession(verified.user, verified.session);
          onAuthenticated?.({
            preferAdmin: openAdminConsole,
            verifiedRole: verified.user.role,
          });
          onClose();
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.message : 'Falha ao concluir configuração inicial.');
      } finally {
        setSubmitting(false);
      }
      return;
    }

    if (!password) {
      setError('Introduza a credencial.');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiClient.login(confirmedIdentifier, password);
      if (res.authenticated && res.user && res.session) {
        const verified = await apiClient.getSession();
        if (!verified.authenticated || !verified.user || !verified.session) {
          setError('Sessão não confirmada pelo servidor.');
          return;
        }
        applyAuthenticatedSession(verified.user, verified.session);
        onAuthenticated?.({
          preferAdmin: openAdminConsole,
          verifiedRole: verified.user.role,
        });
        onClose();
      }
    } catch (err) {
      if (err instanceof ApiError && err.bootstrapRequired) {
        setBootstrapMode(true);
        setError('Defina a credencial inicial para este ambiente.');
      } else {
        setError(err instanceof ApiError ? err.message : 'Falha na autenticação.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-[1px] p-4"
      role="dialog"
      aria-modal="true"
      aria-label={step === 'identify' ? 'Identificação' : 'Validação de credencial'}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      {/* Window 01 — Identifier */}
      {step === 'identify' && (
        <div
          id="auth-window-identify"
          className="w-full max-w-sm bg-[#14161a] border border-[#2f343e] rounded-md shadow-2xl overflow-hidden"
        >
          <div className="h-9 px-3 flex items-center justify-between border-b border-[#23262c] bg-[#111215]">
            <div className="flex items-center gap-2 text-xs text-zinc-200">
              <KeyRound className="w-3.5 h-3.5 text-[#c9a24b]" aria-hidden="true" />
              <span className="font-mono text-[11px] text-zinc-400">01</span>
              <span className="font-medium">Identificador</span>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Fechar janela de identificação"
              className="w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <form onSubmit={(e) => void handleIdentifySubmit(e)} className="p-4 space-y-3">
            <div className="space-y-1.5">
              <label htmlFor="sinse-identifier" className="block text-[11px] text-zinc-400">
                Identificador institucional
              </label>
              <input
                ref={idInputRef}
                id="sinse-identifier"
                type="text"
                autoComplete="username"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="ex.: operador.sinse"
                className="w-full h-9 px-3 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-xs font-mono text-zinc-100 placeholder:text-zinc-600"
              />
            </div>

            {error && (
              <p className="text-[11px] text-red-400 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}

            <div className="flex items-center justify-between pt-1">
              <span className="font-mono text-[10px] text-zinc-500">Enter para continuar</span>
              <button
                type="submit"
                disabled={submitting}
                className="px-3 py-1.5 text-xs font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded transition-colors cursor-pointer whitespace-nowrap"
              >
                {submitting ? 'A validar…' : 'Continuar'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Window 02 — Independent Credential Window */}
      {step === 'credential' && (
        <div
          id="auth-window-credential"
          className="w-full max-w-sm translate-x-2 translate-y-2 bg-[#14161a] border border-[#3a404c] rounded-md shadow-2xl overflow-hidden"
        >
          <div className="h-9 px-3 flex items-center justify-between border-b border-[#23262c] bg-[#111215]">
            <div className="flex items-center gap-2 text-xs text-zinc-200">
              <button
                type="button"
                onClick={() => {
                  setStep('identify');
                  setError(null);
                  setPassword('');
                  setConfirmPassword('');
                  setShowPassword(false);
                }}
                aria-label="Voltar ao identificador"
                className="w-5 h-5 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer"
              >
                <ArrowLeft className="w-3 h-3" aria-hidden="true" />
              </button>
              <span className="font-mono text-[11px] text-zinc-400">02</span>
              <span className="font-medium">
                {bootstrapMode ? 'Credencial Inicial' : 'Credencial'}
              </span>
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Fechar janela de credencial"
              className="w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-100 hover:bg-zinc-800/80 transition-colors cursor-pointer"
            >
              <X className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          </div>

          <form onSubmit={(e) => void handleCredentialSubmit(e)} className="p-4 space-y-3">
            <div className="flex items-center justify-between text-[11px] border-b border-[#23262c] pb-2">
              <span className="text-zinc-500">Identificador</span>
              <span className="font-mono text-zinc-200">{confirmedIdentifier}</span>
            </div>

            {bootstrapMode && (
              <p className="text-[11px] text-zinc-400 leading-relaxed">
                Nenhuma credencial configurada neste servidor. Defina a palavra-passe inicial de
                administrador (uso único, hash no servidor).
              </p>
            )}

            <div className="space-y-1.5">
              <label htmlFor="sinse-password" className="block text-[11px] text-zinc-400">
                {bootstrapMode ? 'Nova credencial (mín. 10 caracteres)' : 'Credencial'}
              </label>
              <div className="relative">
                <input
                  ref={pwInputRef}
                  id="sinse-password"
                  type={showPassword ? 'text' : 'password'}
                  autoComplete={bootstrapMode ? 'new-password' : 'current-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full h-9 pl-3 pr-9 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-xs font-mono text-zinc-100"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Ocultar credencial' : 'Mostrar credencial'}
                  title={showPassword ? 'Ocultar credencial' : 'Mostrar credencial'}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 w-6 h-6 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-200 transition-colors cursor-pointer"
                >
                  {showPassword ? (
                    <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                  ) : (
                    <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>

            {bootstrapMode && (
              <>
                <div className="space-y-1.5">
                  <label htmlFor="sinse-password-confirm" className="block text-[11px] text-zinc-400">
                    Confirmar credencial
                  </label>
                  <input
                    id="sinse-password-confirm"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full h-9 px-3 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-xs font-mono text-zinc-100"
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="sinse-bootstrap-token" className="block text-[11px] text-zinc-400">
                    Token de bootstrap
                  </label>
                  <input
                    id="sinse-bootstrap-token"
                    type="password"
                    autoComplete="off"
                    value={bootstrapToken}
                    onChange={(e) => setBootstrapToken(e.target.value)}
                    className="w-full h-9 px-3 bg-[#0e0f12] border border-[#2c3038] focus:border-[#c9a24b]/70 focus:outline-none rounded text-xs font-mono text-zinc-100"
                  />
                </div>
              </>
            )}

            {error && (
              <p className="text-[11px] text-red-400 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{error}</span>
              </p>
            )}

            <div className="flex items-center justify-between gap-2 pt-1">
              <div className="flex items-center gap-2.5 min-w-0">
                <span className="font-mono text-[10px] text-zinc-500 whitespace-nowrap">Validação no servidor</span>
                <label
                  htmlFor="sinse-admin-mode"
                  title="Consola administrativa (requer perfil administrator confirmado pelo servidor)"
                  className="inline-flex items-center gap-1 text-[10px] font-mono text-zinc-400 hover:text-zinc-200 cursor-pointer select-none whitespace-nowrap"
                >
                  <input
                    id="sinse-admin-mode"
                    type="checkbox"
                    checked={openAdminConsole}
                    onChange={(e) => setOpenAdminConsole(e.target.checked)}
                    className="w-3 h-3 rounded-sm accent-[#c9a24b] bg-[#0e0f12] border border-[#2c3038] cursor-pointer"
                  />
                  <span>Admin</span>
                </label>
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="px-3 py-1.5 text-xs font-medium bg-zinc-100 text-zinc-950 hover:bg-white disabled:opacity-50 rounded transition-colors cursor-pointer whitespace-nowrap"
              >
                {submitting
                  ? 'A verificar…'
                  : bootstrapMode
                    ? 'Configurar e entrar'
                    : 'Autenticar'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
