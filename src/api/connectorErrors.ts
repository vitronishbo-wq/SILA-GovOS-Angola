import type { ConnectorStatus } from '../types/sinse';

export const CONNECTOR_STATUS_VALUES = new Set<string>([
  'SIMULADO',
  'LIGADO',
  'INDISPONIVEL',
  'ERRO',
]);

export const CONNECTOR_STATUS_DESCRIPTIONS: Record<ConnectorStatus, string> = {
  SIMULADO: 'Dados sintéticos determinísticos (sem rede externa).',
  LIGADO: 'Ligação real verificada e activa.',
  INDISPONIVEL: 'Conector indisponível ou sem pré-condições válidas.',
  ERRO: 'Falha ao executar ou validar a consulta.',
};

export const CONNECTOR_ERROR_MESSAGES: Record<string, string> = {
  CONNECTOR_DISABLED: 'Conector explicitamente desactivado neste ambiente.',
  ADAPTER_NOT_CONFIGURED: 'Adaptador live não registado para este domínio.',
  ENDPOINT_NOT_CONFIGURED: 'Endpoint HTTPS do fornecedor não configurado.',
  INVALID_ENDPOINT_URL: 'Endpoint externo inválido (requer HTTPS e bloqueia hosts privados).',
  SECRET_NOT_CONFIGURED: 'Referência de credencial não configurada.',
  SECRET_NOT_RESOLVED: 'Referência de credencial não pôde ser resolvida.',
  INVALID_SECRET_REF: 'Formato da referência de credencial inválido.',
  VAULT_NOT_CONFIGURED: 'Cofre de segredos não configurado neste ambiente.',
  CONNECTIVITY_NOT_VERIFIED: 'Conectividade externa ainda não verificada por sonda.',
  CONNECTIVITY_PROBE_EXPIRED: 'Sonda de conectividade expirada — requer nova verificação.',
  MOCK_REJECTED_IN_LIVE_MODE: 'Resposta sintética rejeitada em modo live.',
  INVALID_UPSTREAM_PAYLOAD: 'Resposta do fornecedor fora do formato JSON esperado.',
  INVALID_CONTRACT_VERSION: 'Versão de contrato incompatível com v1.',
  AUDIT_LOG_FAILED: 'Auditoria obrigatória indisponível — operação interrompida (fail-closed).',
  TIMEOUT: 'Tempo limite excedido ao consultar o conector.',
  CONNECTION_ERROR: 'Falha de ligação ao serviço externo.',
  NETWORK_ERROR: 'Falha de rede ao contactar a API de conectores.',
  BULKHEAD_SATURATED: 'Limite de concorrência do conector atingido temporariamente.',
  RETRY_BLOCKED_NON_IDEMPOTENT: 'Retry automático bloqueado em operação não idempotente.',
  CONNECTOR_EXCEPTION: 'Erro interno contido durante a execução do conector.',
  INVALID_ENVELOPE: 'Envelope recebido fora do contrato canónico v1.',
  UNAUTHORIZED: 'Sessão expirada ou não autenticada.',
  FORBIDDEN: 'Permissão insuficiente (requer search:execute).',
  VALIDATION_ERROR: 'Pedido de consulta inválido.',
  SERVICE_UNAVAILABLE: 'Serviço de conectores temporariamente indisponível.',
  OSINT_LIVE_DISABLED: 'Fontes OSINT live desactivadas (OSINT_LIVE_ENABLED=false por omissão).',
  OSINT_USER_AGENT_REQUIRED: 'Provedor Nominatim exige OSINT_USER_AGENT configurado no servidor.',
  PREVIEW_NO_LIVE_PROBE: 'Runtime de preview sem adaptador externo nem sonda de conectividade verificada.',
  INVALID_OSINT_PROVIDER: 'Provedor OSINT inválido ou não suportado.',
  TRIAGE_MUTATION_DISABLED: 'Promoção e descarte persistentes desactivados neste ambiente de preview.',
  TRIAGE_STORAGE_NOT_CONFIGURED: 'Armazenamento persistente de triagem não configurado (HTTP 503 fail-closed).',
  PERSISTENCE_NOT_CONFIGURED: 'Persistência não configurada neste ambiente (fail-closed).',
  DOSSIER_STORAGE_NOT_CONFIGURED: 'Armazenamento persistente de dossiers não configurado/homologado.',
  CLEARANCE_PROVIDER_UNCONFIGURED: 'Provedor de clearance não homologado — conteúdo acima de PUBLICO retido.',
  CLEARANCE_POLICY_CONFLICT_DENIED: 'Conflito de credenciação detectado — acesso negado (fail-closed).',
  DISCLOSURE_ABOVE_PUBLICO_BLOCKED: 'Divulgação acima de PUBLICO bloqueada até homologação de credenciação.',
  UNKNOWN_ERROR: 'Falha inesperada ao processar a resposta do conector.',
};

const HTTP_CODE_PATTERN = /^HTTP_([1-5]\d{2})$/;
const STACK_MARKER_PATTERN = /(traceback|at\s+\S+\s+\(|exception:|bearer\s+\S+)/i;

/** Keeps error codes strictly separated from status literals. */
export function normalizeConnectorErrorCode(raw: string | null | undefined): string {
  if (typeof raw !== 'string') return 'UNKNOWN_ERROR';
  const cleaned = raw.trim().toUpperCase();
  if (!cleaned || CONNECTOR_STATUS_VALUES.has(cleaned)) return 'UNKNOWN_ERROR';
  return cleaned;
}

/** Returns a safe, readable Portuguese description for any normalized connector error code. */
export function getConnectorErrorMessage(
  rawCode: string | null | undefined,
  fallbackMessage?: string,
): string {
  const code = normalizeConnectorErrorCode(rawCode);
  if (code in CONNECTOR_ERROR_MESSAGES) {
    return CONNECTOR_ERROR_MESSAGES[code];
  }
  const httpMatch = HTTP_CODE_PATTERN.exec(code);
  if (httpMatch) {
    const status = Number.parseInt(httpMatch[1], 10);
    if (status === 429) return 'Limite de pedidos atingido no serviço externo (HTTP 429).';
    if (status === 502 || status === 503 || status === 504) {
      return `Serviço externo temporariamente indisponível (HTTP ${status}).`;
    }
    return `Serviço externo respondeu com erro HTTP ${status}.`;
  }
  if (fallbackMessage && !STACK_MARKER_PATTERN.test(fallbackMessage)) {
    const singleLine = fallbackMessage.replace(/[\r\n]+/g, ' ').trim();
    if (singleLine && singleLine.length <= 160) {
      return singleLine;
    }
  }
  return CONNECTOR_ERROR_MESSAGES.UNKNOWN_ERROR;
}

/** Sanitizes validation messages so raw traces or multi-line error payloads never reach the UI. */
export function sanitizeValidationMessage(raw: string | null | undefined, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const singleLine = raw.replace(/[\r\n]+/g, ' ').trim();
  if (!singleLine || singleLine.length > 180 || STACK_MARKER_PATTERN.test(singleLine)) {
    return fallback;
  }
  return singleLine;
}
