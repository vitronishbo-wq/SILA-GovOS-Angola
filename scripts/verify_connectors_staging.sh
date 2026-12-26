#!/usr/bin/env bash
set -euo pipefail
umask 077

# Verificação HTTP real + auditoria PostgreSQL em staging (não usar em produção).
# Requer apenas curl, python3 (stdlib) e opcionalmente psql quando DATABASE_URL estiver definida.
#
# Variáveis esperadas:
#   API_URL             (default: http://127.0.0.1:8000)
#   ANALYST_IDENTIFIER  (obrigatório para testar 200 / 400 / 422 / audit)
#   ANALYST_PASSWORD    (obrigatório para testar 200 / 400 / 422 / audit)
#   AUDITOR_IDENTIFIER  (opcional — testa RBAC 403 para auditor)
#   AUDITOR_PASSWORD    (opcional — testa RBAC 403 para auditor)
#   DATABASE_URL        (opcional — verifica linha CONNECTOR_QUERY em audit_events via psql)

API_URL="${API_URL:-http://127.0.0.1:8000}"
API_URL="${API_URL%/}"
CORR_ID="staging-check-$(date -u +%Y%m%d%H%M%S)-$$"

TMP_DIR="$(mktemp -d)"
ANALYST_COOKIES="${TMP_DIR}/analyst.cookies"
AUDITOR_COOKIES="${TMP_DIR}/auditor.cookies"

cleanup() {
  # Encerra sessões temporárias criadas em staging antes de remover cookies locais
  for cookie_file in "${ANALYST_COOKIES}" "${AUDITOR_COOKIES}"; do
    if [[ -f "${cookie_file}" ]]; then
      curl -sS -o /dev/null --max-time 5 \
        -b "${cookie_file}" \
        -H "X-Requested-With: SINSE-Client" \
        -X POST "${API_URL}/api/auth/logout" >/dev/null 2>&1 || true
    fi
  done
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

expect_status() {
  local label="$1"
  local expected="$2"
  local actual="$3"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL: ${label} (esperado HTTP ${expected}, obtido HTTP ${actual})" >&2
    exit 1
  fi
  echo "PASS: ${label} (HTTP ${actual})"
}

login_with_env() {
  local id_var="$1"
  local pw_var="$2"
  local cookie_out="$3"
  # Envia credenciais via stdin (--data-binary @-) para não expor passwords em argv / ps
  python3 - "${id_var}" "${pw_var}" <<'PY' \
    | curl -sS --max-time 10 -c "${cookie_out}" -o /dev/null -w "%{http_code}" \
        -H "Content-Type: application/json" \
        -H "X-Requested-With: SINSE-Client" \
        -X POST "${API_URL}/api/auth/login" \
        --data-binary @-
import json, os, sys
print(json.dumps({"identifier": os.environ[sys.argv[1]], "password": os.environ[sys.argv[2]]}))
PY
}

# 1. Health check
code="$(curl -sS --max-time 10 -o "${TMP_DIR}/health.json" -w "%{http_code}" "${API_URL}/api/health")"
expect_status "GET /api/health" "200" "${code}"

# 2. Sem sessão -> 401
code="$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" "${API_URL}/api/connectors/status")"
expect_status "GET /api/connectors/status sem sessão" "401" "${code}"

code="$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-UNAUTH","limit":5}')"
expect_status "POST /api/connectors/consulta_entidade/query sem sessão" "401" "${code}"

# 3. Protecção CSRF sem Origin nem X-Requested-With -> 403
code="$(curl -sS --max-time 10 -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-CSRF","limit":5}')"
expect_status "POST sem Origin/X-Requested-With bloqueado por CSRF" "403" "${code}"

# 4. Perfil auditor (opcional) -> 403
if [[ -n "${AUDITOR_IDENTIFIER:-}" && -n "${AUDITOR_PASSWORD:-}" ]]; then
  code="$(login_with_env "AUDITOR_IDENTIFIER" "AUDITOR_PASSWORD" "${AUDITOR_COOKIES}")"
  expect_status "Login auditor" "200" "${code}"

  code="$(curl -sS --max-time 10 -b "${AUDITOR_COOKIES}" -o /dev/null -w "%{http_code}" "${API_URL}/api/connectors/status")"
  expect_status "GET /api/connectors/status com auditor" "403" "${code}"

  code="$(curl -sS --max-time 10 -b "${AUDITOR_COOKIES}" -o /dev/null -w "%{http_code}" \
    -H "Content-Type: application/json" \
    -H "X-Requested-With: SINSE-Client" \
    -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
    -d '{"query":"REF-AUDITOR","limit":5}')"
  expect_status "POST /api/connectors/consulta_entidade/query com auditor" "403" "${code}"
else
  echo "SKIP: Teste RBAC 403 de auditor (defina AUDITOR_IDENTIFIER e AUDITOR_PASSWORD)."
fi

# 5. Perfil analyst/administrator
if [[ -z "${ANALYST_IDENTIFIER:-}" || -z "${ANALYST_PASSWORD:-}" ]]; then
  echo "SKIP: Testes autenticados (defina ANALYST_IDENTIFIER e ANALYST_PASSWORD)."
  exit 0
fi

code="$(login_with_env "ANALYST_IDENTIFIER" "ANALYST_PASSWORD" "${ANALYST_COOKIES}")"
expect_status "Login analyst/administrator" "200" "${code}"

code="$(curl -sS --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/status.json" -w "%{http_code}" "${API_URL}/api/connectors/status")"
expect_status "GET /api/connectors/status autenticado" "200" "${code}"

python3 - "${TMP_DIR}/status.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
items = data.get("connectors", [])
assert len(items) == 4, f"Esperados 4 domínios, obtidos {len(items)}"
expected = {"consulta_entidade", "registo_fiscal", "registo_automovel", "fontes_abertas"}
allowed_keys = {"domain", "mode", "status", "source_id", "has_secret_ref", "error_code"}
assert {i["domain"] for i in items} == expected, "Conjunto de domínios divergente"
for i in items:
    assert set(i.keys()).issubset(allowed_keys), f"Chaves inesperadas em status: {set(i.keys())}"
    assert isinstance(i["has_secret_ref"], bool), "has_secret_ref deve ser booleano"
print("PASS: Contrato /api/connectors/status (4 domínios, allowlist estrita, sem segredos)")
PY

code="$(curl -sS --max-time 10 -b "${ANALYST_COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/dominio_invalido/query" \
  -d '{"query":"REF-INVALID","limit":5}')"
expect_status "POST domínio inválido" "400" "${code}"

code="$(curl -sS --max-time 10 -b "${ANALYST_COOKIES}" -o /dev/null -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-LIMIT","limit":99}')"
expect_status "POST limit fora do intervalo" "422" "${code}"

code="$(curl -sS --max-time 10 -b "${ANALYST_COOKIES}" -o "${TMP_DIR}/query.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d "{\"query\":\"REF-STAGING-001\",\"limit\":5,\"correlation_id\":\"${CORR_ID}\"}")"
expect_status "POST /api/connectors/consulta_entidade/query válido" "200" "${code}"

python3 - "${TMP_DIR}/query.json" "${CORR_ID}" <<'PY'
import json, sys
from datetime import datetime
env = json.load(open(sys.argv[1], encoding="utf-8"))
expected_corr = sys.argv[2]
expected_keys = {
    "status", "source_id", "contract_version", "fetched_at_utc",
    "correlation_id", "is_synthetic", "payload", "error_code", "latency_ms",
}
assert set(env.keys()) == expected_keys, f"Campos divergentes: {set(env.keys())}"
assert env["contract_version"] == "v1"
assert env["correlation_id"] == expected_corr
parsed = datetime.fromisoformat(env["fetched_at_utc"])
assert parsed.tzinfo is not None and parsed.utcoffset().total_seconds() == 0
if env["status"] == "SIMULADO":
    assert env["is_synthetic"] is True
if env["status"] == "LIGADO":
    assert env["is_synthetic"] is False
print(f"PASS: Envelope canónico (9 campos, status={env['status']}, correlation_id preservado)")
PY

# 6. Verificação opcional de persistência em audit_events (PostgreSQL)
if [[ -n "${DATABASE_URL:-}" ]] && command -v psql >/dev/null 2>&1; then
  PSQL_URL="${DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
  count="$(PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 -v corr_pattern="%${CORR_ID}%" -tA <<< "SELECT count(*) FROM audit_events WHERE event = 'CONNECTOR_QUERY' AND detail LIKE :'corr_pattern';")"
  count="${count//[[:space:]]/}"
  if [[ "${count}" -lt 1 ]]; then
    echo "FAIL: Evento CONNECTOR_QUERY não encontrado em audit_events para ${CORR_ID}" >&2
    exit 1
  fi
  echo "PASS: Persistência CONNECTOR_QUERY confirmada em audit_events (count=${count}, correlation_id=${CORR_ID})"
else
  echo "SKIP: Verificação direta em PostgreSQL (defina DATABASE_URL e garanta psql disponível)."
fi

echo "NOTA: Eventos CONNECTOR_QUERY são append-only (não são apagados automaticamente)."
echo "      Para limpar totalmente o ambiente de staging após validação: docker compose -f docker-compose.staging.yml down -v"
echo "      Para validar HTTP 503 (AUDIT_LOG_FAILED) + rollback, revogue temporariamente INSERT em audit_events apenas em staging isolado."
