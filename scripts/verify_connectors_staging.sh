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
#   CORS_ORIGIN         (opcional — valida preflight OPTIONS, ACAO, ACAC, Vary: Origin e Set-Cookie)
#   ALLOWED_ORIGINS     (opcional — fallback para a 1.ª origem se CORS_ORIGIN não estiver definida)
#   DATABASE_URL        (opcional — verifica linha CONNECTOR_QUERY em audit_events via psql)

API_URL="${API_URL:-http://127.0.0.1:8000}"
API_URL="${API_URL%/}"
CORS_ORIGIN="${CORS_ORIGIN:-}"
if [[ -z "${CORS_ORIGIN}" && -n "${ALLOWED_ORIGINS:-}" ]]; then
  CORS_ORIGIN="$(python3 - "${ALLOWED_ORIGINS}" <<'PY'
import sys
from urllib.parse import urlparse
for raw in sys.argv[1].split(","):
    val = raw.strip().rstrip("/")
    if not val or val == "*":
        continue
    p = urlparse(val)
    if p.scheme.lower() in {"http", "https"} and p.netloc and not p.username and not p.password:
        print(f"{p.scheme.lower()}://{p.netloc.lower()}")
        break
PY
)"
fi
CORS_ORIGIN="${CORS_ORIGIN%/}"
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
  local header_out="${4:-/dev/null}"
  local -a origin_args=()
  if [[ -n "${CORS_ORIGIN}" ]]; then
    origin_args=(-H "Origin: ${CORS_ORIGIN}")
  fi
  # Envia credenciais via stdin (--data-binary @-) para não expor passwords em argv / ps
  python3 - "${id_var}" "${pw_var}" <<'PY' \
    | curl -sS --max-time 10 -c "${cookie_out}" -D "${header_out}" -o /dev/null -w "%{http_code}" \
        -H "Content-Type: application/json" \
        -H "X-Requested-With: SINSE-Client" \
        "${origin_args[@]}" \
        -X POST "${API_URL}/api/auth/login" \
        --data-binary @-
import json, os, sys
print(json.dumps({"identifier": os.environ[sys.argv[1]], "password": os.environ[sys.argv[2]]}))
PY
}

assert_cors_headers() {
  local headers_file="$1"
  local expected_origin="$2"
  local expect_vary="${3:-true}"
  python3 - "${headers_file}" "${expected_origin}" "${expect_vary}" <<'PY'
import sys
headers = {}
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.setdefault(k.strip().lower(), []).append(v.strip())

expected_origin = sys.argv[2]
expect_vary = sys.argv[3].lower() == "true"

acao = headers.get("access-control-allow-origin", [])
acac = headers.get("access-control-allow-credentials", [])
vary = ", ".join(headers.get("vary", [])).lower()

if expected_origin:
    assert acao == [expected_origin], f"Access-Control-Allow-Origin esperado [{expected_origin}], obtido {acao}"
    assert "*" not in acao, "Wildcard * proibido com credentials: include"
    assert [v.lower() for v in acac] == ["true"], f"Access-Control-Allow-Credentials deve ser true, obtido {acac}"
else:
    assert not acao, f"Origem não autorizada não deve receber ACAO: {acao}"

if expect_vary:
    assert "origin" in [p.strip() for p in vary.split(",")], f"Vary: Origin ausente ({vary!r})"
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

# 3b. Validação CORS (preflight OPTIONS + rejeição de origem não autorizada)
if [[ -n "${CORS_ORIGIN}" ]]; then
  UNTRUSTED_ORIGIN="https://untrusted.invalid.example"
  preflight_code="$(curl -sS --max-time 10 -D "${TMP_DIR}/cors_ok.hdr" -o /dev/null -w "%{http_code}" \
    -X OPTIONS "${API_URL}/api/connectors/consulta_entidade/query" \
    -H "Origin: ${CORS_ORIGIN}" \
    -H "Access-Control-Request-Method: POST" \
    -H "Access-Control-Request-Headers: content-type,x-requested-with")"
  if [[ "${preflight_code}" != "200" && "${preflight_code}" != "204" ]]; then
    echo "FAIL: OPTIONS preflight autorizado (esperado 200/204, obtido ${preflight_code})" >&2
    exit 1
  fi
  assert_cors_headers "${TMP_DIR}/cors_ok.hdr" "${CORS_ORIGIN}" "true"
  python3 - "${TMP_DIR}/cors_ok.hdr" <<'PY'
import sys
headers = {}
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.setdefault(k.strip().lower(), []).append(v.strip().lower())
acah = ", ".join(headers.get("access-control-allow-headers", []))
for required in ("content-type", "x-requested-with"):
    assert required in acah or "*" in acah, f"ACAH sem {required}: {acah!r}"
PY
  echo "PASS: CORS preflight autorizado (${CORS_ORIGIN}, ACAC=true, Vary: Origin, ACAH compatível)"

  bad_post_code="$(curl -sS --max-time 10 -D "${TMP_DIR}/cors_bad.hdr" -o /dev/null -w "%{http_code}" \
    -H "Content-Type: application/json" \
    -H "Origin: ${UNTRUSTED_ORIGIN}" \
    -H "X-Requested-With: SINSE-Client" \
    -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
    -d '{"query":"REF-EVIL-ORIGIN","limit":5}')"
  expect_status "POST com Origin não autorizada bloqueado por CSRF/CORS" "403" "${bad_post_code}"
  assert_cors_headers "${TMP_DIR}/cors_bad.hdr" "" "true"
  echo "PASS: Origin não autorizada rejeitada sem ACAO e com Vary: Origin"
else
  echo "SKIP: Teste CORS cross-origin (defina CORS_ORIGIN ou ALLOWED_ORIGINS)."
fi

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

code="$(login_with_env "ANALYST_IDENTIFIER" "ANALYST_PASSWORD" "${ANALYST_COOKIES}" "${TMP_DIR}/login.hdr")"
expect_status "Login analyst/administrator" "200" "${code}"

if [[ -n "${CORS_ORIGIN}" ]]; then
  assert_cors_headers "${TMP_DIR}/login.hdr" "${CORS_ORIGIN}" "true"
  python3 - "${TMP_DIR}/login.hdr" "${API_URL}" <<'PY'
import sys
api_url = sys.argv[2].lower()
set_cookies = []
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        if line.lower().startswith("set-cookie:"):
            set_cookies.append(line.split(":", 1)[1].strip())
assert set_cookies, "Set-Cookie ausente na resposta de login"
cookie_line = set_cookies[0].lower()
assert "httponly" in cookie_line, f"Cookie sem HttpOnly: {cookie_line!r}"
assert "path=/" in cookie_line, f"Cookie sem Path=/: {cookie_line!r}"
if api_url.startswith("https://"):
    assert "secure" in cookie_line, f"Cookie HTTPS sem Secure: {cookie_line!r}"
    assert "samesite=none" in cookie_line, f"Cookie cross-origin HTTPS deve usar SameSite=None: {cookie_line!r}"
print("PASS: Set-Cookie compatível com credentials: 'include' e cross-origin")
PY
fi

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

origin_query_args=()
if [[ -n "${CORS_ORIGIN}" ]]; then
  origin_query_args=(-H "Origin: ${CORS_ORIGIN}")
fi
code="$(curl -sS --max-time 10 -b "${ANALYST_COOKIES}" -D "${TMP_DIR}/query.hdr" -o "${TMP_DIR}/query.json" -w "%{http_code}" \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  "${origin_query_args[@]}" \
  -X POST "${API_URL}/api/connectors/consulta_entidade/query" \
  -d "{\"query\":\"REF-STAGING-001\",\"limit\":5,\"correlation_id\":\"${CORR_ID}\"}")"
expect_status "POST /api/connectors/consulta_entidade/query válido" "200" "${code}"
if [[ -n "${CORS_ORIGIN}" ]]; then
  assert_cors_headers "${TMP_DIR}/query.hdr" "${CORS_ORIGIN}" "true"
  echo "PASS: POST /api/connectors/consulta_entidade/query com Origin + Cookie preservou CORS e credentials"
fi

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

# 6. Verificação opcional de persistência e sanitização em audit_events (PostgreSQL)
if [[ -n "${DATABASE_URL:-}" ]] && command -v psql >/dev/null 2>&1; then
  PSQL_URL="${DATABASE_URL/postgresql+psycopg:\/\//postgresql:\/\/}"
  PGCONNECT_TIMEOUT=5 psql "${PSQL_URL}" -v ON_ERROR_STOP=1 -v corr_pattern="%${CORR_ID}%" -tA \
    <<< "SELECT detail FROM audit_events WHERE event = 'CONNECTOR_QUERY' AND detail LIKE :'corr_pattern';" \
    > "${TMP_DIR}/connector_audit_details.txt"
  python3 - "${TMP_DIR}/connector_audit_details.txt" "${CORR_ID}" "REF-STAGING-001" <<'PY'
import json, os, re, sys

details_path, expected_corr, query_text = sys.argv[1], sys.argv[2], sys.argv[3]
with open(details_path, encoding="utf-8") as fh:
    lines = [line.strip() for line in fh if line.strip()]

assert len(lines) >= 1, f"Evento CONNECTOR_QUERY não encontrado em audit_events para {expected_corr}"

allowed_keys = {
    "domain",
    "status",
    "source_id",
    "is_synthetic",
    "latency_ms",
    "correlation_id",
    "error_code",
}
forbidden_substrings = (
    query_text.lower(),
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "bearer ",
    "api_key",
    "apikey",
    "secret_ref",
    "payload",
)
# Also verify ANALYST_PASSWORD / AUDITOR_PASSWORD values never appear in audit detail (in-memory only, never printed)
env_secrets = [
    os.environ[k]
    for k in ("ANALYST_PASSWORD", "AUDITOR_PASSWORD")
    if os.environ.get(k)
]
secret_pattern = re.compile(r"\b(?:sk-|ghp_|AIza)[A-Za-z0-9_-]{8,}\b")

for idx, raw in enumerate(lines, start=1):
    parsed = json.loads(raw)
    assert isinstance(parsed, dict), f"detail[{idx}] não é objeto JSON"
    assert set(parsed.keys()) == allowed_keys, f"detail[{idx}] fora da allowlist estrita: {set(parsed.keys())}"
    assert parsed["domain"] == "consulta_entidade", f"domain inesperado: {parsed['domain']!r}"
    assert parsed["correlation_id"] == expected_corr, f"correlation_id divergente: {parsed['correlation_id']!r}"
    assert isinstance(parsed["is_synthetic"], bool), "is_synthetic deve ser booleano"
    assert isinstance(parsed["latency_ms"], (int, float)), "latency_ms deve ser numérico"

    raw_lower = raw.lower()
    for needle in forbidden_substrings:
        assert needle not in raw_lower, f"Termo sensível detectado em CONNECTOR_QUERY.detail[{idx}]: {needle!r}"
    for secret_val in env_secrets:
        assert secret_val not in raw, f"Valor de credencial detectado em CONNECTOR_QUERY.detail[{idx}]"
    assert not secret_pattern.search(raw), f"Padrão de chave/token detectado em CONNECTOR_QUERY.detail[{idx}]"

print(f"PASS: Persistência e sanitização CONNECTOR_QUERY confirmadas (count={len(lines)}, allowlist=7 chaves, sem fuga de segredos/query)")
PY
else
  echo "SKIP: Verificação direta em PostgreSQL (defina DATABASE_URL e garanta psql disponível)."
fi

echo "NOTA: Eventos CONNECTOR_QUERY são append-only (não são apagados automaticamente)."
echo "      Para limpar totalmente o ambiente de staging após validação: docker compose -f docker-compose.staging.yml down -v"
echo "      Para validar HTTP 503 (AUDIT_LOG_FAILED) + rollback, revogue temporariamente INSERT em audit_events apenas em staging isolado."
