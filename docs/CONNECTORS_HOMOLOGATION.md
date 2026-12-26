# Homologação de Conectores Agnósticos — SINSE 2.0

Este documento define os requisitos técnicos e operacionais para ligar conectores externos em modo `live` usando o modelo isolado `backend/app/connectors/http_adapter.py` e os endpoints FastAPI somente-leitura (`GET /api/connectors/status` e `POST /api/connectors/{domain}/query`).

> **Aviso de escopo:** Um *smoke test* HTTP confirma apenas disponibilidade básica e formato do envelope. **Não equivale** a homologação de RBAC, política de cookies/CSRF, persistência fail-closed de auditoria, conformidade legal ou SLA do fornecedor.

---

## 1. Domínios e modo predefinido

Domínios fechados (`v1`):
- `consulta_entidade` (`ConsultaEntidadePort`)
- `registo_fiscal` (`RegistoFiscalPort`)
- `registo_automovel` (`RegistoAutomovelPort`)
- `fontes_abertas` (`FontesAbertasPort`)

**Modo predefinido seguro:** `simulated` (`status=SIMULADO`, `is_synthetic=true`, zero rede).

Estados canónicos devolvidos no `ConnectorEnvelope`:
`SIMULADO | LIGADO | INDISPONIVEL | ERRO`

---

## 2. Variáveis `.env`

Por domínio (`<DOMINIO>` em `CONSULTA_ENTIDADE`, `REGISTO_FISCAL`, `REGISTO_AUTOMOVEL`, `FONTES_ABERTAS`):

| Variável | Valores / Padrão | Descrição |
| --- | --- | --- |
| `CONNECTOR_<DOMINIO>_MODE` | `simulated` \| `live` \| `disabled` (default: `simulated`) | Modo operacional explícito. |
| `CONNECTOR_<DOMINIO>_BASE_URL` | `https://...` (vazio em `simulated`) | Endpoint HTTPS do fornecedor homologado (bloqueia loopback, privados, link-local, `.local`/`.localdomain`, query/fragment e credenciais na URL). |
| `CONNECTOR_<DOMINIO>_TIMEOUT_MS` | `1..120000` (default: `5000`) | Timeout estrito por pedido. |
| `CONNECTOR_<DOMINIO>_MAX_RETRIES` | `0..5` (default: `2`) | Tentativas apenas em leituras idempotentes (`429/502/503/504`/timeout). |
| `CONNECTOR_<DOMINIO>_API_KEY_REF` | Nome de env var ou `vault://`/`secret://`/`gsm://` | Referência ao segredo; **nunca** o valor literal da credencial. |

Configuração de integração API / frontend:
- `VITE_API_URL`: origem da API FastAPI quando o frontend e a API correm em origens distintas.
- `ALLOWED_ORIGINS`: lista separada por vírgulas de origens autorizadas (ex.: `https://app.exemplo.ao`).
- `DATABASE_URL`: PostgreSQL com as migrações `0001..0003` aplicadas (`audit_events` obrigatório).
- `SESSION_COOKIE_NAME`: `sinse_session` (default).

---

## 3. Autenticação, RBAC e headers

- **Endpoints FastAPI:**
  - `GET /api/connectors/status`
  - `POST /api/connectors/{domain}/query`
- **Permissão real existente no `ROLE_MATRIX`:** `search:execute` (`administrator` e `analyst` permitidos; `auditor` recebe `403`; sem sessão recebe `401`).
- **Headers enviados pelo cliente web (`src/api/client.ts`):**
  - `Content-Type: application/json`
  - `X-Requested-With: SINSE-Client` (exigido pelo middleware CSRF quando `Origin` não está presente)
  - `Origin` (validado estritamente contra `ALLOWED_ORIGINS` ou `Host` em chamadas de browser)
- **Headers enviados internamente pelo adaptador HTTP ao fornecedor:**
  - `Accept: application/json`
  - `Authorization: Bearer <segredo_resolvido>` (nunca registado em logs, envelopes ou auditoria)
  - `X-Correlation-ID: <correlation_id>`

---

## 4. Timeouts, retries, idempotência e bulkhead

- `HttpConnectorAdapterBase` usa `execute_with_resilience`:
  - **Leituras idempotentes (`GET`):** retry com *backoff* exponencial + *jitter* estritamente em `429`, `502`, `503`, `504` e `TimeoutError`.
  - **Mutações (`idempotent=False`):** retry cego bloqueado explicitamente (`RETRY_BLOCKED_NON_IDEMPOTENT`).
  - **Bulkhead:** concorrência limitada por `BulkheadGuard` (`BULKHEAD_SATURATED` → `INDISPONIVEL`).
  - **Fail-closed para `LIGADO`:** exige (1) adaptador registado, (2) endpoint HTTPS válido, (3) segredo resolvido via `resolve_secret_ref` e (4) conectividade verificada via `probe_connectivity()` **dentro da validade temporal (`probe_ttl_seconds`, padrão `300s`, limites `1..3600s`)**. Sondas expiradas (`CONNECTIVITY_PROBE_EXPIRED`) ou invalidadas após falhas esgotadas de ligação (`TIMEOUT`, `CONNECTION_ERROR`, `HTTP_502/503/504`) devolvem `INDISPONIVEL` até nova sonda bem-sucedida. Caso falte qualquer condição — ou se um adaptador `live` devolver indevidamente `SIMULADO`/`is_synthetic=true` (`MOCK_REJECTED_IN_LIVE_MODE`) — devolve `INDISPONIVEL` sem *fallback* silencioso para `SIMULADO`.

---

## 5. Contrato `ConnectorEnvelope` e códigos de erro

Os 9 campos canónicos do envelope (`v1`):
`status`, `source_id`, `contract_version`, `fetched_at_utc`, `correlation_id`, `is_synthetic`, `payload`, `error_code`, `latency_ms`.

Tratamento HTTP / normalização no frontend:

| Origem | Código / HTTP | Comportamento |
| --- | --- | --- |
| Auth | `401` | Sessão ausente ou expirada. |
| RBAC | `403` | Permissão `search:execute` ausente. |
| Validação de domínio / payload | `400` / `422` | Erro normalizado a partir de `error` ou `detail` (FastAPI). |
| Auditoria obrigatória indisponível | `503` (`AUDIT_LOG_FAILED`) | `db.rollback()` + resposta fail-closed sem devolver sucesso. |
| Conector desativado / não configurado / segredo ou rede ausente | `200` com `status=INDISPONIVEL` | `CONNECTOR_DISABLED`, `ADAPTER_NOT_CONFIGURED`, `ENDPOINT_NOT_CONFIGURED`, `INVALID_ENDPOINT_URL`, `SECRET_NOT_CONFIGURED`, `SECRET_NOT_RESOLVED`, `CONNECTIVITY_NOT_VERIFIED`, `CONNECTIVITY_PROBE_EXPIRED`, `MOCK_REJECTED_IN_LIVE_MODE`, `BULKHEAD_SATURATED`, `TIMEOUT`, `CONNECTION_ERROR`, `HTTP_429/502/503/504`. |
| Exceção interna ou payload upstream inválido | `200` com `status=ERRO` | `CONNECTOR_EXCEPTION`, `INVALID_UPSTREAM_PAYLOAD`, `HTTP_4xx/5xx` (sem stack trace nem vazamento de segredos). |
| Rede / Timeout no cliente | `0` / `408` | `NETWORK_ERROR` / `TIMEOUT`. |
| Envelope fora do contrato | `502` | `INVALID_ENVELOPE` (validação defensiva no cliente). |

---

## 6. CORS e cookies

- `CORSMiddleware` no FastAPI está configurado com `allow_credentials=True`, métodos `GET, POST, PUT, PATCH, DELETE, OPTIONS` e headers `Content-Type, X-Requested-With, X-Bootstrap-Token, Authorization`.
- Em HTTPS (`APP_ENV=production` ou `X-Forwarded-Proto: https`), o FastAPI emite cookies `HttpOnly; Secure; SameSite=None`.
- **Nota de divergência conhecida entre ambientes:** o preview Node.js (`server/core.ts`) acrescenta o atributo `Partitioned` aos cookies HTTPS (CHIPS, útil em *iframes* de preview); o FastAPI usa `response.set_cookie(...)` sem `Partitioned` por compatibilidade com versões de Starlette. Para *cross-site iframe* em produção, validar suporte a `Partitioned` no proxy reverso ou alinhar as origens sob o mesmo *site*.

---

## 7. Exemplos de *smoke tests* (não substituem homologação)

Substituir `<API_URL>` e `<COOKIE_FILE>` pelos valores do ambiente de staging:

```bash
# 1. Autenticar (cookie HttpOnly gravado localmente fora do repositório)
curl -fsS -c /tmp/sinse_cookies.txt \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "<API_URL>/api/auth/login" \
  -d '{"identifier":"<UTILIZADOR>","password":"<CREDENCIAL>"}'

# 2. Verificar estado dos 4 domínios (esperado: sem nomes/valores de segredos)
curl -fsS -b /tmp/sinse_cookies.txt \
  "<API_URL>/api/connectors/status"

# 3. Consulta somente-leitura com correlation_id explícito
curl -fsS -b /tmp/sinse_cookies.txt \
  -H "Content-Type: application/json" \
  -H "X-Requested-With: SINSE-Client" \
  -X POST "<API_URL>/api/connectors/consulta_entidade/query" \
  -d '{"query":"REF-DEMO-001","limit":5,"correlation_id":"smoke-001"}'
```

Checklist mínimo pós-*smoke test* para homologação real:
1. Confirmar `401` sem cookie e `403` com perfil `auditor`.
2. Confirmar que `POST /api/auth/login` aplica `HttpOnly; Secure; SameSite=None` sob HTTPS e bloqueia `Origin` não autorizado (`403`).
3. Confirmar registo `CONNECTOR_QUERY` em `audit_events` (incluindo consultas com falha/indisponível) e resposta `503` (`AUDIT_LOG_FAILED`) se a escrita de auditoria falhar.
4. Confirmar com o fornecedor real: base legal, SLA, rotação de credenciais no cofre, comportamento em `429/502/503/504`/timeout e ausência de PII não autorizada nos payloads e logs.
5. Remover `/tmp/sinse_cookies.txt` após o teste.

---

## 8. Proveniência temporal (`fetched_at_utc`) e ambiente reproduzível de staging

- **Semântica de `fetched_at_utc` (9 campos canónicos preservados):**
  - **Modo `live` / `disabled`:** representa **sempre** o instante UTC de receção/avaliação local no SINSE (`clock()`). Qualquer carimbo temporal de origem do fornecedor permanece intacto dentro de `payload`, evitando confundir relógio do fornecedor com hora de receção local.
  - **Modo `simulated`:** preserva o carimbo UTC determinístico da geração sintética (ou usa `clock()` se ausente/inválido).
- **Arranque reproduzível (staging/local com `backend/requirements.txt` + PostgreSQL 16 + migrações `0001..0003`):**

```bash
export POSTGRES_PASSWORD='<definir_segredo_staging>'
export SINSE_ENABLE_BOOTSTRAP=true
export SINSE_BOOTSTRAP_TOKEN='<min_16_chars_staging>'
docker compose -f docker-compose.staging.yml up -d
```

- **Execução da validação HTTP real + persistência em `audit_events`:**

```bash
API_URL=http://127.0.0.1:8000 \
ANALYST_IDENTIFIER='<utilizador_analyst_ou_admin>' \
ANALYST_PASSWORD='<credencial_staging>' \
AUDITOR_IDENTIFIER='<utilizador_auditor_opcional>' \
AUDITOR_PASSWORD='<credencial_auditor_opcional>' \
DATABASE_URL="postgresql://sinse_app:${POSTGRES_PASSWORD}@127.0.0.1:5432/sinse_staging" \
bash scripts/verify_connectors_staging.sh
```

