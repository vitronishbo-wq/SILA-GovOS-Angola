# SINSE 2.0 — Paridade de API (FastAPI vs Express Preview)

> **Contrato único:** `schemas/contracts/core.v1.json` (`1.0.0`).  
> **Legenda:** `FULL_DB` = persistência PostgreSQL/SQLAlchemy (Alembic); `PREVIEW_MEMORY` = memória local de demonstração/testes (`SINSE_ALLOW_MEMORY_REPO=true`); `503_GATED` = bloqueado fail-closed até `DOSSIERS_STORAGE_ENABLED=true` e migração `0006`.

## 1. Rotas Partilhadas (31)

| Método | Rota | FastAPI (`backend/app/main.py`) | Express Preview (`server.ts`) |
|---|---|---|---|
| `GET` | `/api/health` | `FULL_DB` (sem sessão) | `PREVIEW_MEMORY` (sem sessão) |
| `GET` | `/api/system/status` | `FULL_DB` (expõe `runtime: fastapi-postgresql`, `dossiersStorageEnabled`) | `PREVIEW_MEMORY` (expõe `runtime: node-preview`, `dossiersStorageEnabled`) |
| `GET` | `/api/contracts/core.v1` | `FULL_DB` | `PREVIEW_MEMORY` |
| `GET` | `/api/auth/session` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/auth/identify` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/auth/bootstrap` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/auth/login` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/auth/logout` | `FULL_DB` | `PREVIEW_MEMORY` |
| `GET` | `/api/commands` | `FULL_DB` (filtrado via ABAC/PEP) | `PREVIEW_MEMORY` (filtrado via RBAC) |
| `GET` | `/api/search` | `FULL_DB` (`search:execute` · `administrator`, `analyst` · PEP + auditoria `SEARCH_EXECUTED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) | `PREVIEW_MEMORY` (`search:execute` · `administrator`, `analyst` · auditoria `SEARCH_EXECUTED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) |
| `GET` | `/api/documents` | `FULL_DB` (`documents:read` · `administrator`, `analyst` · PEP + auditoria `DOCUMENT_LIST_VIEWED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) | `PREVIEW_MEMORY` (`documents:read` · `administrator`, `analyst` · auditoria `DOCUMENT_LIST_VIEWED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) |
| `GET` | `/api/documents/:param` | `FULL_DB` (`documents:read` · `administrator`, `analyst` · PEP + `404` se ausente + auditoria `DOCUMENT_VIEWED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) | `PREVIEW_MEMORY` (`documents:read` · `administrator`, `analyst` · `404` se ausente + auditoria `DOCUMENT_VIEWED` · fallback `DADOS FICTÍCIOS` se vazio; `401`/`403` sem mascaramento) |
| `GET` | `/api/audit` | `FULL_DB` (`audit:read`) | `PREVIEW_MEMORY` (`audit:read`) |
| `GET` | `/api/access/roles` | `FULL_DB` (`access:read`) | `PREVIEW_MEMORY` (`access:read`) |
| `GET` | `/api/metadata` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/metadata` | `FULL_DB` | `PREVIEW_MEMORY` |
| `GET` | `/api/metadata/:param` | `FULL_DB` | `PREVIEW_MEMORY` |
| `PUT` | `/api/metadata/:param` | `FULL_DB` | `PREVIEW_MEMORY` |
| `PATCH` | `/api/metadata/:param` | `FULL_DB` | `PREVIEW_MEMORY` |
| `DELETE` | `/api/metadata/:param` | `FULL_DB` (arquivo lógico) | `PREVIEW_MEMORY` (arquivo lógico) |
| `GET` | `/api/metadata/:param/history` | `FULL_DB` | `PREVIEW_MEMORY` |
| `GET` | `/api/metadata/:param/versions` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/metadata/correlate` | `FULL_DB` (síncrono, `correlate.v1`) | `PREVIEW_MEMORY` (síncrono, `correlate.v1`) |
| `POST` | `/api/cross-link/query` | `FULL_DB` (gera `TaskJob`) | `PREVIEW_MEMORY` (gera `TaskJob`) |
| `GET` | `/api/jobs` | `FULL_DB` | `PREVIEW_MEMORY` |
| `GET` | `/api/jobs/:param` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/jobs/:param/cancel` | `FULL_DB` | `PREVIEW_MEMORY` |
| `POST` | `/api/media/ingest` | `FULL_DB` (`media:ingest`, fail-closed/ephemeral) | `PREVIEW_MEMORY` (`media:ingest`, efémero) |
| `GET` | `/api/media` | `FULL_DB` (`documents:read`) | `PREVIEW_MEMORY` (`documents:read`) |
| `GET` | `/api/media/:param` | `FULL_DB` (`documents:read`) | `PREVIEW_MEMORY` (`documents:read`) |
| `POST` | `/api/media/:param/promote` | `FULL_DB` (`metadata:write`, Stage 1 gated) | `PREVIEW_MEMORY` (`metadata:write`, Stage 1 gated) |

## 2. Rotas Exclusivas FastAPI (18)

| Método | Rota | Estado | Nota |
|---|---|---|---|
| `GET` | `/api/connectors/status` | `FULL_DB` | `search:execute` + PEP |
| `POST` | `/api/connectors/:param/query` | `FULL_DB` | `search:execute` + auditoria fail-closed |
| `GET` | `/api/connectors/osint/status` | `FULL_DB` | `search:execute` + PEP |
| `POST` | `/api/connectors/osint/:param/query` | `FULL_DB` | `search:execute` + auditoria fail-closed |
| `GET` | `/api/triage` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/triage` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` (`ALLOW_SYNTHETIC_HTTP_WRITES=false` por omissão) |
| `POST` | `/api/triage/:param/promote` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/triage/:param/discard` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `GET` | `/api/dossiers` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `GET` | `/api/dossiers/:param` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `PATCH` | `/api/dossiers/:param` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/artifacts` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/nodes` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/nodes/:param/artifacts` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/edges` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/timeline` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |
| `POST` | `/api/dossiers/:param/compartments` | `503_GATED` | Requer `DOSSIERS_STORAGE_ENABLED=true` + `0006` |

## 3. Rotas Exclusivas Express Preview (7)

| Método | Rota | Estado | Nota |
|---|---|---|---|
| `GET` | `/api/preview/osint/status` | `PREVIEW_MEMORY` | `server/connectorsPreview.ts` |
| `POST` | `/api/preview/osint/:param/query` | `PREVIEW_MEMORY` | `server/connectorsPreview.ts` |
| `GET` | `/api/preview/triage` | `PREVIEW_MEMORY` | Devolve `503` se sem `repo` |
| `POST` | `/api/preview/triage/:param/promote` | `503_GATED` | Bloqueado fail-closed |
| `POST` | `/api/preview/triage/:param/discard` | `503_GATED` | Bloqueado fail-closed |
| `GET` | `/api/preview/dossiers` | `PREVIEW_MEMORY` | Projectado de metadados (`PUBLICO`, zero arestas inferidas) |
| `POST` | `/api/preview/dossiers` | `503_GATED` | Bloqueado fail-closed |

## 4. Contrato Único de Runtime & CORS

- **Frontend (`src/api/runtime.ts`)**: `resolveApiBaseUrl()` remove barras finais, valida esquema `http(s):` e devolve `""` (mesma origem) quando `VITE_API_URL` está ausente ou coincide com `window.location.origin`. Partilhado entre `src/api/client.ts` e `src/services/autoUpdate.ts`.
- **Express (`server/core.ts` + `server.ts`)**: `parseAllowedOrigins()` e `resolveCanonicalAllowedOrigin()` normalizam `ALLOWED_ORIGINS`, validam `OPTIONS` preflight e alinham CSRF e CORS na mesma regra.
- **FastAPI (`backend/app/config.py` + `backend/app/main.py`)**: `parsed_origins()` normaliza barras finais; `CORSMiddleware` autoriza `GET, POST, PUT, PATCH, DELETE, OPTIONS`.
