# SINSE 2.0 — Registo de Dívidas Tecnológicas e Capacidades por Concluir

- **Sistema:** SINSE 2.0 (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Data de referência:** 2026-12-29
- **Âmbito:** Inventário técnico e executivo do estado real do repositório (`backend/`, `server/`, `src/`, `schemas/`, `scripts/`, `.github/workflows/ci.yml`).
- **Baseline local verificada (sem daemon PostgreSQL nem acesso remoto no sandbox):** `bash scripts/verify_offline.sh` (`[1/8]..[8/8]`) aprovado (`exit 0`), `python3 -m unittest discover -s backend/tests -v` (**309 testes, 0 falhas, 3 ignorados**: `Phase53LivePostgresIntegrationPlaceholder`, `GeoConfigG2Tests.test_settings_runtime_validation_with_pydantic` e teste PostGIS real), `npx tsc --noEmit` (`exit 0`), `npm run build` (`exit 0`), `bash -n scripts/*.sh` (11/11 válidos) e `backend/tests/test_integrated_journey_e2e.py` incluído.
- **Acesso remoto / infra no sandbox:** `NO_REMOTE_ACCESS_IN_SANDBOX` (sem `.git`, `gh`, `psql`, `alembic`, `docker`, `PyYAML`/`actionlint`, `DATABASE_URL` ou `STAGING_DOSSIERS_DATABASE_URL`). Nenhuma execução PostgreSQL 16, PostGIS, staging ou produção foi realizada neste ambiente.

---

## Princípio de Leitura — Três Camadas de Maturidade

Este registo existe para impedir ambiguidades em apresentações institucionais, auditorias e decisões de arquitectura. Deve distinguir-se sempre:

1. **Funcionalidade implementada** — código, contratos de API, políticas RBAC/ABAC, adapters *fail-closed* e testes unitários/offline existentes e verificados no repositório.
2. **Capacidade validada em ambiente real** — execução ponta-a-ponta comprovada contra PostgreSQL/PostGIS real, armazenamento durável, serviços externos ou dados oficiais homologados, com evidência rastreável (ambiente, data, SHA/versão e registo de execução).
3. **Capacidade avançada dependente de tecnologia ou integração adicional** — evolução analítica, escalabilidade ou fonte externa ainda não contratada, não configurada ou deliberadamente adiada até haver métricas reais que a justifiquem.

> **Objectivo de honestidade técnica:** O SINSE 2.0 já dispõe de alicerces sérios de arquitectura, governação, segurança *fail-closed*, auditoria *append-only*, controlo de divulgação (*tear-line*), pipeline multimédia, correlação determinística e Watchlists/Outbox. **Não é** — e não deve ser apresentado como — equivalente ao Palantir Gotham. Este documento demonstra com rigor o que existe, o que está comprovado e o que falta para fechar cada lacuna.

---

## Taxonomia de Estados e Regra de Promoção

| Estado Oficial | Significado Rigoroso |
| --- | --- |
| `IMPLEMENTADO` | Código, contratos e testes unitários/offline presentes no repositório; comportamento *fail-closed* garantido. **Não** comprova operação em ambiente real. |
| `SIMULADO` | Operacional apenas em modo de demonstração ou com adapters sintéticos explicitamente rotulados (`DADOS FICTÍCIOS` / `in-memory-preview` / `Simulated*Adapter`). |
| `NOT_CONFIGURED` | Adapter explícito *fail-honest* ou *feature flag* desactivada por omissão; devolve estado honesto (`NOT_CONFIGURED` ou `503`) sem fabricar resultados. |
| `BLOCKED` | Dependente de ambiente, credencial, decisão institucional, base de dados externa, aprovação humana ou homologação jurídica/técnica fora do repositório. |
| `VALIDADO EM AMBIENTE REAL` | Validado ponta-a-ponta em ambiente real (staging/homologação/produção) com evidência arquivada (data, ambiente, SHA, comando/job e resultado). |

**Regra obrigatória de promoção:** Um módulo **nunca** transita para `VALIDADO EM AMBIENTE REAL` apenas porque compila, passa `tsc`/`lint` ou aprova testes unitários offline. A promoção exige: (1) evidência de execução contra infraestrutura real, (2) data e identificador de commit/release, (3) confirmação de auditoria e *fail-closed*, e (4) registo do responsável técnico que validou.

---

## Quadro-Síntese Executivo (`TD-01` a `TD-12`)

| ID | Capacidade / Dívida | Prioridade | Estado Actual | Dono | Bloqueador Principal | Ficheiros-Chave Reais |
| --- | --- | :---: | --- | :---: | --- | --- |
| `TD-01` | OCR (imagens e PDFs digitalizados) | `P1` | `NOT_CONFIGURED` | Misto | Escolha/infra de motor OCR e corpus PT-AO | `backend/app/media/infrastructure/adapters/unconfigured_ocr.py`, `gs_pdf_extractor.py` |
| `TD-02` | STT (transcrição de áudio e vídeo) | `P1` | `NOT_CONFIGURED` | Misto | Escolha/infra de motor STT (ex.: Whisper) e política de retenção | `backend/app/media/infrastructure/adapters/unconfigured_transcriber.py`, `audio_metadata_extractor.py`, `video_metadata_extractor.py` |
| `TD-03` | Persistência PostgreSQL e migração Watchlists `0009` | `P0` | `IMPLEMENTADO` / `BLOCKED` (PG16/staging) | Misto | Execução real em CI PG16 e staging; `migrate-db` ainda fixado em `0008` | `backend/alembic/versions/0009_watchlists_outbox_persistence.py`, `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py`, `scripts/verify_watchlists_pg16.sh` |
| `TD-04` | Armazenamento durável de documentos e multimédia | `P0` | `NOT_CONFIGURED` (apenas efémero) | Humano + Agente | Provisionamento S3/MinIO/GCS privado + adapter activo | `backend/app/media/infrastructure/adapters/ephemeral_blob_store.py`, `storage_resolver.py` |
| `TD-05` | Conectores e fontes externas reais / OSINT | `P1` | `NOT_CONFIGURED` / `SIMULADO` | Humano + Agente | Credenciais, contratos/SLAs, base legal e homologação de rede | `backend/app/connectors/osint_providers.py`, `simulated.py`, `http_adapter.py`, `docs/CONNECTORS_HOMOLOGATION.md` |
| `TD-06` | Provider de clearance e ciclo de vida de operadores | `P0` | `NOT_CONFIGURED` | Humano + Agente | Decisão institucional (ADR-0001), provisioning real e activação controlada | `backend/app/clearance_provider.py`, `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`, `docs/RUNBOOK_0004_ABAC_CLEARANCE.md` |
| `TD-07` | GEO, PostGIS e dados oficiais IGCA | `P2` | `NOT_CONFIGURED` / `BLOCKED` | Humano + Agente | Dataset oficial IGCA com checksum SHA-256 + promoção de rascunho SQL | `backend/app/geo/config.py`, `postgis_repository.py`, `schemas/migrations_draft/0009_geo_postgis_foundation.sql` |
| `TD-08` | Resolução de entidades e correlação inteligente | `P2` | `IMPLEMENTADO` (determinístico v1) | Agente + Humano | Ausência de normalização probabilística/aliases e corpus avaliado | `backend/app/domain.py` (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`) |
| `TD-09` | Grafo de entidades e análise de relações | `P2` | `IMPLEMENTADO` (relacional / `503` sem DB) | Agente | Sem base de grafo dedicada nem algoritmos de centralidade/comunidades | `backend/app/dossiers.py`, `backend/app/models.py` (`dossier_nodes`, `dossier_edges`) |
| `TD-10` | Orquestração e processamento assíncrono | `P1` | `IMPLEMENTADO` (worker PG + `SKIP LOCKED`) | Misto | Prova sob concorrência real PG16; sem broker distribuído (Kafka/fila) | `backend/app/watchlists/worker.py`, `backend/app/main.py` (`_app_lifespan`), `task_jobs` |
| `TD-11` | Pesquisa documental e exploração de conhecimento | `P1` | `IMPLEMENTADO` (filtro Python básico) | Agente | Sem FTS PostgreSQL (`tsvector`/`pg_trgm`), OpenSearch ou pesquisa semântica | `backend/app/main.py` (`search`), `backend/app/media/domain/policies.py` |
| `TD-12` | Briefings PDF, dossiers e divulgação controlada | `P1` | `IMPLEMENTADO` / `BLOCKED` (`DOSSIERS_STORAGE_ENABLED=false`) | Misto | Activação de armazenamento `0006`, clearance real e homologação jurídica | `backend/app/disclosure.py`, `backend/app/tear_line.py`, `backend/app/dossiers_storage_gating.py` |

> **Nota sobre a contagem actual:** **0 capacidades** entre `TD-01` e `TD-20` têm estado `VALIDADO EM AMBIENTE REAL` comprovado neste checkout/sandbox. Os blocos `IMPLEMENTADO` estão cobertos por testes offline (309 testes Python, 3 ignorados; suíte Node/TS e `build`), mas dependem da execução de CI PostgreSQL 16 e staging para promoção. Ver também a secção 3 (`TD-13` a `TD-20`) e a matriz de rastreabilidade completa na secção 4.

---

## 1. Dívidas Tecnológicas Prioritárias (`TD-01` a `TD-07`)

### `TD-01` — OCR: Reconhecimento de Texto em Imagens e Documentos Digitalizados

- **Estado Oficial:** `NOT_CONFIGURED`
- **Prioridade:** `P1` | **Dono:** Misto (Humano: decisão de motor/infra; Agente: implementação do adapter)
- **Módulos Reais:** `backend/app/media/infrastructure/adapters/unconfigured_ocr.py` (`UnconfiguredOcrEngine`), `backend/app/media/infrastructure/adapters/gs_pdf_extractor.py` (`GhostscriptPdfTextExtractor`), `backend/app/media/service.py`, `backend/app/media/vertical_slice.py`
- **O que já existe:**
  - Extracção nativa de texto PDF via `GhostscriptPdfTextExtractor` com limites de recursos e ambiente mínimo isolado.
  - Validação de bytes PDF (`validate_pdf_bytes`), cálculo SHA-256 e persistência de metadados de estado (`chk_media_assets_ocr_status` em `backend/app/models.py`: `COMPLETED`, `PARTIAL`, `UNAVAILABLE`, `NOT_CONFIGURED`, `FAILED`).
  - Adapter explícito *fail-honest* `UnconfiguredOcrEngine` que devolve `ExtractorMode.NONE` / `ExtractionStatus.NOT_CONFIGURED` (`OCR_ENGINE_NOT_CONFIGURED`) sem fabricar texto.
- **Dependência tecnológica concreta / o que falta provar:**
  - Selecção e aprovisionamento de motor OCR real (ex.: Tesseract PT/EN *on-premise* isolado ou serviço aprovado sem fuga de dados classificados).
  - Tratamento de PDFs digitalizados multi-página, rotação, ruído, confiança por página e tempos limite/CPU/memória.
  - Integração do texto OCR na indexação documental (`TD-11`) com separação clara entre texto nativo e texto OCR.
- **Trabalho necessário:** Implementar adapter que satisfaça o port `OcrEngine`, configurar contentor/worker isolado com pacote de língua portuguesa, manter *fallback* honesto `FAILED`/`PARTIAL` em páginas ilegíveis e auditar taxa de erro.
- **Critério objectivo de aceitação:** Ingestão ponta-a-ponta de PDF digitalizado e imagem (JPEG/PNG/TIFF) em português devolve texto com confiança registada, SHA-256 inalterado, `ocr_status=COMPLETED` persistido em PostgreSQL (`0007_media_assets_persistence`) e métrica de precisão medida em conjunto de referência não-sensível.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (validados apenas contratos *fail-honest* e slice PDF nativo em testes unitários: `test_media_pdf_foundation.py`, `test_media_vertical_slice.py`).
- **Dependências:** `TD-04` (armazenamento durável dos originais), `TD-11` (pesquisa sobre texto extraído).

### `TD-02` — STT: Transcrição de Áudio e Vídeo

- **Estado Oficial:** `NOT_CONFIGURED`
- **Prioridade:** `P1` | **Dono:** Misto (Humano: hardware/modelo/política; Agente: adapter e pipeline)
- **Módulos Reais:** `backend/app/media/infrastructure/adapters/unconfigured_transcriber.py` (`UnconfiguredTranscriber`), `backend/app/media/infrastructure/adapters/audio_metadata_extractor.py` (`BoundedAudioMetadataExtractor`), `backend/app/media/infrastructure/adapters/video_metadata_extractor.py`, `backend/app/media/service.py`
- **O que já existe:**
  - Inspecção segura de metadados técnicos (WAV, FLAC, OGG, MP3, M4A, MP4/EBML via parsers limitados e suporte opcional a `ffprobe`).
  - Integração com contrato de jobs (`task_jobs`) e validação de integridade SHA-256.
  - Adapter *fail-honest* `UnconfiguredTranscriber` que devolve `ExtractionStatus.NOT_CONFIGURED` com zero segmentos, zero *timestamps* e zero oradores inventados.
- **Dependência tecnológica concreta / o que falta provar:**
  - Motor STT aprovado *on-premise* (ex.: Whisper / faster-whisper em CPU/GPU isolada) afinado ou avaliado em português de Angola (sotaques, ruído telefónico, múltiplos oradores).
  - Segmentação com *timestamps*, opcionalmente diarização de oradores, e limites de duração/tamanho para prevenir exaustão do worker.
- **Trabalho necessário:** Implementar adapter para `TranscriberPort`, ligar à fila assíncrona (`TD-10`) com estado auditado, e garantir que metadados/transcrições respeitam a classificação do ficheiro de origem.
- **Critério objectivo de aceitação:** Áudio e vídeo de referência em português processados de forma assíncrona geram segmentos com *timestamps* fiéis, auditoria de execução, ausência de PII inventada e WER (taxa de erro de palavra) registada no relatório de homologação.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (validados apenas contratos *fail-honest* e metadados em `test_media_audio_slice.py`, `test_media_video_slice.py`).
- **Dependências:** `TD-04`, `TD-10`, `TD-11`.

### `TD-03` — Persistência PostgreSQL e Migração Watchlists `0009`

- **Estado Oficial:** `IMPLEMENTADO` / `BLOCKED` (aguarda execução real em CI PostgreSQL 16 e staging)
- **Prioridade:** `P0` | **Dono:** Misto (Agente: concluído localmente; Humano: executar CI remoto, staging e decisão sobre produção)
- **Módulos Reais:**
  - `backend/alembic/versions/0009_watchlists_outbox_persistence.py` (`down_revision = "0008_role_permission_bootstrap"`, head linear único)
  - `backend/app/models.py` (6 tabelas ORM: `watchlists`, `watchlist_versions`, `watchlist_alerts`, `watchlist_outbox`, `watchlist_dead_letters`, `watchlist_alert_transitions`; 3 triggers *append-only*)
  - `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py` (`SqlAlchemyWatchlistRepository`)
  - `backend/app/watchlists/worker.py` (`WatchlistOutboxWorker`, `WatchlistWorkerRunner`)
  - `backend/app/main.py` (8 rotas `/api/watchlists*`, arranque/paragem automática em `_app_lifespan`, `503 PERSISTENCE_NOT_CONFIGURED` sem fallback em memória)
  - `scripts/verify_watchlists_pg16.sh` e `.github/workflows/ci.yml` (`verify-postgres-ephemeral`, `staging-dossiers-acceptance`, `migrate-db`)
- **O que já existe:**
  - Paridade 1:1 verificada entre `0009_watchlists_outbox_persistence.py` e `models.py` (6 tabelas, 10 índices, 71 constraints, 17 FKs `ON DELETE RESTRICT`, 3 triggers `append-only`: `trg_watchlist_versions_append_only`, `trg_watchlist_dead_letters_append_only`, `trg_watchlist_alert_transitions_append_only`).
  - As 8 rotas FastAPI de Watchlists estão registadas em `backend/app/pep.py` (50 rotas protegidas / 59 totais) e alinhadas com o cliente tipado (`src/api/runtime.ts`, `src/api/client.ts`, `src/components/WatchlistsPanel.tsx`).
  - Worker usa `FOR UPDATE SKIP LOCKED`, recuperação de *leases* expirados, *retries* com *backoff*, envio para *dead-letter* e transição persistida e auditada `PROCESSAMENTO → ENTREGUE` (com `poll_alerts` estritamente *read-only* e filtrado em SQL por `classification_rank <= max_classification_rank`).
  - `staging-dossiers-acceptance` em `.github/workflows/ci.yml` aceita explicitamente a cadeia linear `0006_dossiers_triage`, `0007_media_assets_persistence`, `0008_role_permission_bootstrap`, `0009_watchlists_outbox_persistence`.
- **Dependência tecnológica concreta / o que falta provar:**
  - Execução real de `verify-postgres-ephemeral` (incluindo `bash scripts/verify_watchlists_pg16.sh`) contra PostgreSQL 16.
  - Aplicação controlada em **staging** (nunca produção primeiro), verificando `alembic_version`, arranque real FastAPI/worker, smoke tests ponta-a-ponta, persistência após reinício e rollback `0009 → 0008`.
  - **Divergência intencional pendente de decisão humana:** o job manual de produção `migrate-db` em `.github/workflows/ci.yml` continua fixado em `TARGET_REV="0008_role_permission_bootstrap"` (`run_migrations: false`). Só deve ser actualizado para `0009_watchlists_outbox_persistence` após staging aprovado.
- **Critério objectivo de aceitação:** Job `verify-postgres-ephemeral` verde em PostgreSQL 16 real (upgrade `0008→0009`, concorrência `FOR UPDATE SKIP LOCKED`, rollback em falha de `audit_events`, triggers *append-only*, recuperação de *leases* e downgrade `0009→0008`) + evidência de smoke test em staging após reinício.
- **Evidência actual:**
  - Local/offline: `test_watchlists_persistence.py`, `test_integrated_journey_e2e.py`, `test_dossiers_triage_phase5_4.py`, `test_clearance_provider_gating.py` e `verify_offline.sh` (`[1/8]..[8/8]`) aprovados; `bash -n` válido em todos os `scripts/*.sh` e AST dos 4 blocos Python de `scripts/verify_watchlists_pg16.sh` válido.
  - **Correcções concretas de allowlist `0009` aplicadas (sem wildcard):** alinhadas `backend/app/dossiers_storage_gating.py`, `backend/app/clearance_provider.py`, `scripts/verify_migrations_0005_dryrun.sh`, `scripts/verify_dossiers_triage_pg16.sh` e `scripts/verify_append_only_role_pg16.sh` para aceitar o head linear `0009_watchlists_outbox_persistence` (mantendo `DOSSIERS_STORAGE_ENABLED=false`, `CLEARANCE_PROVIDER_ENABLED=false` e `migrate-db` em `0008_role_permission_bootstrap`).
  - PostgreSQL 16 / Staging / Produção: `NOT_EXECUTED_IN_SANDBOX` (`NO_REMOTE_ACCESS_IN_SANDBOX`).
- **Dependências:** Base obrigatória para `TD-10` e promoção operacional de Watchlists.

### `TD-04` — Armazenamento Durável de Documentos e Multimédia

- **Estado Oficial:** `NOT_CONFIGURED`
- **Prioridade:** `P0` | **Dono:** Humano (provisionamento infra) + Agente (adapter S3/MinIO/GCS)
- **Módulos Reais:** `backend/app/media/infrastructure/adapters/ephemeral_blob_store.py` (`EphemeralLocalBlobStore`), `backend/app/media/infrastructure/adapters/storage_resolver.py` (`resolve_media_blob_store`, `MEDIA_STORAGE_BACKEND`), `backend/app/media/infrastructure/adapters/sqlalchemy_media_repository.py`
- **O que já existe:**
  - Abstração `MediaBlobStore` com gravação confinada, verificação pós-escrita (*read-back*) e bloqueio explícito de URLs públicas (`assert_no_public_url`).
  - `resolve_media_blob_store` opera em modo `ephemeral` (directório temporário local) e **falha fechado** para qualquer outro valor (incluindo `"s3"` ou `"minio"`) enquanto não existir adapter real activo.
  - Persistência de metadados multimédia (`0007_media_assets_persistence`: `media_assets`, `media_asset_compartments`, `media_asset_attestations`).
- **Dependência tecnológica concreta / o que falta provar:**
  - Provisionamento de *object storage* privado (S3 compatível, MinIO *on-premise* ou bucket privado com encriptação em repouso/trânsito, versionamento, *lifecycle* e sem acesso público).
  - Implementação do adapter durável, política de retenção/eliminação segura, reconciliação de órfãos e prova de *backup/restore* coordenado entre PostgreSQL e object storage.
- **Critério objectivo de aceitação:** Upload de PDF/imagem/áudio/vídeo persiste fora do disco do contentor, sobrevive a reinício/redeploy, falha fechado se `checksum` divergir e é recuperável no teste de *restore* conjunto com o PostgreSQL.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (validados apenas contratos efémeros em `test_media_persistence_phase_b.py`; `scripts/verify_media_persistence_pg16.sh` não executado neste sandbox).
- **Dependências:** Desbloqueia `TD-01`, `TD-02` e persistência real de evidências em `TD-12`.

### `TD-05` — Conectores e Fontes Externas Reais / OSINT

- **Estado Oficial:** `NOT_CONFIGURED` (OSINT *live*) / `SIMULADO` (conectores institucionais)
- **Prioridade:** `P1` | **Dono:** Humano (acesso, base legal, SLAs, credenciais) + Agente (adaptação e testes de staging)
- **Módulos Reais:**
  - OSINT: `backend/app/connectors/osint_providers.py` (`OsmNominatimProvider` [`osm_nominatim`], `RdapNetworkProvider` [`rdap_network`], `GdeltEventsProvider` [`gdelt_events`], `GleifEntitiesProvider` [`gleif_entities`]), `backend/app/connectors/osint_triage_service.py`
  - Institucionais (simulados): `backend/app/connectors/simulated.py` (`SimulatedConsultaEntidadeAdapter`, `SimulatedRegistoFiscalAdapter`, `SimulatedRegistoAutomovelAdapter`, `SimulatedFontesAbertasAdapter`)
  - Infraestrutura: `backend/app/connectors/http_adapter.py`, `resilience.py`, `secrets.py`, `open_sources_adapter.py`, `docs/CONNECTORS_HOMOLOGATION.md`
- **O que já existe:**
  - Contratos agnósticos, *rate limiting* global (`GlobalRateLimiter`), cache LRU (`OsintLruCache`), *circuit breaker* (`OsintCircuitBreaker`), *timeouts*, sanitização e gestão de segredos fora do código.
  - Endpoints somente-leitura `/api/connectors/status`, `/api/connectors/{domain}/query`, `/api/connectors/osint/status` e `/api/connectors/osint/{provider_id}/query`.
  - Flag global `OSINT_LIVE_ENABLED=false` por omissão e *modes* de conectores institucionais explicitamente separados.
- **Dependência tecnológica concreta / o que falta provar:**
  - Autorização institucional, base legal, credenciais válidas e SLAs para fontes oficiais angolanas (consulta de entidades, registo fiscal, registo automóvel) — actualmente apenas `SIMULADO`.
  - Configuração de *egress* de rede, `OSINT_USER_AGENT`, *rate limits* conformes com termos de uso e testes reais de *circuit breaker*/*timeout*/erro 429/5xx contra `osm_nominatim`, `rdap_network`, `gdelt_events` e `gleif_entities`.
- **Critério objectivo de aceitação:** Execução controlada de `scripts/verify_connectors_staging.sh` em staging com pelo menos 1 conector real homologado (envelope válido, auditoria de chamada, *timeout* respeitado, erro externo tratado sem *fallback* silencioso para dados fictícios) e documento `docs/CONNECTORS_HOMOLOGATION.md` assinado.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (testados apenas com *mocks*/offline em `test_osint_providers.py`, `test_osint_triage_integration.py`, `test_connectors.py`, `test_connectors_api.py`).
- **Dependências:** Alimenta `TD-08` (resolução/correlação) e `TD-03` (alertas Watchlists com dados reais).

### `TD-06` — Provider de Clearance e Ciclo de Vida de Operadores

- **Estado Oficial:** `NOT_CONFIGURED`
- **Prioridade:** `P0` | **Dono:** Humano (governação de credenciação e decisão ADR-0001) + Agente (integração e validação PG16)
- **Módulos Reais:** `backend/app/clearance_provider.py` (`UnconfiguredClearanceProvider`, `SqlAlchemyDraftClearanceProvider`), `backend/app/authz_abac.py`, `backend/app/pep.py`, `backend/alembic/versions/0004_abac_clearance.py`, `backend/alembic/versions/0008_role_permission_bootstrap.py`, `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`, `docs/RUNBOOK_0004_ABAC_CLEARANCE.md`
- **O que já existe:**
  - PEP centralizado (`backend/app/pep.py`) com matriz explícita de acesso para 50 rotas protegidas (59 totais).
  - Regras ABAC com semântica *fail-closed* e tratamento de conflitos documentado em `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`.
  - `CLEARANCE_PROVIDER_ENABLED=false` por omissão; enquanto desactivado, `UnconfiguredClearanceProvider` retém conteúdos acima de `PUBLICO` e impede escalonamento de privilégio.
  - Migração `0008_role_permission_bootstrap` para *bootstrap* controlado de papéis e permissões.
- **Dependência tecnológica concreta / o que falta provar:**
  - Emissão, renovação, suspensão e revogação real de credenciais/compartimentos de operadores (incluindo *double-approval* ou processo institucional aprovado).
  - Execução de `scripts/verify_adr0001_clearance_pg16.sh` contra PostgreSQL 16 real e validação de conflitos, expiração e revogação imediata de sessões.
- **Critério objectivo de aceitação:** `CLEARANCE_PROVIDER_ENABLED=true` apenas após aprovação institucional do runbook, `verify_adr0001_clearance_pg16.sh` verde, e teste ponta-a-ponta confirmando bloqueio imediato após revogação/expiração de *clearance* e auditoria em `audit_events`.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (testes unitários `test_clearance_provider.py`, `test_clearance_provider_gating.py`, `test_adr0001_clearance_parse_rows.py`, `test_authz_abac.py` aprovados localmente).
- **Dependências:** Pré-requisito de segurança para `TD-12` (divulgação acima de `PUBLICO`) e operação real multi-operador.

### `TD-07` — GEO, PostGIS e Dados Geográficos Oficiais IGCA

- **Estado Oficial:** `NOT_CONFIGURED` / `BLOCKED`
- **Prioridade:** `P2` | **Dono:** Humano (fornecimento oficial IGCA + decisão de licença de *tiles*) + Agente (promoção Alembic e validação PostGIS)
- **Módulos Reais:** `backend/app/geo/config.py`, `backend/app/geo/domain.py`, `backend/app/geo/service.py`, `backend/app/geo/ingestion.py`, `backend/app/geo/infrastructure/adapters/postgis_repository.py`, `src/components/GeoSituationalPanel.tsx`, `schemas/migrations_draft/0009_geo_postgis_foundation.sql`
- **O que já existe:**
  - Isolamento explícito de schemas (`geo_ref` somente-leitura vs `geo_ops` operacional).
  - Trava *fail-closed* rigorosa em `backend/app/geo/config.py`: todas as flags `GEO_*` iniciam `false`, `GEO_SOURCE_STATUS=PROVISIONAL_DERIVED`, `GEO_GPS_MAX_ACCURACY_METERS=0`. Resolução jurisdicional é **bloqueada** sempre que a fonte for `PROVISIONAL_DERIVED` ou faltar `GEO_DATASET_VERSION` / `GEO_DATASET_CHECKSUM_SHA256` (64 hex).
  - Contrato para *tiles* externos exige `GEO_TILES_PROVIDER_ID` e `GEO_TILES_LICENSE_REF`.
  - Job CI `verify-postgis-ephemeral` definido em `.github/workflows/ci.yml`.
- **Atenção crítica de numeração Alembic:**
  - `backend/alembic/versions/0009_watchlists_outbox_persistence.py` é o **head activo** da cadeia Alembic.
  - `schemas/migrations_draft/0009_geo_postgis_foundation.sql` permanece **fora** da cadeia Alembic como rascunho não aplicado. Se e quando for promovido, terá de ser renumerado/re-encadeado (ex.: `0010_geo_postgis_foundation`) sobre o head real vigente — nunca colidir com `0009_watchlists_outbox_persistence`.
- **Dependência tecnológica concreta / o que falta provar:**
  - Dataset territorial oficial do IGCA (Instituto Geográfico e Cadastral de Angola) com versão oficial, licença e checksum SHA-256 validado.
  - Instância PostgreSQL com extensão PostGIS aprovada em staging/produção.
  - Definição legal de fornecedor e licença de *map tiles* (se não forem *self-hosted*).
- **Critério objectivo de aceitação:** Rascunho re-encadeado sobre head Alembic actual, validado em `verify-postgis-ephemeral` com extensão PostGIS real, dataset oficial ingerido com checksum conferido e teste de bloqueio contra fronteiras provisórias.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (validados apenas contratos G1/G2/G3 em `test_geo_domain_g1.py`, `test_geo_config_g2.py`, `test_geo_postgis_g3.py`, `test_geo_catalog_endpoint.py`).
- **Dependências:** Independente de `TD-03` para código, mas exige re-encadeamento Alembic após `0009_watchlists_outbox_persistence`.

---

## 2. Capacidades de Inteligência por Evoluir (`TD-08` a `TD-12`)

### `TD-08` — Resolução de Entidades e Correlação Inteligente

- **Estado Oficial:** `IMPLEMENTADO` (motor determinístico v1)
- **Prioridade:** `P2` | **Dono:** Agente + Humano (validação de casos e limiares)
- **Módulos Reais:** `backend/app/domain.py` (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`), `src/components/CorrelationPanel.tsx`, `backend/tests/test_analytical_parity_metrics.py`
- **O que já existe:**
  - Correlação síncrona, determinística e explicável (`correlate.v1` / `crosslink.v1`) com três regras explícitas: chave partilhada exacta (`CORR-KEY-01`, base `0.9`), mesma entidade (`CORR-ENTITY-01`, base `0.85`) e sobreposição temporal (`CORR-WINDOW-01`, base `0.6`).
  - Penalizações transparentes para duplicado da mesma fonte (`-0.25`), ambiguidade de entidade (`-0.15`) e contradições (`-0.30`), com proveniência rastreável em cada correspondência.
- **Dependência tecnológica concreta / o que falta:**
  - Normalização de nomes/aliases angolanos e multilíngues, *fuzzy matching* calibrado, desambiguação probabilística e gestão de fusão/separação reversível de entidades (*human-in-the-loop*).
  - Conjunto de avaliação (*golden dataset* não-sensível) para medir precisão/revocação antes de qualquer componente de ML.
- **Critério objectivo de aceitação:** Taxas de falsos positivos/negativos medidas em benchmark reproduzível, com auditoria e reversão manual de fusões de entidade.
- **Evidência actual:** Testes unitários e métricas de paridade aprovados localmente (`test_analytical_parity_metrics.py`, `test_analytical_pipeline.py`). **Não** validado sobre volume/ruído de dados reais.
- **Dependências:** `TD-05` (dados heterogéneos reais), `TD-01`/`TD-02` (texto extraído).

### `TD-09` — Grafo de Entidades e Análise de Relações

- **Estado Oficial:** `IMPLEMENTADO` (modelo relacional; `503` enquanto `DOSSIERS_STORAGE_ENABLED=false`)
- **Prioridade:** `P2` | **Dono:** Agente
- **Módulos Reais:** `backend/app/dossiers.py`, `backend/app/models.py` (`dossier_nodes`, `dossier_edges`, `dossier_node_artifacts`, `dossier_temporal_events`), `src/components/DossiersWorkspacePanel.tsx`
- **O que já existe:**
  - Persistência estruturada de nós, arestas, associação a artefactos e eventos temporais dentro do esquema `0006_dossiers_triage`, com validação de duplicação de IDs, isolamento sintético e estados de verificação.
  - Endpoints `/api/dossiers/{dossier_id}/nodes`, `/nodes/{node_id}/artifacts`, `/edges` e `/timeline`.
- **Dependência tecnológica concreta / o que falta:**
  - Consultas *multi-hop* profundas, cálculo de caminhos mínimos, centralidade, comunidades e detecção de anomalias de rede.
  - Decisão arquitectural orientada a métricas: manter em PostgreSQL (CTEs recursivas) até limites reais de latência/escala justificarem base de grafo dedicada (ex.: Neo4j/Memgraph).
- **Critério objectivo de aceitação:** Testes de carga real sobre grafos de dossiers representativos com tempo de resposta p95 aceitável, respeitando filtragem de *clearance* por nó e por aresta (sem vazar topologia restrita).
- **Evidência actual:** Validado offline (`test_dossiers_b1.py`, `test_dossiers_triage_hardening.py`). Persistência real PG16 pendente.
- **Dependências:** `TD-03`/`0006` (PG16), `TD-06` (clearance sobre arestas/nós), `TD-08`.

### `TD-10` — Orquestração de Informação e Processamento Assíncrono

- **Estado Oficial:** `IMPLEMENTADO` (worker PostgreSQL `SKIP LOCKED`)
- **Prioridade:** `P1` | **Dono:** Misto (Agente: melhorias de observabilidade/SLA; Humano: operação e carga)
- **Módulos Reais:** `backend/app/watchlists/worker.py` (`WatchlistOutboxWorker`, `WatchlistWorkerRunner`), `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py`, `backend/app/main.py` (`_app_lifespan`), `backend/app/models.py` (`task_jobs`, `watchlist_outbox`, `watchlist_dead_letters`)
- **O que já existe:**
  - Outbox transaccional com `FOR UPDATE SKIP LOCKED`, *leases* com expiração e recuperação no arranque, *retries* com *backoff* exponencial e *dead-letter ledger* imutável.
  - Integração automática no ciclo de vida do FastAPI (controlável por `WATCHLIST_WORKER_ENABLED` e `WATCHLIST_WORKER_POLL_SECONDS`), com paragem limpa em `finally:`.
- **Dependência tecnológica concreta / o que falta:**
  - Prova sob múltiplos processos/réplicas concorrentes contra PostgreSQL 16 real.
  - Unificação progressiva do processamento pesado (`TD-01` OCR, `TD-02` STT, conectores batch) num modelo consistente de fila/backpressure — sem introduzir Kafka ou broker externo complexo antes de o throughput PostgreSQL demonstrar gargalo real.
  - Métricas operacionais de fila (idade do item mais antigo, taxa de *dead-letter*, tempo de recuperação).
- **Critério objectivo de aceitação:** `verify_watchlists_pg16.sh` aprovado com múltiplos workers concorrentes e recuperação após reinício forçado (`SIGKILL`/lease expirado) sem duplicação de alertas nem perda de auditoria.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` para PG16; lógica de domínio e lifecycle verificados offline.
- **Dependências:** `TD-03`.

### `TD-11` — Pesquisa Documental e Exploração de Conhecimento

- **Estado Oficial:** `IMPLEMENTADO` (pesquisa simples em Python)
- **Prioridade:** `P1` | **Dono:** Agente
- **Módulos Reais:** `backend/app/main.py` (`search`, linha 987), `backend/app/media/domain/policies.py` (`is_eligible_for_operational_search`), `src/components/SearchWindowBody.tsx`, `src/components/CommandSearch.tsx`
- **O que já existe:**
  - Endpoint `/api/search` protegido por `search:execute`, com auditoria *fail-closed* (`SEARCH_EXECUTED`), filtragem de elegibilidade operacional (`is_eligible_for_operational_search`) e metadados explícitos de proveniência (`isSynthetic`, `sourceBadge`, `origin`).
- **Dependência tecnológica concreta / o que falta:**
  - Actualmente a pesquisa aplica `matches_document_query` em Python sobre a colecção devolvida por `_resolve_document_store_or_503(db)` — não escala para dezenas/centenas de milhares de documentos.
  - Falta pesquisa textual indexada PostgreSQL (`tsvector` com dicionário português + `pg_trgm` para tolerância a erros), paginação real por cursor, *highlighting* seguro com respeito à *tear-line*, e só posteriormente (se o caso de uso justificar) OpenSearch ou *embeddings*/RAG isolado.
- **Critério objectivo de aceitação:** Pesquisa indexada em PostgreSQL devolve resultados em latência controlada sob volume sintético realista (ex.: 10k–100k registos), mantendo respeito absoluto à classificação, proveniência e auditoria.
- **Evidência actual:** Validado offline em `tests/search-decoupling.test.ts` e `backend/tests/`. Sem índice FTS real.
- **Dependências:** `TD-01` e `TD-02` (para indexar PDFs digitalizados e transcrições), `TD-04`, `TD-06`.

### `TD-12` — Briefings, Dossiers e Divulgação Controlada

- **Estado Oficial:** `IMPLEMENTADO` / `BLOCKED` (`DOSSIERS_STORAGE_ENABLED=false`, `CLEARANCE_PROVIDER_ENABLED=false`)
- **Prioridade:** `P1` | **Dono:** Misto (Humano: activação de flags e homologação jurídica; Agente: hardening contínuo)
- **Módulos Reais:** `backend/app/disclosure.py` (`disclose_record_with_tear_line`, `disclose_dossier_minimized`, `export_dossier_briefing_pdf`, `BriefingPdfArtifact`), `backend/app/tear_line.py` (`project_tear_line`), `backend/app/dossiers_storage_gating.py`, `backend/app/main.py` (`/api/dossiers/{dossier_id}/briefing.pdf`)
- **O que já existe:**
  - Projecção *tear-line* recursiva, cálculo de *high-water mark*, sanitização de texto PDF, bloqueio de *override* pelo cliente (`reject_briefing_override_params`, `reject_client_authority_fields`) e auditoria sanitizada de divulgação.
  - Gating estrito `DOSSIERS_STORAGE_ENABLED=false` por omissão com verificação de pré-condições reais (`0006`, privilégio `INSERT` em `audit_events`).
- **Dependência tecnológica concreta / o que falta:**
  - Validação da emissão de briefings PDF contra dossiers reais persistidos em PostgreSQL (`0006`) e com *clearance* real (`TD-06`), incluindo verificação de marcação/classificação visual, layout multi-página com acentuação completa e aprovação jurídica/segurança da cadeia de divulgação.
- **Critério objectivo de aceitação:** Exportação `/api/dossiers/{dossier_id}/briefing.pdf` em staging com `DOSSIERS_STORAGE_ENABLED=true` e operador real gera PDF íntegro sem qualquer vazamento de campos acima do *clearance*, com evento auditado persistido e hash registado.
- **Evidência actual:** `test_b3_abac_tear_line_disclosure.py`, `test_briefing_pdf_export.py`, `test_dossier_classification_patch_hardening.py` aprovados localmente; execução em staging `NOT_EXECUTED_IN_SANDBOX`.
- **Dependências:** `TD-03` (DB/audit), `TD-04` (anexos duráveis), `TD-06` (clearance real).

---

## 3. Dívidas de Maturidade de Plataforma (`TD-13` a `TD-20`)

> **Nota:** Complementar a `TD-01`–`TD-12`. O estado abaixo reflecte apenas o que foi verificado no repositório (sem criar módulos paralelos). Não implementar em paralelo antes de fechar a prova integrada da fundação (`TD-03`, `TD-04`, `TD-06`).

| ID | Título | Categoria | Estado Factual no Repositório | Já Existe (Parcial) | Lacuna | Critério de Aceitação |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`TD-13`** | Modelo semântico comum (Ontology Layer) | Estrutural | `IMPLEMENTADO` (parcial) / `BLOCKED` | `schemas/contracts/core.v1.json` (`entityType`: `processo`, `infraestrutura`, `documento`, `evento`), `backend/app/domain.py` (`validate_metadata_payload`), `schemas/contracts/geo.v1.json`. | Falta modelo transversal com conceitos, IDs, relações, estados de validade e proveniência partilhados entre todos os módulos. | Entidade definida uma vez consultável de forma consistente em pesquisa, dossiers, grafo, GEO e alertas, preservando origem e classificação. |
| **`TD-14`** | Linhagem e qualidade de dados ponta a ponta | Transversal | `IMPLEMENTADO` (parcial) / `BLOCKED` | `metadata_versions`, `watchlist_versions`, `media_asset_attestations`, SHA-256, `provenance` e flags de `CONTRADIÇÃO`/`ambiguidade`/`duplicado_mesma_fonte` em `backend/app/domain.py`. | Hash e auditoria isolada não rastreiam toda a cadeia analítica nem detectam registos desactualizados, incompletos ou contraditórios. | Cada conclusão expõe cadeia de proveniência consultável, versões das fontes, transformações aplicadas e limitações conhecidas. |
| **`TD-15`** | Motor de workflows e acções controladas | Funcional | `IMPLEMENTADO` (parcial) / `BLOCKED` | `triage_items` (`QUARANTINED`/`PROMOTED`/`DISCARDED`), `watchlist_alert_transitions` (`validate_alert_transition`), `watchlist_outbox` e `task_jobs` em `backend/app/models.py`. | Outbox e workers não constituem um motor geral de workflows (eventos, regras, tarefas, aprovações humanas e recuperação). | Fluxo ponta a ponta percorre etapas configuradas, retoma após falha, audita autorizações por transição e exige aprovação em acções críticas. |
| **`TD-16`** | Plataforma de modelos analíticos e IA governada | Capacidade | `NOT_CONFIGURED` | Apenas correlação determinística (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`). Sem dependências ML/LLM (`sklearn`, `torch`, `onnx`, `embedding`, `drift` ausentes em `backend/app`). | Correlação determinística não cobre ciclo de vida de modelos estatísticos/IA, avaliação, versionamento nem monitorização de degradação. | Modelos com versão, métricas reproduzíveis, critérios de aprovação, rastreabilidade entrada→saída e desactivação controlada; IA não promove hipótese a facto. |
| **`TD-17`** | Ambiente analítico integrado | Capacidade | `IMPLEMENTADO` (parcial — painéis isolados) | Shell de 4 zonas com painéis separados (`src/components/SearchWindowBody.tsx`, `CorrelationPanel.tsx`, `DossiersWorkspacePanel.tsx`, `GeoSituationalPanel.tsx`, `WatchlistsPanel.tsx`, `ConnectorsPanel.tsx`). | Falta ambiente unificado para cruzar dados estruturados, documentos, relações e tempo sem perder contexto. | Caso de teste vai de pesquisa → fontes → relações → cronologia com filtros combinados e agregações, preservando proveniência e permissões. |
| **`TD-18`** | Actualização contínua e fluxos de dados | Evidência | `IMPLEMENTADO` (parcial) / `BLOCKED` | Polling incremental de Watchlists com cursor, `watchlist_outbox`, `OsintLruCache`, `GlobalRateLimiter` e `OsintCircuitBreaker` em `backend/app/connectors/osint_providers.py`. | Conectores e outbox não comprovam ingestão contínua, medição de atraso nem gestão de eventos repetidos ou fora de ordem em ambiente real. | Latência alteração→disponibilidade medida, com reconciliação e recuperação após interrupções. |
| **`TD-19`** | Colaboração e contexto partilhado | Maturidade | `IMPLEMENTADO` (parcial) / `BLOCKED` | Compartimentos RBAC/ABAC (`dossier_required_compartments`, `media_asset_compartments`), `acknowledgement_note` (alertas) e `note` (atestações multimédia). | Falta passagem consistente de contexto, histórico de alterações, notas e partilha governada entre perfis. | Perfis distintos continuam o mesmo fluxo autorizado sem reconstruir contexto nem aceder fora do seu nível. |
| **`TD-20`** | Escalabilidade, observabilidade e operação | Evidência | `IMPLEMENTADO` (parcial) / `BLOCKED` | Endpoint `GET /api/health` (`backend/app/main.py`) e scripts/jobs efémeros em `scripts/` e `.github/workflows/ci.yml`. Sem Prometheus/OpenTelemetry, `k6`/`locust` ou métricas p95. | Testes offline não comprovam carga real, concorrência, SLOs, alertas nem recuperação. | Ensaios com volume representativo, latência p95 medida, backup/restore reproduzível e procedimentos de actualização validados. |

### Sequência Recomendada (Prova Integrada de Maturidade)
1. Ingerir documentos e registos heterogéneos preservando origem, data, versão e classificação.
2. Extrair e indexar o disponível, marcando honestamente capacidades `NOT_CONFIGURED`.
3. Relacionar entidades com regras explicáveis, exibindo conflitos e incertezas.
4. Explorar pesquisa, relações, cronologia e contexto geográfico em fluxo coordenado.
5. Gerar briefing com referências verificáveis, classificação correcta e auditoria.
6. Repetir após falhas controladas e medir qualidade, latência, persistência e recuperação.

---

## 4. Matriz de Rastreabilidade (`TD-01` a `TD-20`)

> **Legenda de evidências:** `OFFLINE_OK` = aprovado via `scripts/verify_offline.sh` (`[1/8]..[8/8]`: 309 testes Python, 3 ignorados; suíte Node/TS; `tsc`; `bash -n scripts/*.sh`; integridade do registo; `build`). `NOT_EXECUTED_IN_SANDBOX` = script/job preparado, mas sem execução PostgreSQL 16, PostGIS, staging ou produção neste ambiente (`NO_REMOTE_ACCESS_IN_SANDBOX`).

| ID | Módulos Reais | Endpoints (FastAPI / Preview) | Persistência / Migração | Testes Automatizados (Offline) | Evidências & Scripts / CI |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`TD-01`** | `backend/app/media/infrastructure/adapters/unconfigured_ocr.py`, `gs_pdf_extractor.py`, `backend/app/media/service.py`, `vertical_slice.py` | `POST /api/media/ingest`, `GET /api/media`, `GET /api/media/{asset_id}`, `POST /api/media/{asset_id}/promote` | `0007_media_assets_persistence` (`media_assets.ocr_status`, `chk_media_assets_ocr_status`) | `backend/tests/test_media_pdf_foundation.py`, `test_media_image_slice.py`, `test_media_vertical_slice.py`, `tests/media-phase-a.test.ts`, `tests/media-image-slice.test.ts`, `tests/media-vertical-slice.test.ts` | `OFFLINE_OK` (PDF nativo / *fail-honest* `NOT_CONFIGURED`). Motor OCR real: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-02`** | `backend/app/media/infrastructure/adapters/unconfigured_transcriber.py`, `audio_metadata_extractor.py`, `video_metadata_extractor.py`, `backend/app/media/service.py` | `POST /api/media/ingest`, `GET /api/media/{asset_id}` | `0007_media_assets_persistence` (`media_assets`), `0002_metadata_crosslink_jobs` (`task_jobs`) | `backend/tests/test_media_audio_slice.py`, `test_media_video_slice.py`, `tests/media-audio-slice.test.ts`, `tests/media-video-slice.test.ts` | `OFFLINE_OK` (metadados / *fail-honest* `NOT_CONFIGURED`). Motor STT real: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-03`** | `backend/app/watchlists/domain.py`, `worker.py`, `infrastructure/adapters/sqlalchemy_repository.py`, `backend/app/main.py`, `pep.py`, `src/components/WatchlistsPanel.tsx`, `src/api/client.ts`, `src/api/runtime.ts` | FastAPI: `GET/POST /api/watchlists`, `GET /api/watchlists/alerts`, `POST /api/watchlists/alerts/{alert_id}/ack`, `GET/PATCH /api/watchlists/{watchlist_id}`, `POST /api/watchlists/{watchlist_id}/toggle`, `POST /api/watchlists/{watchlist_id}/evaluate`. Preview: equivalentes `/api/preview/watchlists*` | `0009_watchlists_outbox_persistence` (`watchlists`, `watchlist_versions`, `watchlist_alerts`, `watchlist_outbox`, `watchlist_dead_letters`, `watchlist_alert_transitions`; 3 triggers *append-only*). `migrate-db` ainda em `0008_role_permission_bootstrap` | `backend/tests/test_watchlists_persistence.py`, `test_alembic_chain_candidate.py`, `test_pep_integration.py`, `test_commands_parity.py`, `tests/watchlists-api.test.ts`, `tests/runtime-contracts.test.ts` | `OFFLINE_OK` + `bash -n scripts/verify_watchlists_pg16.sh` (AST 4/4). PG16/CI (`verify-postgres-ephemeral`) & staging (`staging-dossiers-acceptance`): `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-04`** | `backend/app/media/infrastructure/adapters/ephemeral_blob_store.py`, `storage_resolver.py`, `sqlalchemy_media_repository.py` | `POST /api/media/ingest`, `GET /api/media`, `GET /api/media/{asset_id}`, `POST /api/media/{asset_id}/promote` | `0007_media_assets_persistence` (`media_assets`, `media_asset_compartments`, `media_asset_attestations`) + disco local `ephemeral` (falha fechada para `s3`/`minio`) | `backend/tests/test_media_persistence_phase_b.py` | `OFFLINE_OK` (efémero). `scripts/verify_media_persistence_pg16.sh` e *object storage* durável: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-05`** | `backend/app/connectors/osint_providers.py`, `osint_triage_service.py`, `simulated.py`, `http_adapter.py`, `resilience.py`, `secrets.py`, `open_sources_adapter.py`, `src/components/ConnectorsPanel.tsx` | FastAPI: `GET /api/connectors/status`, `POST /api/connectors/{domain}/query`, `GET /api/connectors/osint/status`, `POST /api/connectors/osint/{provider_id}/query`, `GET/POST /api/triage`, `POST /api/triage/{item_id}/promote`, `POST /api/triage/{item_id}/discard`. Preview: `/api/preview/osint/*`, `/api/preview/triage*` | `0006_dossiers_triage` (`triage_items`) + `OSINT_LIVE_ENABLED=false` (sem cache persistente distribuído) | `backend/tests/test_osint_providers.py`, `test_osint_triage_integration.py`, `test_connectors.py`, `test_connectors_api.py`, `test_http_adapter.py`, `test_open_sources_adapter.py`, `tests/connectors-client.test.ts`, `tests/osint-preview.test.ts` | `OFFLINE_OK` (*mocks*/simulado). `scripts/verify_connectors_staging.sh` e homologação `docs/CONNECTORS_HOMOLOGATION.md`: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-06`** | `backend/app/clearance_provider.py`, `authz_abac.py`, `pep.py`, `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`, `docs/RUNBOOK_0004_ABAC_CLEARANCE.md` | Transversal em todas as 50 rotas protegidas (ex.: `GET /api/auth/session`, `GET /api/access/roles`, `GET /api/audit`) | `0004_abac_clearance`, `0008_role_permission_bootstrap` (`roles`, `role_permissions`, `users`, `sessions`) + `CLEARANCE_PROVIDER_ENABLED=false` | `backend/tests/test_clearance_provider.py`, `test_clearance_provider_gating.py`, `test_adr0001_clearance_parse_rows.py`, `test_authz_abac.py`, `tests/express-rbac-revocation.test.ts` | `OFFLINE_OK` (*fail-closed* `UnconfiguredClearanceProvider`). `scripts/verify_adr0001_clearance_pg16.sh` e `scripts/verify_migrations_0004_dryrun.sh`: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-07`** | `backend/app/geo/config.py`, `domain.py`, `service.py`, `ingestion.py`, `infrastructure/adapters/postgis_repository.py`, `src/components/GeoSituationalPanel.tsx` | `GET /api/geo/catalog` | Rascunho **fora da cadeia Alembic**: `schemas/migrations_draft/0009_geo_postgis_foundation.sql` (`geo_ref`, `geo_ops`) + `GEO_*=false`, `GEO_SOURCE_STATUS=PROVISIONAL_DERIVED` | `backend/tests/test_geo_domain_g1.py`, `test_geo_config_g2.py`, `test_geo_postgis_g3.py`, `test_geo_catalog_endpoint.py`, `tests/geo-domain-g1.test.ts`, `tests/geo-config-g2.test.ts`, `tests/geo-situational-panel.test.ts` | `OFFLINE_OK` (contratos/trava provisória). CI `verify-postgis-ephemeral` e dataset oficial IGCA: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-08`** | `backend/app/domain.py` (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`), `src/components/CorrelationPanel.tsx` | `POST /api/metadata/correlate`, `POST /api/cross-link/query` | `0002_metadata_crosslink_jobs` (`metadata_records`, `task_jobs`) | `backend/tests/test_domain_phase3.py`, `test_analytical_parity_metrics.py`, `test_analytical_pipeline.py`, `tests/analytical-parity-metrics.test.ts` | `OFFLINE_OK` (determinístico v1). Benchmark em corpus real/aliases: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-09`** | `backend/app/dossiers.py`, `dossiers_triage_ports.py`, `dossiers_triage_repository.py`, `src/components/DossiersWorkspacePanel.tsx` | `GET/POST /api/dossiers`, `GET/PATCH /api/dossiers/{dossier_id}`, `POST /api/dossiers/{dossier_id}/nodes`, `/nodes/{node_id}/artifacts`, `/edges`, `/timeline` | `0006_dossiers_triage` (`dossiers`, `dossier_artifacts`, `dossier_nodes`, `dossier_node_artifacts`, `dossier_edges`, `dossier_temporal_events`) + `DOSSIERS_STORAGE_ENABLED=false` | `backend/tests/test_dossiers_b1.py`, `test_dossiers_triage_hardening.py`, `test_dossiers_triage_phase5_3.py`, `test_dossiers_triage_phase5_4.py`, `tests/dossiers-preview.test.ts` | `OFFLINE_OK`. `scripts/verify_dossiers_triage_pg16.sh` e testes de carga *multi-hop*: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-10`** | `backend/app/watchlists/worker.py`, `backend/app/main.py` (`_app_lifespan`), `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py` | `GET /api/jobs`, `GET /api/jobs/{job_id}`, `POST /api/jobs/{job_id}/cancel`, `POST /api/cross-link/query`, `POST /api/watchlists/{watchlist_id}/evaluate` | `0002_metadata_crosslink_jobs` (`task_jobs`), `0009_watchlists_outbox_persistence` (`watchlist_outbox`, `watchlist_dead_letters`) | `backend/tests/test_watchlists_persistence.py`, `test_audit_transactional.py` | `OFFLINE_OK`. Concorrência multi-worker (`FOR UPDATE SKIP LOCKED`) via `scripts/verify_watchlists_pg16.sh`: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-11`** | `backend/app/main.py` (`search`), `backend/app/media/domain/policies.py` (`is_eligible_for_operational_search`), `src/components/SearchWindowBody.tsx`, `CommandSearch.tsx` | `GET /api/search`, `GET /api/documents`, `GET /api/documents/{doc_id}`, `GET /api/commands` | Sem índice FTS (`tsvector`/`pg_trgm`) nem OpenSearch; filtro Python em memória sobre fonte resolvida | `tests/search-decoupling.test.ts`, `tests/document-provenance.test.ts`, `backend/tests/test_document_contract_parity.py`, `tests/document-contract-parity.test.ts` | `OFFLINE_OK` (filtro básico/auditoria). Escala 10k–100k docs em PG16: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-12`** | `backend/app/disclosure.py`, `tear_line.py`, `dossiers_storage_gating.py`, `backend/app/main.py` | `GET /api/dossiers/{dossier_id}/briefing.pdf`, `POST /api/dossiers/{dossier_id}/compartments` | `0006_dossiers_triage` (`dossiers`, `dossier_required_compartments`), `0005_audit_events_append_only` (`audit_events`) + `DOSSIERS_STORAGE_ENABLED=false` | `backend/tests/test_b3_abac_tear_line_disclosure.py`, `test_briefing_pdf_export.py`, `test_dossier_classification_patch_hardening.py` | `OFFLINE_OK`. Exportação PDF em staging com `clearance` real (`staging-dossiers-acceptance`): `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-13`** | `schemas/contracts/core.v1.json`, `schemas/contracts/geo.v1.json`, `backend/app/domain.py`, `dossiers.py` | `GET /api/contracts/core.v1`, `GET/POST /api/metadata`, `GET/PUT/PATCH/DELETE /api/metadata/{record_id}` | `0001_initial_foundation`, `0002_metadata_crosslink_jobs` (`metadata_records`) — sem tabela ontológica unificada transversal | `backend/tests/test_domain_phase3.py`, `test_document_contract_parity.py`, `tests/document-contract-parity.test.ts`, `tests/runtime-contracts.test.ts` | `OFFLINE_OK` (parcial: enum de 4 tipos). Sem ontologia transversal unificada. |
| **`TD-14`** | `backend/app/domain.py`, `models.py`, `disclosure.py`, `media/vertical_slice.py` | `GET /api/metadata/{record_id}/history`, `GET /api/metadata/{record_id}/versions`, `GET /api/audit` | `0003_metadata_versions_append_only` (`metadata_versions`), `0005_audit_events_append_only` (`audit_events`), `0007` (`media_asset_attestations`), `0009` (`watchlist_versions`) | `backend/tests/test_audit_scope_separation.py`, `test_audit_transactional.py`, `tests/audit-scope-separation.test.ts`, `tests/document-provenance.test.ts` | `OFFLINE_OK` (parcial). `scripts/verify_append_only_role_pg16.sh` e linhagem analítica ponta-a-ponta: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-15`** | `backend/app/watchlists/domain.py`, `worker.py`, `dossiers.py`, `models.py` | `POST /api/triage`, `POST /api/triage/{item_id}/promote`, `/discard`, `POST /api/watchlists/{watchlist_id}/toggle`, `/evaluate`, `POST /api/watchlists/alerts/{alert_id}/ack` | `0006_dossiers_triage` (`triage_items`), `0009_watchlists_outbox_persistence` (`watchlist_outbox`, `watchlist_alert_transitions`), `0002` (`task_jobs`) | `backend/tests/test_dossiers_triage_hardening.py`, `test_watchlists_persistence.py`, `test_osint_triage_integration.py` | `OFFLINE_OK` (fluxos específicos de triagem/alertas). Motor geral de workflows: ausente. |
| **`TD-16`** | *Nenhum módulo ML/LLM existente* (`backend/app/domain.py` contém apenas regras determinísticas `CORR-*`) | `POST /api/metadata/correlate` (apenas determinístico) | Nenhuma tabela de registo/avaliação de modelos | `backend/tests/test_analytical_parity_metrics.py`, `tests/analytical-parity-metrics.test.ts` (apenas métricas determinísticas) | `NOT_CONFIGURED` (sem stack ML/IA, *model registry* ou monitorização de *drift*). |
| **`TD-17`** | `src/components/AppShell.tsx`, `MobileShell.tsx`, `SearchWindowBody.tsx`, `CorrelationPanel.tsx`, `DossiersWorkspacePanel.tsx`, `GeoSituationalPanel.tsx`, `WatchlistsPanel.tsx`, `ConnectorsPanel.tsx` | Combinação de `/api/search`, `/api/metadata/correlate`, `/api/dossiers*`, `/api/geo/catalog`, `/api/watchlists*`, `/api/connectors*` | Fragmentada entre módulos (`0002`, `0006`, `0007`, `0009`, rascunho `geo`) | `backend/tests/test_integrated_journey_e2e.py`, `test_analytical_e2e_runtime.py`, `tests/analytical-e2e-http.test.ts`, `tests/pipeline-e2e-wiring.test.ts`, `tests/mobile-shell.test.ts` | `OFFLINE_OK` (percurso integrado offline validado; painéis separados na UI). Fluxo analítico unificado multi-domínio sem perda de contexto: por construir. |
| **`TD-18`** | `backend/app/watchlists/worker.py`, `connectors/osint_providers.py`, `src/components/WatchlistsPanel.tsx` | `GET /api/watchlists/alerts` (polling/cursor), `POST /api/connectors/osint/{provider_id}/query` | `0009_watchlists_outbox_persistence` (`watchlist_outbox`, `watchlist_alerts`) + cache LRU em memória | `backend/tests/test_watchlists_persistence.py`, `test_osint_providers.py`, `tests/watchlists-api.test.ts` | `OFFLINE_OK` (parcial). Latência ponta-a-ponta e ingestão contínua real: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-19`** | `backend/app/models.py`, `authz_abac.py`, `dossiers.py`, `watchlists/domain.py`, `src/components/AdminConsoleView.tsx` | `POST /api/dossiers/{dossier_id}/compartments`, `POST /api/watchlists/alerts/{alert_id}/ack`, `GET /api/access/roles` | `0006` (`dossier_required_compartments`), `0007` (`media_asset_compartments`, `media_asset_attestations.note`), `0009` (`watchlist_alerts.acknowledgement_note`) | `backend/tests/test_dossiers_b1.py`, `test_watchlists_persistence.py`, `tests/admin-console-routing.test.ts`, `tests/operational-scope-hardening.test.ts` | `OFFLINE_OK` (parcial: notas/compartimentos). Handoff colaborativo multi-perfil completo: ausente. |
| **`TD-20`** | `backend/app/main.py` (`/api/health`, `/api/system/status`), `scripts/verify_*.sh`, `.github/workflows/ci.yml` | `GET /api/health`, `GET /api/system/status` | Sem tabelas de métricas/SLO nem Prometheus/OpenTelemetry/`k6`/`locust` | `backend/tests/test_ci_postgis_and_fastapi_readiness.py`, `test_staging_homologation_scripts.py`, `test_security_hardening_regressions.py`, `tests/server-security.test.ts`, `tests/cors-credentials-contract.test.ts` | `OFFLINE_OK`. `scripts/verify_rollback_503_ephemeral.sh`, `verify_staging_homologation.sh`, `verify_migrations_0005_dryrun.sh`, carga p95 e backup/restore real: `NOT_EXECUTED_IN_SANDBOX`. |

---

## 5. Dívidas de Integração e Operação

| Área | Estado Actual | Evidência / Realidade no Repositório | Acção Necessária & Dono |
| --- | --- | --- | --- |
| **Contratos FastAPI vs Node Preview** | `IMPLEMENTADO` | `docs/API_PARITY.md`, `src/api/runtime.ts`, `src/api/client.ts`. Preview Express (`/api/preview/*`) isolado e rotulado `DADOS FICTÍCIOS`; FastAPI falha com `503` sem DB em vez de cair para memória. | **Agente + Humano:** Confirmar paridade ao vivo em staging após deploy (`runtime-contracts.test.ts` e `watchlists-api.test.ts` já cobrem offline). |
| **Auditoria *append-only*** | `IMPLEMENTADO` / `BLOCKED` (PG16) | Migrações `0003` (`metadata_versions`), `0005` (`audit_events`) e `0009` (`watchlist_versions`, `watchlist_dead_letters`, `watchlist_alert_transitions`) com triggers de imutabilidade; script `scripts/verify_append_only_role_pg16.sh`. | **Humano (CI/DB):** Validar papel aplicacional sem `UPDATE`/`DELETE`/`TRUNCATE` em PostgreSQL 16 real. |
| **CI PostgreSQL 16 & validação YAML** | `BLOCKED` | `.github/workflows/ci.yml` liga `verify-postgres-ephemeral` a `scripts/verify_watchlists_pg16.sh` e alinha allowlist `0006..0009` em `staging-dossiers-acceptance`. No sandbox não existiam `PyYAML`, `ruby`, `yamllint` nem `actionlint` (apenas validação estrutural Python passou). | **Humano:** Correr `actionlint`/GitHub Actions real no push/PR para confirmar sintaxe YAML e execução PostgreSQL 16. |
| **Staging / Neon & `migrate-db`** | `BLOCKED` | `staging-dossiers-acceptance` aceita `0006..0009`, mas o job manual de produção `migrate-db` permanece **deliberadamente fixado** em `TARGET_REV="0008_role_permission_bootstrap"` com `run_migrations: false`. | **Humano:** Validar `0009` apenas em staging primeiro; só após aprovação explícita alinhar `migrate-db` para produção. |
| **Backup e Restore coordenado** | `BLOCKED` | Validações pós-restore existem em `.github/workflows/ci.yml` para tabelas/invariantes de `0006` (`8/10/17/1/1/1`), mas ainda não cobrem *restore* conjunto PostgreSQL (`0001..0009`) + object storage durável (`TD-04`). | **Humano (Ops):** Executar simulacro real de backup/restore (RPO/RTO medidos) antes de entrada em operação. |
| **Interface operacional** | `IMPLEMENTADO` | Shell de 4 zonas preservado (`src/components/AppShell.tsx`, `MobileShell.tsx`), painéis compactos (`WatchlistsPanel.tsx`, `DossiersWorkspacePanel.tsx`, `ConnectorsPanel.tsx`, `GeoSituationalPanel.tsx`, `CorrelationPanel.tsx`) com selos explícitos de proveniência (`DADOS FICTÍCIOS` vs `postgresql`). | **Agente + Humano:** Validar UX e acessibilidade com operadores reais em staging (estados `ACTIVO`, `PAUSADO`, `PROCESSAMENTO`, `ENTREGUE`, `BLOQUEADO`, `ERRO`). |
| **Deployment & rastreabilidade de SHA** | `BLOCKED` | `.env.example` prevê `GITHUB_SHA` e `RENDER_GIT_COMMIT`. Sem `.git` nem acesso a pipelines remotos neste sandbox (`NO_REMOTE_ACCESS_IN_SANDBOX`). | **Humano (Release):** Garantir que cada promoção em staging/produção regista commit SHA exacto, revisão Alembic, estado das *flags* e evidência dos smoke tests. |

---

## 6. Roteiro de Execução Priorizado (`P0` → `P1` → `P2`)

### Onda `P0` — Fecho de Fundação Segura (obrigatório antes de operação real)
1. **`TD-03` + CI/YAML:** Correr `actionlint` e o job `verify-postgres-ephemeral` (incluindo `scripts/verify_watchlists_pg16.sh`) no GitHub Actions; só depois aplicar `0009_watchlists_outbox_persistence` em **staging** e executar smoke tests + reinício.
2. **`TD-04`:** Provisionar *object storage* privado e substituir `EphemeralLocalBlobStore` por adapter durável com teste de *restore* conjunto.
3. **`TD-06`:** Fechar decisão operacional ADR-0001, executar `scripts/verify_adr0001_clearance_pg16.sh` e activar ciclo de vida real de operadores (`CLEARANCE_PROVIDER_ENABLED=true` apenas após validação).

### Onda `P1` — Utilidade Operacional Completa
4. **`TD-10`:** Consolidar monitorização/SLA da fila PostgreSQL (`task_jobs` + `watchlist_outbox` + `watchlist_dead_letters`) sob carga real em staging.
5. **`TD-11`:** Evoluir `/api/search` de filtro Python em memória para PostgreSQL Full-Text Search (`tsvector` PT + `pg_trgm`) com paginação e *highlighting* consciente da *tear-line*.
6. **`TD-01` e `TD-02`:** Ligar motores reais isolados de OCR e STT aos ports já existentes (`UnconfiguredOcrEngine` / `UnconfiguredTranscriber`), alimentando `TD-11`.
7. **`TD-05`:** Homologar primeiro conector real (OSINT controlado ou institucional autorizado) conforme `docs/CONNECTORS_HOMOLOGATION.md` e `scripts/verify_connectors_staging.sh`.
8. **`TD-12`:** Activar `DOSSIERS_STORAGE_ENABLED=true` em staging e homologar emissão de `/api/dossiers/{dossier_id}/briefing.pdf` com *clearance* real (`TD-06`).

### Onda `P2` — Inteligência Avançada (orientada a métricas)
9. **`TD-07`:** Renumerar/re-encadear `schemas/migrations_draft/0009_geo_postgis_foundation.sql` sobre o head Alembic vigente assim que existir dataset oficial IGCA com SHA-256 validado e PostGIS aprovado.
10. **`TD-08`:** Evoluir correlação determinística (`CORR-*`) com normalização de aliases e *golden dataset* antes de qualquer modelo probabilístico.
11. **`TD-09`:** Introduzir análise de grafo multi-hop sobre PostgreSQL (CTEs) e medir latência antes de avaliar base de grafo dedicada.

### Regra Anti-Sobre-Engenharia
- **Não** introduzir Kafka, OpenSearch/Elasticsearch, Neo4j ou motores de IA/ML externos antes de existirem dados reais e métricas de latência/volume que provem que PostgreSQL 16 (`FOR UPDATE SKIP LOCKED`, `tsvector`/`pg_trgm`, CTEs recursivas) atingiu o seu limite operacional.

---

## 7. Narrativa Rigorosa para Apresentação Institucional

> *"O SINSE 2.0 está arquitecturalmente preparado para evoluir com segurança: possui separação clara entre domínio, contratos e adaptadores; mecanismos de controlo de acesso (RBAC/ABAC) e divulgação minimizada (*tear-line*); auditoria imutável (*append-only*); pipeline multimédia com validação de integridade SHA-256; correlação determinística explicável; e sistema de Watchlists com outbox transaccional e recuperação de falhas.*
>
> *Ao mesmo tempo, somos rigorosos na distinção entre código implementado e operação validada em ambiente real. Capacidades como OCR, transcrição de áudio/vídeo, conectores externos institucionais, armazenamento durável de ficheiros, credenciação real de operadores e dados geográficos oficiais IGCA encontram-se explicitamente bloqueadas ou marcadas como `NOT_CONFIGURED`/`SIMULADO` — nunca simulando resultados como se fossem reais. A migração de Watchlists `0009` e os seus scripts de verificação estão prontos no repositório e aguardam validação em PostgreSQL 16 no CI e em staging antes de qualquer promoção para produção.*
>
> *O nosso foco imediato (`P0`) não é anunciar equivalência a plataformas como o Palantir Gotham, mas concluir com prova real a fundação PostgreSQL/storage/clearance e só depois avançar, com evidência de valor e carga, para pesquisa indexada, OCR/STT, conectores homologados e inteligência avançada."*

---

## 8. Governança do Registo e Checklist de Promoção

### Checklist obrigatório para promover um item para `VALIDADO EM AMBIENTE REAL`
- [ ] Executado contra infraestrutura real (não *mock*, não `in-memory-preview`, não SQLite).
- [ ] Ambiente identificado (`staging` ou `produção`), data UTC e commit SHA / tag exactos registados.
- [ ] Revisão Alembic confirmada (e `migrate-db` alinhado, quando aplicável a produção).
- [ ] Comportamento *fail-closed* validado (erro real não cai silenciosamente para dados fictícios).
- [ ] Eventos de auditoria *append-only* verificados na base de dados real.
- [ ] Responsável técnico identificado e evidência (link de job CI ou acta de staging) arquivada.

### Template padrão para novas entradas (`TD-XX`)

```markdown
### `TD-XX` — [Título objectivo da capacidade ou dívida]
- **Estado Oficial:** `IMPLEMENTADO` | `SIMULADO` | `NOT_CONFIGURED` | `BLOCKED` | `VALIDADO EM AMBIENTE REAL`
- **Prioridade:** `P0` | `P1` | `P2` | **Dono:** Agente | Humano | Misto
- **Módulos Reais:** `caminho/real/no/repo.py`
- **O que já existe:** [Factos verificados no código]
- **Dependência tecnológica concreta / o que falta provar:** [Infraestrutura, licença, dado ou serviço externo]
- **Critério objectivo de aceitação:** [Condição mensurável e verificável]
- **Evidência actual:** [Ambiente, data, SHA, comando/job — ou `NOT_EXECUTED_IN_SANDBOX`]
- **Dependências:** `TD-YY`, ...
```
