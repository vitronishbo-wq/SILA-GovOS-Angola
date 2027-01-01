# SINSE 2.0 — Registo de Dívidas Tecnológicas e Capacidades por Concluir

- **Sistema:** SINSE 2.0 (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Data de referência:** 2026-12-29 (execução reproduzida neste ambiente Linux com `node v22.24.0`, `npm 10.9.9`, `Python 3.11.2`)
- **Âmbito:** Inventário técnico e executivo do estado real do repositório (`backend/`, `server/`, `src/`, `schemas/`, `scripts/`, `.github/workflows/ci.yml`).
- **Baseline local verificada (sem daemon PostgreSQL nem acesso remoto no sandbox, `2026-12-31`):**
  - `bash scripts/verify_offline.sh` **`exit 0`** (`[1/10]..[10/10]` aprovados integralmente): `npx tsc --noEmit` (`exit 0`), `npm test` (`exit 0` — **142/142, 0 falhas, 0 ignorados**), `python3 -m compileall -q backend scripts` (`exit 0`), `python3 -m unittest discover -s backend/tests -v` (`exit 0` — **361 testes, 358 aprovados, 0 falhas, 3 ignorados**), `load_demo_seed.py --mode dry-run` (`exit 0`), `bash -n scripts/*.sh` (`12/12`, `exit 0`), integridade de caminhos (`118 paths, 40 Python tests, 2 TS tests`), `scripts/build_execution_index.py --check` (`exit 0`, `0` ciclos), `npm run build` (`exit 0`; entry `155.68 kB` após *code-splitting* de `1,143.26 kB` em `TD-20.L1`) e guarda de bundle JS (`8` chunks `< 500 kB`, maior `430.20 kB`).
- **Acesso remoto / infra no sandbox:** `NO_REMOTE_ACCESS_IN_SANDBOX` (binários presentes: `git 2.34.1` **sem** directório `.git`, `gs 9.55.0`, `ffprobe 4.4.2`, `ffmpeg 4.4.2`; ausentes: `gh`, `psql`, `pg_isready`, `alembic`, `docker`, `actionlint`, `yamllint`, `ruby`, `pytest`, `tesseract`, `k6`, `locust`; pacotes Python ausentes: `yaml`, `pydantic`, `pydantic_settings`, `fastapi`, `sqlalchemy`, `psycopg`, `geoalchemy2`, `httpx`, `uvicorn`, `sklearn`, `torch`, `onnxruntime`, `prometheus_client`, `opentelemetry`; variáveis não definidas no processo: `DATABASE_URL`, `STAGING_DOSSIERS_DATABASE_URL`, `TEST_POSTGIS_DATABASE_URL`, `SINSE_ALLOW_MEMORY_REPO`, `DOSSIERS_STORAGE_ENABLED`, `CLEARANCE_PROVIDER_ENABLED`, `OSINT_LIVE_ENABLED`). Nenhuma execução PostgreSQL 16, PostGIS, staging ou produção foi realizada neste ambiente.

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
| `TD-03` | Persistência PostgreSQL e migração Watchlists `0009` | `P0` | `VALIDADA_REAL` / `CONCLUIDA` | Misto | — (`CI #150` + staging `#151` aprovados; `migrate-db` alinhado para `0009`) | `backend/alembic/versions/0009_watchlists_outbox_persistence.py`, `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py`, `scripts/verify_watchlists_pg16.sh` |
| `TD-04` | Armazenamento durável de documentos e multimédia | `P0` | `NOT_CONFIGURED` (apenas efémero) | Humano + Agente | Provisionamento S3/MinIO/GCS privado + adapter activo | `backend/app/media/infrastructure/adapters/ephemeral_blob_store.py`, `storage_resolver.py` |
| `TD-05` | Conectores e fontes externas reais / OSINT | `P1` | `NOT_CONFIGURED` / `SIMULADO` | Humano + Agente | Credenciais, contratos/SLAs, base legal e homologação de rede | `backend/app/connectors/osint_providers.py`, `simulated.py`, `http_adapter.py`, `docs/CONNECTORS_HOMOLOGATION.md` |
| `TD-06` | Provider de clearance e ciclo de vida de operadores | `P0` | `NOT_CONFIGURED` | Humano + Agente | Decisão institucional (ADR-0001), provisioning real e activação controlada | `backend/app/clearance_provider.py`, `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`, `docs/RUNBOOK_0004_ABAC_CLEARANCE.md` |
| `TD-07` | GEO, PostGIS e dados oficiais IGCA | `P2` | `NOT_CONFIGURED` / `BLOCKED` | Humano + Agente | Dataset oficial IGCA com checksum SHA-256 + promoção de rascunho SQL | `backend/app/geo/config.py`, `postgis_repository.py`, `schemas/migrations_draft/0009_geo_postgis_foundation.sql` |
| `TD-08` | Resolução de entidades e correlação inteligente | `P2` | `IMPLEMENTADO` (determinístico v1) | Agente + Humano | Ausência de normalização probabilística/aliases e corpus avaliado | `backend/app/domain.py` (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`) |
| `TD-09` | Grafo de entidades e análise de relações | `P2` | `IMPLEMENTADO` (relacional / `503` sem DB) | Agente | Sem base de grafo dedicada nem algoritmos de centralidade/comunidades | `backend/app/dossiers.py`, `backend/app/models.py` (`dossier_nodes`, `dossier_edges`) |
| `TD-10` | Orquestração e processamento assíncrono | `P1` | `VALIDADA_CI` (worker PG + `SKIP LOCKED`) | Misto | Staging/carga real e ligação operacional de métricas; sem broker distribuído (Kafka/fila) | `backend/app/watchlists/worker.py`, `backend/app/main.py` (`_app_lifespan`), `task_jobs` |
| `TD-11` | Pesquisa documental e exploração de conhecimento | `P1` | `IMPLEMENTADO` (filtro Python básico) | Agente | Sem FTS PostgreSQL (`tsvector`/`pg_trgm`), OpenSearch ou pesquisa semântica | `backend/app/main.py` (`search`), `backend/app/media/domain/policies.py` |
| `TD-12` | Briefings PDF, dossiers e divulgação controlada | `P1` | `IMPLEMENTADO` / `BLOCKED` (`DOSSIERS_STORAGE_ENABLED=false`) | Misto | Activação de armazenamento `0006`, clearance real e homologação jurídica | `backend/app/disclosure.py`, `backend/app/tear_line.py`, `backend/app/dossiers_storage_gating.py` |

> **Nota sobre a contagem actual:** **1 capacidade (`TD-03`)** entre `TD-01` e `TD-20` tem estado `VALIDADA_REAL` / `CONCLUIDA` (evidência oficial reportada pelo utilizador: `SINSE CI/CD #150` + staging manual `SINSE CI/CD #151`); as restantes `19` continuam a depender de execução real/aprovação externa. Após o fecho das tarefas de saneamento offline (`SINSE-ENV-001`, `SINSE-ENV-002`, `SINSE-DOC-001`, `SINSE-CLEAN-001`, `SINSE-CLEAN-002`, `SINSE-DOC-002`), **`bash scripts/verify_offline.sh` (`[1/10]..[10/10]`) fecha integralmente com `exit 0`** (`142/142` Node/TS; `361` Python, `0` falhas, `3` ignorados; `--check` determinístico sem ciclos; `8` chunks JS `< 500 kB`). Ver também a secção 3 (`TD-13` a `TD-20`), a matriz de rastreabilidade (secção 4) e o índice derivado (`docs/EXECUTION_INDEX.md`).

---

## 0. Evidência Reproduzível, Comandos Executados e Avaliação de Maturidade

### 0.1 Registo Exacto de Comandos e Códigos de Saída (`2026-12-31`)

| Comando Executado | Código de Saída | Duração | Resultado Mensurado | Limitação / Observação Verificada |
| :--- | :---: | :---: | :--- | :--- |
| `bash scripts/verify_offline.sh` | **`0`** | ~49 s | **`[1/10]..[10/10]` aprovados integralmente** | Sem daemon PG16/PostGIS nem acesso remoto |
| `npx tsc --noEmit` (`[1/10]`) | `0` | — | Sem erros de tipo TypeScript | Não valida runtime nem schemas PostgreSQL |
| `npm test` (`[2/10]`) | `0` | ~12.8 s | **142 testes: 142 pass, 0 fail, 0 skipped** | Cobre contratos, segurança Express, preview em memória e UI estática |
| `python3 -m compileall -q backend scripts` (`[3/10]`) | `0` | — | Compilação de *bytecode* limpa | Não verifica dependências ausentes em runtime (`fastapi`, `sqlalchemy`, etc.) |
| `python3 -m unittest discover -s backend/tests -v` (`[4/10]`) | **`0`** | ~15.2 s | **361 testes: 358 pass, 0 fail, 3 skipped** | 3 *skips* legítimos por falta de PG16/PostGIS/`pydantic` |
| `python3 scripts/load_demo_seed.py --mode dry-run` (`[5/10]`) | `0` | — | Seed sintético validado (`CORR-ENTITY-01`, `CORR-KEY-01`, `CORR-WINDOW-01`) | Dados sintéticos em *dry-run*; sem escrita em DB real |
| `bash -n scripts/*.sh` (`[6/10]`) | `0` | — | **12/12** scripts shell com sintaxe válida | Não executa PG16 nem staging |
| Verificação de integridade de caminhos/testes (`[7/10]`) | `0` | — | `OK: 118 paths, 40 Python tests, 2 TS tests verified.` | Garante existência física de caminhos e nomes de testes citados |
| `python3 scripts/build_execution_index.py --check` (`[8/10]`) | `0` | — | Índice sincronizado, `0` ciclos DAG | Derivação determinística a partir do manifesto JSON oficial |
| `npm run build` (`[9/10]`) + orçamento JS (`[10/10]`) | `0` | ~4.5 s (Vite) + ~32 ms (esbuild) | `dist/server.cjs` `295.6 kB`; entry `155.68 kB`; PWA precache `21` entradas (`1197.71 KiB`) | `8` JS chunks `< 500 kB` (maior: `vendor-react` `430.20 kB`; entry caiu de `1,143.26 kB` em `TD-20.L1`) |
| Probes HTTP locais `http://127.0.0.1:3000` (`/api/health`, `/api/system/status`, `/api/auth/session`, `/version.json`) | `0` | — | Todos HTTP `200`: `/api/health` (`13.9 ms`, `167 B`), `/api/system/status` (`2.1 ms`, `526 B`), `/api/auth/session` (`1.9 ms`, `49 B`), `/version.json` (`1.5 ms`, `68 B`) | Medição unitária sem concorrência em servidor de preview (`node-preview`, sem DB) — **não** representa SLA/p95 de produção |
| Inspecção estrutural AST / Alembic / PEP / CI (Python) | `0` | — | Cadeia Alembic linear `0001`..`0009` (`0009_watchlists_outbox`); `pep.py` = `50` políticas protegidas / `59` rotas; `scripts/verify_watchlists_pg16.sh` = `4/4` blocos Python AST `OK` | Sem execução de `alembic upgrade/downgrade` nem `actionlint` |

### 0.2 Testes Ignorados Reproduzidos (`backend/tests` — 0 Falhas Actuais)

> As 2 falhas anteriores em `test_dossiers_triage_hardening.py` e `test_geo_config_g2.py` foram resolvidas via `SINSE-ENV-001` (restauro dos defaults *fail-closed* em `.env.example`, sem credenciais inventadas). Restam apenas os 3 *skips* legítimos por ausência de infraestrutura/pacotes externos:

| Tipo | Teste Exacto | Evidência / Motivo Verificado |
| :---: | :--- | :--- |
| `SKIP` | `test_dossiers_triage_phase5_3.Phase53LivePostgresIntegrationPlaceholder.test_sqlalchemy_models_import_cleanly` | `BLOCKED: PG16 efémero não disponível neste ambiente offline.` |
| `SKIP` | `test_geo_config_g2.GeoConfigG2Tests.test_settings_runtime_validation_with_pydantic` | `pydantic/pydantic_settings not installed in offline interpreter` |
| `SKIP` | Teste PostGIS real (`test_geo_postgis_g3.py`) | `Requer PostgreSQL/PostGIS real acessível (psycopg + TEST_POSTGIS_DATABASE_URL).` |

### 0.3 Achados Factuais Adicionais Verificados no Repositório

1. **Referência documental corrigida em `README.md` (`SINSE-DOC-001`):** actualizada a secção de migrações para reflectir a cadeia linear `0001`–`0009` em `backend/alembic/versions/` e assinalar que o directório histórico `versions_candidate` já não existe.
2. **Alinhamento de `migrate-db` para o head `0009_watchlists_outbox` em `.github/workflows/ci.yml`:** após evidência de CI (`SINSE CI/CD #150`, `67e1b17`, `SUCCESS`) e ensaio real de staging aprovado (`SINSE CI/CD #151`, `staging-watchlists-0009-acceptance`, `SUCCESS` em `56s`), `TARGET_REV` no job manual `migrate-db` foi alinhado de `0008_role_permission_bootstrap` para `0009_watchlists_outbox` (cadeia linear `0001..0009`; `run_migrations` permanece `false` por omissão).
3. **Contagem exacta de `0009_watchlists_outbox_persistence.py`:** **6 tabelas** (`watchlists`, `watchlist_versions`, `watchlist_alerts`, `watchlist_outbox`, `watchlist_dead_letters`, `watchlist_alert_transitions`), **10 índices** (9 regulares + 1 único `uq_watchlists_creator_client_request`), **71 constraints nomeadas únicas** (72 ocorrências textuais de `CONSTRAINT` contando 1 menção na docstring da linha 20), **17 chaves estrangeiras** (`REFERENCES`) e **3 triggers *append-only***.
4. **Rastreabilidade de versão ausente neste ambiente:** `.git` não está presente neste checkout (`git status` devolve `fatal: not a git repository`), impedindo registo de commit SHA exacto para esta rodada.

### 0.4 Avaliação de Maturidade por Dimensão (Sem Declaração de Equivalência com Palantir Gotham)

> **Declaração explícita:** O SINSE 2.0 **não** é equivalente ao Palantir Gotham nem deve ser classificado como plataforma de inteligência *enterprise* pronta para produção. A maturidade é avaliada estritamente pelo que é demonstrável e mensurável abaixo.

| Dimensão | Nível Actual (Facto) | O que é Demonstrável Hoje | Limitações e Lacunas Mensuráveis |
| :--- | :---: | :--- | :--- |
| **Capacidades demonstráveis** | Fundação / `TD-03` validada | Shell dual (Desktop + `MobileShell`), autenticação `scrypt` + *cookies* HttpOnly em preview, metadados/versionamento, correlação determinística v1, *tear-line*, PDF briefing *offline*, slice multimédia efémero, Watchlists/Outbox validadas em staging (`TD-03`) + `/api/preview/*` rotulado `DADOS FICTÍCIOS`. | **1/20** itens (`TD-03`) em `VALIDADO EM AMBIENTE REAL`. OCR (`TD-01`), STT (`TD-02`), *object storage* durável (`TD-04`), OSINT *live* (`TD-05`), *clearance* real (`TD-06`), PostGIS/IGCA (`TD-07`) e ML/IA (`TD-16`) estão `NOT_CONFIGURED`/`BLOCKED`. |
| **Qualidade analítica** | Baixa–Inicial (determinística) | Regras explícitas e reproduzíveis (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`) com penalizações documentadas e proveniência. | Zero *golden dataset* real rotulado; sem métricas medidas de precisão/revocação/F1, sem taxa de erro OCR (CER/WER), sem WER de transcrição STT, sem resolução probabilística de entidades ou aliases angolanos, sem algoritmos de grafo (*centralidade/comunidades*). |
| **Integração** | `TD-03` validada / demais Infra `BLOCKED` | Matriz de rotas `pep.py` (`50`/`59`), allowlists `0006..0009` coerentes em `dossiers_storage_gating.py`, `clearance_provider.py`, `staging-dossiers-acceptance`, `staging-watchlists-0009-acceptance` e `migrate-db` (`TARGET_REV="0009_watchlists_outbox"`); paridade FastAPI/Express testada *offline* (`142/142`). | Sem `S3`/`MinIO`, sem conectores institucionais oficiais (apenas `SIMULADO`), sem homologação de *egress* OSINT e sem dataset oficial IGCA com SHA-256. |
| **Segurança** | Arquitecturalmente forte / Prova PG16 pendente | Fail-closed por omissão em código e em `.env.example` (`SINSE-ENV-001` e `SINSE-ENV-002` concluídas; zero `assert` em `backend/app/` via `SINSE-CLEAN-002`; `0` falhas offline), triggers *append-only* (`0003`/`0005`/`0009`), *tear-line* recursiva, bloqueio de *override* de cliente e rejeição de URLs públicas em media. | Sem validação real de role PostgreSQL sem `UPDATE`/`DELETE`/`TRUNCATE`, sem `CLEARANCE_PROVIDER_ENABLED=true`, sem prova de revogação imediata em sessão multi-réplica, sem pentest externo e sem gestão de segredos HSM/Vault validada. |
| **Desempenho mensurável** | Sem baseline de carga real | Apenas métricas locais de build e preview: `npm run build` (entry `155.68 kB` após *code-splitting* de `1,143.26 kB`; `8` JS chunks `< 500 kB`, maior `vendor-react` `430.20 kB`; CSS `54.17 kB`; `server.cjs` `295.6 kB`); latências unitárias locais *in-memory* de `1.5–13.9 ms` (`1` pedido sequencial por endpoint). | Ausência total de métricas de carga real: sem `k6`/`locust`, sem Prometheus/OpenTelemetry, sem p50/p95/p99 concorrente, sem benchmark FTS (10k–100k docs), sem teste de *throughput* `FOR UPDATE SKIP LOCKED` com múltiplos workers, sem medição de RPO/RTO de *backup/restore*. |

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

- **Estado Oficial:** `VALIDADA_REAL` / `CONCLUIDA` (evidência oficial `CI #150` + staging `#151` aprovada pelo utilizador)
- **Prioridade:** `P0` | **Dono:** Misto (concluída)
- **Módulos Reais:**
  - `backend/alembic/versions/0009_watchlists_outbox_persistence.py` (`down_revision = "0008_role_permission_bootstrap"`, head linear único)
  - `backend/app/models.py` (6 tabelas ORM: `watchlists`, `watchlist_versions`, `watchlist_alerts`, `watchlist_outbox`, `watchlist_dead_letters`, `watchlist_alert_transitions`; 3 triggers *append-only*)
  - `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py` (`SqlAlchemyWatchlistRepository`)
  - `backend/app/watchlists/worker.py` (`WatchlistOutboxWorker`, `WatchlistWorkerRunner`)
  - `backend/app/main.py` (8 rotas `/api/watchlists*`, arranque/paragem automática em `_app_lifespan`, `503 PERSISTENCE_NOT_CONFIGURED` sem fallback em memória)
  - `scripts/verify_watchlists_pg16.sh`, `scripts/verify_watchlists_0009_staging.sh` e `.github/workflows/ci.yml` (`verify-postgres-ephemeral`, `staging-watchlists-0009-acceptance`, `migrate-db`)
- **O que já existe:**
  - Paridade 1:1 verificada entre `0009_watchlists_outbox_persistence.py` e `models.py` (6 tabelas, 10 índices [9 regulares + 1 único], 71 constraints nomeadas únicas [72 ocorrências textuais contando docstring], 17 FKs `REFERENCES`, 3 triggers `append-only`: `trg_watchlist_versions_append_only`, `trg_watchlist_dead_letters_append_only`, `trg_watchlist_alert_transitions_append_only`).
  - As 8 rotas FastAPI de Watchlists estão registadas em `backend/app/pep.py` (50 rotas protegidas / 59 totais) e alinhadas com o cliente tipado (`src/api/runtime.ts`, `src/api/client.ts`, `src/components/WatchlistsPanel.tsx`).
  - Worker usa `FOR UPDATE SKIP LOCKED`, recuperação de *leases* expirados, *retries* com *backoff*, envio para *dead-letter* e transição persistida e auditada `PROCESSAMENTO → ENTREGUE` (com `poll_alerts` estritamente *read-only* e filtrado em SQL por `classification_rank <= max_classification_rank`).
  - `staging-dossiers-acceptance`, `staging-watchlists-0009-acceptance` e `migrate-db` (`TARGET_REV="0009_watchlists_outbox"`, `run_migrations: false` por omissão) em `.github/workflows/ci.yml` alinham com a cadeia linear `0001..0009`.
- **Critério objectivo de aceitação (cumprido):** Job `verify-postgres-ephemeral` verde em PostgreSQL 16 real (`SINSE CI/CD #150`) + ensaio manual isolado de staging aprovado (`SINSE CI/CD #151`, upgrade `0009_watchlists_outbox`, smoke tests e rollback).
- **Evidência actual:**
  - Local/offline (`2026-12-31`): `verify_offline.sh` (`[1/10]..[10/10]`, **`exit 0`**, `142/142` Node/TS, `361` Python com `0` falhas e `3` ignorados); `bash -n` válido (`12/12`, `exit 0`).
  - **Allowlists `0009` verificadas (sem wildcard):** `backend/app/dossiers_storage_gating.py` (`0006..0009`) e `backend/app/clearance_provider.py` (`0001`, `0004..0009`) alinham com o head linear `0009_watchlists_outbox` (mantendo `DOSSIERS_STORAGE_ENABLED=false`, `CLEARANCE_PROVIDER_ENABLED=false` e `WATCHLIST_WORKER_ENABLED=false` por omissão).
  - **CI remoto (evidências oficiais reportadas pelo utilizador):** `SINSE CI/CD #146` (`ca6d103`, `2m 02s`), `#147` (`2cf017c`), `#149` (`3abadbc`, `2m 33s`) e **`#150` (`67e1b17`, `main`, `SUCCESS` em `2m 36s`)** — gates automatizados PG16/PostGIS aprovados, incluindo saneamentos P0/P1/P2.
  - **Staging real aprovado (evidência oficial reportada pelo utilizador):** **`SINSE CI/CD #151`** (`staging-watchlists-0009-acceptance`, execução manual por `vitronishbo-wq`, **`SUCCESS` em `56s`**, validando upgrade `0009_watchlists_outbox`, smoke tests e rollback).
  - **Saneamento local P0 (`2026-12-31`):** `enqueue_alert_with_outbox` em `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py` endurecido com savepoint (`begin_nested`) para reverter `WATCHLIST_ALERT_ENQUEUED` em conflito de deduplicação, `RETURNING id`, `populate_existing=True`, remoção de `rowcount == 0`/`assert alert is not None` e tratamento estruturado de `IntegrityError`/`_CreateConflictRetry` (`WATCHLIST_ALERT_CONFLICT`); coberto por `test_enqueue_alert_with_outbox_conflict_and_savepoint_rollback` (`backend/tests/test_watchlists_persistence.py`) e validado em CI (`SINSE CI/CD #150`, `67e1b17`).
  - **Desbloqueio de produção (`migrate-db`):** `TARGET_REV` alinhado para `0009_watchlists_outbox` em `.github/workflows/ci.yml` após aprovação explícita do utilizador (`run_migrations` permanece `false` por omissão).
- **Dependências:** Base desbloqueada para `TD-09`, `TD-10`, `TD-12`, `TD-14`, `TD-15`, `TD-18` e `TD-20`.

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
  - `schemas/migrations_draft/0009_geo_postgis_foundation.sql` permanece **fora** da cadeia Alembic como rascunho não aplicado, mas foi re-encadeado em `TD-07.L1` (`revision = '0010_geo_postgis_foundation'`, `down_revision = '0009_watchlists_outbox'`, nome de ficheiro histórico preservado por referência em `0009_watchlists_outbox_persistence.py`) — zero colisão com `0009_watchlists_outbox`. Coordenação futura obrigatória com `schemas/migrations_draft/0010_search_fts_pg16.sql` (`TD-11`) antes da promoção.
- **Dependência tecnológica concreta / o que falta provar:**
  - Dataset territorial oficial do IGCA (Instituto Geográfico e Cadastral de Angola) com versão oficial, licença e checksum SHA-256 validado.
  - Instância PostgreSQL com extensão PostGIS aprovada em staging/produção.
  - Definição legal de fornecedor e licença de *map tiles* (se não forem *self-hosted*).
- **Critério objectivo de aceitação:** Rascunho re-encadeado sobre head Alembic actual, validado em `verify-postgis-ephemeral` com extensão PostGIS real, dataset oficial ingerido com checksum conferido e teste de bloqueio contra fronteiras provisórias.
- **Evidência actual:** `NOT_EXECUTED_IN_SANDBOX` (validados apenas contratos G1/G2/G3 em `test_geo_domain_g1.py`, `test_geo_config_g2.py`, `test_geo_postgis_g3.py`, `test_geo_catalog_endpoint.py`). Gate CI PostGIS reportado como aprovado em `SINSE CI/CD #146` (commit `ca6d103`, branch `main`, `SUCCESS`, `2m 02s`); ingestão de dataset oficial IGCA com SHA-256 permanece pendente.
- **Dependências:** Independente de `TD-03` para código, mas exige re-encadeamento Alembic após `0009_watchlists_outbox`.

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
- **Evidência actual:** CI PG16 efémero (`scripts/verify_watchlists_pg16.sh` com simulação de lease em watchlists) reportado como aprovado em `SINSE CI/CD #146` (commit `ca6d103`, branch `main`, `SUCCESS`, `2m 02s`); lógica de domínio, lifecycle e métricas puras verificados offline. Staging/carga real pendentes.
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
| **`TD-20`** | Escalabilidade, observabilidade e operação | Evidência | `IMPLEMENTADO` (parcial) / `BLOCKED` | Endpoint `GET /api/health` (`backend/app/main.py`), `npm run build` com *code-splitting* (entry `155.68 kB`, `8` JS chunks `< 500 kB`, maior `430.20 kB`) e probes locais `1.5–13.9 ms` sem carga. Sem Prometheus/OpenTelemetry, `k6`/`locust` ou métricas p95. | Testes offline e latência local em preview não comprovam carga real, concorrência, SLOs, alertas nem recuperação. | Ensaios com volume representativo, latência p95 medida, backup/restore reproduzível e procedimentos de actualização validados. |

### Sequência Recomendada (Prova Integrada de Maturidade)
1. Ingerir documentos e registos heterogéneos preservando origem, data, versão e classificação.
2. Extrair e indexar o disponível, marcando honestamente capacidades `NOT_CONFIGURED`.
3. Relacionar entidades com regras explicáveis, exibindo conflitos e incertezas.
4. Explorar pesquisa, relações, cronologia e contexto geográfico em fluxo coordenado.
5. Gerar briefing com referências verificáveis, classificação correcta e auditoria.
6. Repetir após falhas controladas e medir qualidade, latência, persistência e recuperação.

---

## 4. Matriz de Rastreabilidade (`TD-01` a `TD-20`)

> **Legenda de evidências (`2026-12-31`):** `OFFLINE_OK` = aprovado integralmente via `bash scripts/verify_offline.sh` (`[1/10]..[10/10]`, **`exit 0`**: `tsc`, `npm test` `142/142`, `compileall`, `361` testes Python com `0` falhas e `3` ignorados, `load_demo_seed --mode dry-run`, `bash -n scripts/*.sh` `12/12`, integridade de caminhos, `build_execution_index.py --check`, `npm run build` e orçamento JS `< 500 kB`). `NOT_EXECUTED_IN_SANDBOX` = script/job preparado, mas sem execução PostgreSQL 16, PostGIS, staging ou produção neste ambiente (`NO_REMOTE_ACCESS_IN_SANDBOX`).

| ID | Módulos Reais | Endpoints (FastAPI / Preview) | Persistência / Migração | Testes Automatizados (Offline) | Evidências & Scripts / CI |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`TD-01`** | `backend/app/media/infrastructure/adapters/unconfigured_ocr.py`, `tesseract_ocr.py`, `gs_pdf_extractor.py`, `backend/app/media/service.py`, `vertical_slice.py` | `POST /api/media/ingest`, `GET /api/media`, `GET /api/media/{asset_id}`, `POST /api/media/{asset_id}/promote` | `0007_media_assets_persistence` (`media_assets.ocr_status`, `chk_media_assets_ocr_status`) | `backend/tests/test_media_pdf_foundation.py`, `test_media_image_slice.py`, `test_media_vertical_slice.py`, `test_tesseract_ocr_adapter.py`, `tests/media-phase-a.test.ts`, `tests/media-image-slice.test.ts`, `tests/media-vertical-slice.test.ts` | `OFFLINE_OK` (`TD-01.L1` concluída localmente com adapter Tesseract *fail-honest* `NOT_CONFIGURED`; `UnconfiguredOcrEngine` mantido como omissão). Infra OCR isolada e corpus PT-AO: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-02`** | `backend/app/media/infrastructure/adapters/unconfigured_transcriber.py`, `audio_metadata_extractor.py`, `video_metadata_extractor.py`, `backend/app/media/service.py` | `POST /api/media/ingest`, `GET /api/media/{asset_id}` | `0007_media_assets_persistence` (`media_assets`), `0002_metadata_crosslink_jobs` (`task_jobs`) | `backend/tests/test_media_audio_slice.py`, `test_media_video_slice.py`, `tests/media-audio-slice.test.ts`, `tests/media-video-slice.test.ts` | `OFFLINE_OK` (metadados / *fail-honest* `NOT_CONFIGURED`). Motor STT real: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-03`** | `backend/app/watchlists/domain.py`, `worker.py`, `infrastructure/adapters/sqlalchemy_repository.py`, `backend/app/main.py`, `pep.py`, `src/components/WatchlistsPanel.tsx`, `src/api/client.ts`, `src/api/runtime.ts` | FastAPI: `GET/POST /api/watchlists`, `GET /api/watchlists/alerts`, `POST /api/watchlists/alerts/{alert_id}/ack`, `GET/PATCH /api/watchlists/{watchlist_id}`, `POST /api/watchlists/{watchlist_id}/toggle`, `POST /api/watchlists/{watchlist_id}/evaluate`. Preview: equivalentes `/api/preview/watchlists*` | `0009_watchlists_outbox` (`watchlists`, `watchlist_versions`, `watchlist_alerts`, `watchlist_outbox`, `watchlist_dead_letters`, `watchlist_alert_transitions`; 3 triggers *append-only*). `migrate-db` alinhado para `0009_watchlists_outbox` (`run_migrations: false`) | `backend/tests/test_watchlists_persistence.py`, `test_watchlists_0009_staging_script.py`, `test_alembic_chain_candidate.py`, `test_pep_integration.py`, `test_commands_parity.py`, `tests/watchlists-api.test.ts`, `tests/runtime-contracts.test.ts` | `OFFLINE_OK` + `SINSE CI/CD #150` (`67e1b17`, `2m 36s`, `SUCCESS`) + staging manual `SINSE CI/CD #151` (`staging-watchlists-0009-acceptance`, `56s`, `SUCCESS`). `VALIDADA_REAL` / `CONCLUIDA`. |
| **`TD-04`** | `backend/app/media/infrastructure/adapters/ephemeral_blob_store.py`, `storage_resolver.py`, `sqlalchemy_media_repository.py` | `POST /api/media/ingest`, `GET /api/media`, `GET /api/media/{asset_id}`, `POST /api/media/{asset_id}/promote` | `0007_media_assets_persistence` (`media_assets`, `media_asset_compartments`, `media_asset_attestations`) + disco local `ephemeral` (falha fechada para `s3`/`minio`) | `backend/tests/test_media_persistence_phase_b.py` | `OFFLINE_OK` (efémero). `scripts/verify_media_persistence_pg16.sh` e *object storage* durável: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-05`** | `backend/app/connectors/osint_providers.py`, `osint_triage_service.py`, `simulated.py`, `http_adapter.py`, `resilience.py`, `secrets.py`, `open_sources_adapter.py`, `src/components/ConnectorsPanel.tsx` | FastAPI: `GET /api/connectors/status`, `POST /api/connectors/{domain}/query`, `GET /api/connectors/osint/status`, `POST /api/connectors/osint/{provider_id}/query`, `GET/POST /api/triage`, `POST /api/triage/{item_id}/promote`, `POST /api/triage/{item_id}/discard`. Preview: `/api/preview/osint/*`, `/api/preview/triage*` | `0006_dossiers_triage` (`triage_items`) + `OSINT_LIVE_ENABLED=false` (sem cache persistente distribuído) | `backend/tests/test_osint_providers.py`, `test_osint_triage_integration.py`, `test_connectors.py`, `test_connectors_api.py`, `test_http_adapter.py`, `test_open_sources_adapter.py`, `tests/connectors-client.test.ts`, `tests/osint-preview.test.ts` | `OFFLINE_OK` (*mocks*/simulado). `scripts/verify_connectors_staging.sh` e homologação `docs/CONNECTORS_HOMOLOGATION.md`: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-06`** | `backend/app/clearance_provider.py`, `authz_abac.py`, `pep.py`, `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`, `docs/RUNBOOK_0004_ABAC_CLEARANCE.md` | Transversal em todas as 50 rotas protegidas (ex.: `GET /api/auth/session`, `GET /api/access/roles`, `GET /api/audit`) | `0004_abac_clearance`, `0008_role_permission_bootstrap` (`roles`, `role_permissions`, `users`, `sessions`) + `CLEARANCE_PROVIDER_ENABLED=false` | `backend/tests/test_clearance_provider.py`, `test_clearance_provider_gating.py`, `test_adr0001_clearance_parse_rows.py`, `test_authz_abac.py`, `tests/express-rbac-revocation.test.ts` | `OFFLINE_OK` (*fail-closed* `UnconfiguredClearanceProvider`). `scripts/verify_adr0001_clearance_pg16.sh` e `scripts/verify_migrations_0004_dryrun.sh`: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-07`** | `backend/app/geo/config.py`, `domain.py`, `service.py`, `ingestion.py`, `infrastructure/adapters/postgis_repository.py`, `src/components/GeoSituationalPanel.tsx` | `GET /api/geo/catalog` | Rascunho **fora da cadeia Alembic** (re-encadeado em `TD-07.L1`: `revision = '0010_geo_postgis_foundation'`, `down_revision = '0009_watchlists_outbox'`): `schemas/migrations_draft/0009_geo_postgis_foundation.sql` (`geo_ref`, `geo_ops`) + `GEO_*=false`, `GEO_SOURCE_STATUS=PROVISIONAL_DERIVED` | `backend/tests/test_geo_domain_g1.py`, `test_geo_config_g2.py`, `test_geo_postgis_g3.py`, `test_geo_catalog_endpoint.py`, `test_alembic_chain_candidate.py`, `tests/geo-domain-g1.test.ts`, `tests/geo-config-g2.test.ts`, `tests/geo-situational-panel.test.ts` | `OFFLINE_OK` (`TD-07.L1` concluída localmente: rebase SQL sem colisão e flags `GEO_*` *fail-closed*). Dataset oficial IGCA com SHA-256, extensão PostGIS aprovada e licença de tiles: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-08`** | `backend/app/domain.py` (`CORR-KEY-01`, `CORR-ENTITY-01`, `CORR-WINDOW-01`), `src/components/CorrelationPanel.tsx` | `POST /api/metadata/correlate`, `POST /api/cross-link/query` | `0002_metadata_crosslink_jobs` (`metadata_records`, `task_jobs`) | `backend/tests/test_domain_phase3.py`, `test_analytical_parity_metrics.py`, `test_analytical_pipeline.py`, `tests/analytical-parity-metrics.test.ts` | `OFFLINE_OK` (determinístico v1). Benchmark em corpus real/aliases: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-09`** | `backend/app/dossiers.py`, `backend/app/graph/domain.py`, `backend/app/graph/pg_cte_adapter.py`, `dossiers_triage_ports.py`, `dossiers_triage_repository.py`, `src/services/graphExplorer.ts`, `src/components/GraphExplorerPanel.tsx`, `src/components/DossiersWorkspacePanel.tsx`, `scripts/verify_graph_cte_pg16.sh` | `GET/POST /api/dossiers`, `GET/PATCH /api/dossiers/{dossier_id}`, `POST /api/dossiers/{dossier_id}/nodes`, `/nodes/{node_id}/artifacts`, `/edges`, `/timeline` | `0006_dossiers_triage` (`dossiers`, `dossier_artifacts`, `dossier_nodes`, `dossier_node_artifacts`, `dossier_edges`, `dossier_temporal_events`) + `DOSSIERS_STORAGE_ENABLED=false` | `backend/tests/test_dossiers_b1.py`, `test_dossiers_triage_hardening.py`, `test_dossiers_triage_phase5_3.py`, `test_dossiers_triage_phase5_4.py`, `test_graph_cte.py`, `tests/dossiers-preview.test.ts`, `tests/graph-explorer.test.ts` | `OFFLINE_OK` (`TD-09.L1` concluída localmente: explorador visual client-side + CTEs recursivas PG16 parametrizadas/PEP). `scripts/verify_dossiers_triage_pg16.sh`, `scripts/verify_graph_cte_pg16.sh` e testes de carga *multi-hop* em PG16: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-10`** | `backend/app/watchlists/worker.py`, `metrics.py`, `backend/app/main.py` (`/api/system/status`, `_app_lifespan`), `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py` | `GET /api/system/status` (`watchlistWorker`/`outboxMetrics` apenas com sessão + `jobs:read`), `GET /api/jobs`, `GET /api/jobs/{job_id}`, `POST /api/jobs/{job_id}/cancel`, `POST /api/cross-link/query`, `POST /api/watchlists/{watchlist_id}/evaluate` | `0002_metadata_crosslink_jobs` (`task_jobs`), `0009_watchlists_outbox` (`watchlist_outbox`, `watchlist_dead_letters`) | `backend/tests/test_watchlists_persistence.py`, `test_outbox_metrics.py`, `test_audit_transactional.py` | `OFFLINE_OK` + PG16 CI `#146` (`verify_watchlists_pg16.sh`). `TD-10.L2` concluída localmente (ligação operacional read-only/fail-honest em `/api/system/status` restrito a `jobs:read`); validação ao vivo do snapshot em PG16 real pendente (`V3`). |
| **`TD-11`** | `backend/app/main.py` (`search`), `backend/app/media/domain/policies.py` (`is_eligible_for_operational_search`), `src/components/SearchWindowBody.tsx`, `CommandSearch.tsx` | `GET /api/search`, `GET /api/documents`, `GET /api/documents/{doc_id}`, `GET /api/commands` | Sem índice FTS (`tsvector`/`pg_trgm`) nem OpenSearch; filtro Python em memória sobre fonte resolvida | `tests/search-decoupling.test.ts`, `tests/document-provenance.test.ts`, `backend/tests/test_document_contract_parity.py`, `tests/document-contract-parity.test.ts` | `OFFLINE_OK` (filtro básico/auditoria). Escala 10k–100k docs em PG16: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-12`** | `backend/app/disclosure.py`, `tear_line.py`, `dossiers_storage_gating.py`, `backend/app/main.py` | `GET /api/dossiers/{dossier_id}/briefing.pdf`, `POST /api/dossiers/{dossier_id}/compartments` | `0006_dossiers_triage` (`dossiers`, `dossier_required_compartments`), `0005_audit_events_append_only` (`audit_events`) + `DOSSIERS_STORAGE_ENABLED=false` | `backend/tests/test_b3_abac_tear_line_disclosure.py`, `test_briefing_pdf_export.py`, `test_dossier_classification_patch_hardening.py` | `OFFLINE_OK`. Exportação PDF em staging com `clearance` real (`staging-dossiers-acceptance`): `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-13`** | `schemas/contracts/core.v1.json`, `schemas/contracts/geo.v1.json`, `backend/app/domain.py`, `dossiers.py` | `GET /api/contracts/core.v1`, `GET/POST /api/metadata`, `GET/PUT/PATCH/DELETE /api/metadata/{record_id}` | `0001_initial_foundation`, `0002_metadata_crosslink_jobs` (`metadata_records`) — sem tabela ontológica unificada transversal | `backend/tests/test_domain_phase3.py`, `test_document_contract_parity.py`, `tests/document-contract-parity.test.ts`, `tests/runtime-contracts.test.ts` | `OFFLINE_OK` (parcial: enum de 4 tipos). Sem ontologia transversal unificada. |
| **`TD-14`** | `backend/app/domain.py`, `backend/app/lineage/domain.py`, `models.py`, `disclosure.py`, `media/vertical_slice.py`, `src/services/lineageProvenance.ts`, `src/components/LineageProvenancePanel.tsx`, `src/components/DossiersWorkspacePanel.tsx` | `GET /api/metadata/{record_id}/history`, `GET /api/metadata/{record_id}/versions`, `GET /api/audit` | `0003_metadata_versions_append_only` (`metadata_versions`), `0005_audit_events_append_only` (`audit_events`), `0007` (`media_asset_attestations`), `0009` (`watchlist_versions`) | `backend/tests/test_audit_scope_separation.py`, `test_audit_transactional.py`, `test_lineage_domain.py`, `tests/audit-scope-separation.test.ts`, `tests/document-provenance.test.ts`, `tests/lineage-provenance.test.ts` | `OFFLINE_OK` (`TD-14.L1` + `TD-14.L2` concluídas localmente: painel client-side com paridade SHA-256 bit-a-bit e redacção por credenciação). `scripts/verify_append_only_role_pg16.sh` e persistência runtime de linhagem em PG16: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-15`** | `backend/app/watchlists/domain.py`, `worker.py`, `dossiers.py`, `models.py` | `POST /api/triage`, `POST /api/triage/{item_id}/promote`, `/discard`, `POST /api/watchlists/{watchlist_id}/toggle`, `/evaluate`, `POST /api/watchlists/alerts/{alert_id}/ack` | `0006_dossiers_triage` (`triage_items`), `0009_watchlists_outbox` (`watchlist_outbox`, `watchlist_alert_transitions`), `0002` (`task_jobs`) | `backend/tests/test_dossiers_triage_hardening.py`, `test_watchlists_persistence.py`, `test_osint_triage_integration.py` | `OFFLINE_OK` (fluxos específicos de triagem/alertas). Motor geral de workflows: ausente. |
| **`TD-16`** | *Nenhum módulo ML/LLM existente* (`backend/app/domain.py` contém apenas regras determinísticas `CORR-*`) | `POST /api/metadata/correlate` (apenas determinístico) | Nenhuma tabela de registo/avaliação de modelos | `backend/tests/test_analytical_parity_metrics.py`, `tests/analytical-parity-metrics.test.ts` (apenas métricas determinísticas) | `NOT_CONFIGURED` (sem stack ML/IA, *model registry* ou monitorização de *drift*). |
| **`TD-17`** | `src/components/AppShell.tsx`, `MobileShell.tsx`, `SearchWindowBody.tsx`, `CorrelationPanel.tsx`, `DossiersWorkspacePanel.tsx`, `GeoSituationalPanel.tsx`, `GeoTimelineBar.tsx`, `src/geo/timeline.ts`, `WatchlistsPanel.tsx`, `ConnectorsPanel.tsx` | Combinação de `/api/search`, `/api/metadata/correlate`, `/api/dossiers*`, `/api/geo/catalog`, `/api/watchlists*`, `/api/connectors*` | Fragmentada entre módulos (`0002`, `0006`, `0007`, `0009`, rascunho `geo`) | `backend/tests/test_integrated_journey_e2e.py`, `test_analytical_e2e_runtime.py`, `tests/analytical-e2e-http.test.ts`, `tests/pipeline-e2e-wiring.test.ts`, `tests/mobile-shell.test.ts`, `tests/geo-timeline.test.ts` | `OFFLINE_OK` (`TD-17.L1` concluída localmente: linha temporal sincronizada com o mapa mantendo `PROVISIONAL_DERIVED`). Fluxo analítico unificado multi-domínio sem perda de contexto: por concluir. |
| **`TD-18`** | `backend/app/watchlists/worker.py`, `connectors/osint_providers.py`, `src/components/WatchlistsPanel.tsx` | `GET /api/watchlists/alerts` (polling/cursor), `POST /api/connectors/osint/{provider_id}/query` | `0009_watchlists_outbox` (`watchlist_outbox`, `watchlist_alerts`) + cache LRU em memória | `backend/tests/test_watchlists_persistence.py`, `test_osint_providers.py`, `tests/watchlists-api.test.ts` | `OFFLINE_OK` (parcial). Latência ponta-a-ponta e ingestão contínua real: `NOT_EXECUTED_IN_SANDBOX`. |
| **`TD-19`** | `backend/app/models.py`, `authz_abac.py`, `dossiers.py`, `watchlists/domain.py`, `src/components/AdminConsoleView.tsx` | `POST /api/dossiers/{dossier_id}/compartments`, `POST /api/watchlists/alerts/{alert_id}/ack`, `GET /api/access/roles` | `0006` (`dossier_required_compartments`), `0007` (`media_asset_compartments`, `media_asset_attestations.note`), `0009` (`watchlist_alerts.acknowledgement_note`) | `backend/tests/test_dossiers_b1.py`, `test_watchlists_persistence.py`, `tests/admin-console-routing.test.ts`, `tests/operational-scope-hardening.test.ts` | `OFFLINE_OK` (parcial: notas/compartimentos). Handoff colaborativo multi-perfil completo: ausente. |
| **`TD-20`** | `backend/app/main.py` (`/api/health`, `/api/system/status`), `scripts/verify_*.sh`, `.github/workflows/ci.yml` | `GET /api/health`, `GET /api/system/status` | Sem tabelas de métricas/SLO nem Prometheus/OpenTelemetry/`k6`/`locust` | `backend/tests/test_ci_postgis_and_fastapi_readiness.py`, `test_staging_homologation_scripts.py`, `test_security_hardening_regressions.py`, `tests/server-security.test.ts`, `tests/cors-credentials-contract.test.ts` | `OFFLINE_OK` + build (`8` JS chunks `< 500 kB`, entry `155.68 kB`, maior `430.20 kB`) + probes preview `1.5–13.9 ms` sem carga. `scripts/verify_rollback_503_ephemeral.sh`, `verify_staging_homologation.sh`, `verify_migrations_0005_dryrun.sh`, carga p95 e backup/restore real: `NOT_EXECUTED_IN_SANDBOX`. |

---

## 5. Dívidas de Integração e Operação

| Área | Estado Actual | Evidência / Realidade no Repositório | Acção Necessária & Dono |
| --- | --- | --- | --- |
| **Contratos FastAPI vs Node Preview** | `IMPLEMENTADO` | `docs/API_PARITY.md`, `src/api/runtime.ts`, `src/api/client.ts`. Preview Express (`/api/preview/*`) isolado e rotulado `DADOS FICTÍCIOS`; FastAPI falha com `503` sem DB em vez de cair para memória. | **Agente + Humano:** Confirmar paridade ao vivo em staging após deploy (`runtime-contracts.test.ts` e `watchlists-api.test.ts` já cobrem offline). |
| **Auditoria *append-only*** | `IMPLEMENTADO` / `BLOCKED` (PG16) | Migrações `0003` (`metadata_versions`), `0005` (`audit_events`) e `0009` (`watchlist_versions`, `watchlist_dead_letters`, `watchlist_alert_transitions`) com triggers de imutabilidade; script `scripts/verify_append_only_role_pg16.sh`. | **Humano (CI/DB):** Validar papel aplicacional sem `UPDATE`/`DELETE`/`TRUNCATE` em PostgreSQL 16 real. |
| **CI PostgreSQL 16 & validação YAML** | `BLOCKED` | `.github/workflows/ci.yml` liga `verify-postgres-ephemeral` a `scripts/verify_watchlists_pg16.sh` e alinha allowlist `0006..0009` em `staging-dossiers-acceptance`. No sandbox não existiam `PyYAML`, `ruby`, `yamllint` nem `actionlint` (apenas validação estrutural Python passou). | **Humano:** Correr `actionlint`/GitHub Actions real no push/PR para confirmar sintaxe YAML e execução PostgreSQL 16. |
| **Staging / Neon & `migrate-db`** | `CONCLUIDA` (`0009` alinhado) | `staging-watchlists-0009-acceptance` aprovado (`SINSE CI/CD #151`, `SUCCESS` em `56s`) e `TARGET_REV` no job manual `migrate-db` alinhado para `0009_watchlists_outbox` (cadeia `0001..0009`; `run_migrations: false` por omissão). | **Humano:** Disparar `migrate-db` manualmente apenas na janela de produção controlada. |
| **Backup e Restore coordenado** | `BLOCKED` | Validações pós-restore existem em `.github/workflows/ci.yml` para tabelas/invariantes de `0006` (`8/10/17/1/1/1`), mas ainda não cobrem *restore* conjunto PostgreSQL (`0001..0009`) + object storage durável (`TD-04`). | **Humano (Ops):** Executar simulacro real de backup/restore (RPO/RTO medidos) antes de entrada em operação. |
| **Interface operacional** | `IMPLEMENTADO` | Shell de 4 zonas preservado (`src/components/AppShell.tsx`, `MobileShell.tsx`), painéis compactos (`WatchlistsPanel.tsx`, `DossiersWorkspacePanel.tsx`, `ConnectorsPanel.tsx`, `GeoSituationalPanel.tsx`, `CorrelationPanel.tsx`) com selos explícitos de proveniência (`DADOS FICTÍCIOS` vs `postgresql`). | **Agente + Humano:** Validar UX e acessibilidade com operadores reais em staging (estados `ACTIVO`, `PAUSADO`, `PROCESSAMENTO`, `ENTREGUE`, `BLOQUEADO`, `ERRO`). |
| **Deployment & rastreabilidade de SHA** | `BLOCKED` | `.env.example` prevê `GITHUB_SHA` e `RENDER_GIT_COMMIT`. Sem `.git` nem acesso a pipelines remotos neste sandbox (`NO_REMOTE_ACCESS_IN_SANDBOX`). | **Humano (Release):** Garantir que cada promoção em staging/produção regista commit SHA exacto, revisão Alembic, estado das *flags* e evidência dos smoke tests. |

---

## 6. Roteiro de Execução Priorizado (`P0` → `P1` → `P2`)

### Onda `P0` — Fecho de Fundação Segura (obrigatório antes de operação real)
1. **`TD-03` + CI/YAML:** Correr `actionlint` e o job `verify-postgres-ephemeral` (incluindo `scripts/verify_watchlists_pg16.sh`) no GitHub Actions; só depois aplicar `0009_watchlists_outbox` em **staging** e executar smoke tests + reinício.
2. **`TD-04`:** Provisionar *object storage* privado e substituir `EphemeralLocalBlobStore` por adapter durável com teste de *restore* conjunto.
3. **`TD-06`:** Fechar decisão operacional ADR-0001, executar `scripts/verify_adr0001_clearance_pg16.sh` e activar ciclo de vida real de operadores (`CLEARANCE_PROVIDER_ENABLED=true` apenas após validação).

### Onda `P1` — Utilidade Operacional Completa
4. **`TD-10`:** Consolidar monitorização/SLA da fila PostgreSQL (`task_jobs` + `watchlist_outbox` + `watchlist_dead_letters`) sob carga real em staging.
5. **`TD-11`:** Evoluir `/api/search` de filtro Python em memória para PostgreSQL Full-Text Search (`tsvector` PT + `pg_trgm`) com paginação e *highlighting* consciente da *tear-line*.
6. **`TD-01` e `TD-02`:** Ligar motores reais isolados de OCR e STT aos ports já existentes (`UnconfiguredOcrEngine` / `UnconfiguredTranscriber`), alimentando `TD-11`.
7. **`TD-05`:** Homologar primeiro conector real (OSINT controlado ou institucional autorizado) conforme `docs/CONNECTORS_HOMOLOGATION.md` e `scripts/verify_connectors_staging.sh`.
8. **`TD-12`:** Activar `DOSSIERS_STORAGE_ENABLED=true` em staging e homologar emissão de `/api/dossiers/{dossier_id}/briefing.pdf` com *clearance* real (`TD-06`).

### Onda `P2` — Inteligência Avançada (orientada a métricas)
9. **`TD-07`:** Promover o rascunho re-encadeado (`schemas/migrations_draft/0009_geo_postgis_foundation.sql`, `revision = '0010_geo_postgis_foundation'` sobre `0009_watchlists_outbox`, coordenando ordem com `0010_search_fts_pg16.sql`) assim que existir dataset oficial IGCA com SHA-256 validado, PostGIS aprovado e licença de *tiles*.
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

---

## 9. Governança Automatizada e Manifesto Canónico de Execução

Este repositório adopta uma **única fonte oficial** (`docs/TECHNOLOGY_DEBT_REGISTER.md`), um **índice operacional derivado** (`docs/EXECUTION_INDEX.md`) e um **protocolo reutilizável** (`docs/AGENT_EXECUTION_PROTOCOL.md`).

- **Gerador e validador determinístico (stdlib Python, sem novas dependências):** `scripts/build_execution_index.py`
  - Regenerar índice: `python3 scripts/build_execution_index.py`
  - Verificar consistência/DAG sem escrita: `python3 scripts/build_execution_index.py --check`
- **Testes automatizados de governança:** `backend/tests/test_execution_index.py`
- **Constituição do Piloto Automático v2:** `AGENTS.md` (Modo Velocidade, `[REVISAR_PRE_PROD]`, gatilhos `Avança` e `Auditoria`).
- **Diário *append-only* de entregas:** `docs/HISTORY.md`.
- **Fila de aprovação:** campo opcional `"approved_for_autopilot": true|false` (omissão = `false`) em tarefas e `local_work_slices` do manifesto abaixo.
- **Integração offline:** etapa `[8/10]` de `scripts/verify_offline.sh` *(anteriormente `[8/9]` antes da adição da guarda `[10/10]` de orçamento de bundle JS em `TD-20.L2`; os registos históricos de `2026-12-29` preservam a numeração `/9` original).*

> **Regra:** Os indicadores abaixo são calculados objectivamente a partir dos critérios ponderados (`implementation_criteria` e `validation_criteria`). Nenhuma tarefa com bloqueios humanos, dependências por concluir ou validação real obrigatória pendente pode transitar para `CONCLUIDA` ou `VALIDADA_REAL`.

<!-- EXECUTION_MANIFEST_START -->
```json
{
  "schema_version": "1.2.0",
  "reference_date": "2026-12-31",
  "tasks": [
    {
      "id": "SINSE-GOV-001",
      "title": "Sistema automatizado de índice de execução, protocolo, selecção estratégica e validação DAG",
      "priority": "P0",
      "owner": "agente",
      "execution_domain": "governance",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Manifesto JSON canónico em docs/TECHNOLOGY_DEBT_REGISTER.md",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Gerador/validador determinístico scripts/build_execution_index.py (DAG, ciclos, pesos, deduplicação e selecção estratégica)",
          "weight": 3,
          "done": true
        },
        {
          "id": "I3",
          "description": "Protocolo docs/AGENT_EXECUTION_PROTOCOL.md e índice derivado docs/EXECUTION_INDEX.md",
          "weight": 2,
          "done": true
        },
        {
          "id": "I4",
          "description": "Hook [8/9] integrado em scripts/verify_offline.sh",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Suite unitária backend/tests/test_execution_index.py aprovada",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Verificação python3 scripts/build_execution_index.py --check sem divergências",
          "weight": 1,
          "done": true
        },
        {
          "id": "V3",
          "description": "Execução da etapa em CI remoto (GitHub Actions)",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Índice determinístico sincronizado, testes DAG/selecção estratégica aprovados e etapa validada em CI remoto.",
      "next_step": "Concluída com evidência CI reportada (SINSE CI/CD #146, commit ca6d103, main, SUCCESS em 2m 02s)."
    },
    {
      "id": "SINSE-ENV-001",
      "title": "Restaurar defaults fail-closed em .env.example (desbloqueia verify_offline [4/9])",
      "priority": "P0",
      "owner": "agente",
      "execution_domain": "env",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 5,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Restaurar valores false/PROVISIONAL_DERIVED/0 em .env.example sem adicionar segredos",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Aprovar test_dossiers_triage_hardening.py e test_geo_config_g2.py",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Fechar bash scripts/verify_offline.sh com exit 0",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Os 2 testes de defaults fail-closed passam e bash scripts/verify_offline.sh fecha com exit 0.",
      "next_step": "Concluída localmente com verify_offline.sh [1/9]..[9/9] exit 0."
    },
    {
      "id": "SINSE-DOC-001",
      "title": "Corrigir referência obsoleta a versions_candidate em README.md",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "docs",
      "strategic_profile": {
        "operational_impact": 2,
        "risk": 2,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Alinhar secção de migrações de README.md à cadeia linear 0001..0009",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Rever consistência com backend/alembic/versions e docs/TECHNOLOGY_DEBT_REGISTER.md",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "README.md reflecte fielmente a cadeia Alembic activa 0001..0009 sem caminhos inexistentes.",
      "next_step": "Concluída localmente e alinhada com backend/alembic/versions."
    },
    {
      "id": "SINSE-ENV-002",
      "title": "Defaults fail-closed de WATCHLIST_WORKER_ENABLED e variáveis Watchlists em .env.example",
      "priority": "P1",
      "owner": "agente",
      "execution_domain": "env",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 4,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "approved_for_autopilot": true,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "WATCHLIST_WORKER_ENABLED passa a default fail-closed ('false') com validação finita/positiva de WATCHLIST_WORKER_POLL_SECONDS em backend/app/main.py",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Documentar WATCHLIST_WORKER_ENABLED, WATCHLIST_WORKER_POLL_SECONDS e STAGING_WATCHLISTS_DATABASE_URL em .env.example sem segredos",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Teste unitário offline test_watchlist_worker_env_defaults_fail_closed_and_env_example aprovado",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "bash scripts/verify_offline.sh fecha com exit 0",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Worker de Watchlists permanece desligado por omissão e as 3 variáveis constam em .env.example com defaults fail-closed.",
      "next_step": "Concluída e validada em CI remoto (SINSE CI/CD #150, commit 67e1b17, main, SUCCESS em 2m 36s; #149, 3abadbc, 2m 33s)."
    },
    {
      "id": "SINSE-CLEAN-001",
      "title": "Rever rascunho schemas/migrations_draft/0004_abac_clearance.sql (preservado como referência activa)",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "migrations-cleanup",
      "strategic_profile": {
        "operational_impact": 2,
        "risk": 3,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "approved_for_autopilot": true,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Referências auditadas: ficheiro preservado intencionalmente por ser lido por test_clearance_provider.py:590, test_alembic_chain_candidate.py:12, scripts/verify_migrations_0004_dryrun.sh:108, ADR-0001 e README.md",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "bash scripts/verify_offline.sh fecha com exit 0 preservando migrações 0001..0009 e contratos de referência",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Decisão auditada e registada sem quebrar testes, scripts dry-run ou migrações 0001..0009.",
      "next_step": "Concluída e validada em CI remoto (SINSE CI/CD #150, commit 67e1b17, main, SUCCESS em 2m 36s; preservado como fonte SQL de referência sob ADR-0001)."
    },
    {
      "id": "SINSE-CLEAN-002",
      "title": "Substituir assert ... is not None por erros de domínio em adaptadores/repositórios de runtime",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "persistence-hardening",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 4,
        "effort": 2
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "approved_for_autopilot": true,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Substituir asserts em postgis_repository.py:499, dossiers_triage_repository.py:676,1451,1591, dossiers_triage_ports.py:351, domain.py:174 e media/vertical_slice.py:746 por excepções/retornos explícitos",
          "weight": 2,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes unitários cobrindo zero asserts em backend/app e bash scripts/verify_offline.sh exit 0",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Zero asserts de validação de runtime em backend/app e testes offline verdes.",
      "next_step": "Concluída e validada em CI remoto (SINSE CI/CD #150, commit 67e1b17, main, SUCCESS em 2m 36s; #149, 3abadbc, 2m 33s)."
    },
    {
      "id": "SINSE-DOC-002",
      "title": "Alinhar métricas históricas na prosa de docs/TECHNOLOGY_DEBT_REGISTER.md com verify_offline.sh",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "docs",
      "strategic_profile": {
        "operational_impact": 2,
        "risk": 2,
        "effort": 1
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "approved_for_autopilot": true,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Actualizar contagens antigas ([1/9]..[9/9], 138/138, 317, 1,143.26 kB, 11/11) para o estado actual de verify_offline.sh [1/10]..[10/10]",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "python3 scripts/build_execution_index.py --check e verify_offline.sh exit 0",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Prosa de docs/TECHNOLOGY_DEBT_REGISTER.md consistente com os números reais do pipeline offline.",
      "next_step": "Concluída e validada em CI remoto (SINSE CI/CD #150, commit 67e1b17, main, SUCCESS em 2m 36s)."
    },
    {
      "id": "TD-01",
      "title": "OCR: reconhecimento de texto em imagens e PDFs digitalizados",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "media-ocr",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 3,
        "effort": 4
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [
        "TD-04",
        "TD-11"
      ],
      "human_blockers": [
        "Selecção/infra de motor OCR isolado e corpus de avaliação PT-AO"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Extracção nativa PDF e adapter fail-honest UnconfiguredOcrEngine",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Adapter OCR real ligado ao port OcrEngine",
          "weight": 2,
          "done": false
        },
        {
          "id": "I3",
          "description": "Integração de texto OCR na pesquisa indexada com separação nativo vs OCR",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes unitários offline do slice PDF nativo e contrato NOT_CONFIGURED",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Métrica de precisão OCR medida em corpus PT-AO e persistência PG16",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "PDF digitalizado e imagem PT-AO devolvem texto com confiança, SHA-256 intacto e ocr_status=COMPLETED em PG16.",
      "next_step": "Aguardar decisão de motor OCR isolado e conclusão de TD-04 e TD-11.",
      "local_work_slices": [
        {
          "id": "TD-01.L1",
          "title": "Adapter OCR Tesseract local fail-honest (on-premise, sem API paga)",
          "execution_domain": "media-ocr-local",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 3,
          "effort": 3,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Adapter Tesseract implementando porta OcrEngine com resposta fail-honest NOT_CONFIGURED quando binário ausente e testes offline.",
          "next_step": "Concluída localmente (`tesseract_ocr.py` + `test_tesseract_ocr_adapter.py`). `UnconfiguredOcrEngine` mantido como omissão até infra OCR isolada, corpus PT-AO e fecho de `TD-04`/`TD-11`."
        }
      ]
    },
    {
      "id": "TD-02",
      "title": "STT: transcrição de áudio e vídeo",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "media-stt",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 3,
        "effort": 5
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [
        "TD-04",
        "TD-10",
        "TD-11"
      ],
      "human_blockers": [
        "Selecção/infra de motor STT isolado (CPU/GPU) e política de retenção"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Parsers limitados de metadados e adapter fail-honest UnconfiguredTranscriber",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Adapter STT real ligado à fila assíncrona",
          "weight": 2,
          "done": false
        },
        {
          "id": "I3",
          "description": "Propagação de classificação e segmentação temporal com timestamps",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes unitários offline de áudio/vídeo e contrato NOT_CONFIGURED",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Transcrição real em português com WER medido e auditoria persistida",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Áudio e vídeo em português processados de forma assíncrona com timestamps fiéis, WER registado e auditoria.",
      "next_step": "Aguardar escolha de motor STT/hardware e fecho de TD-04, TD-10 e TD-11."
    },
    {
      "id": "TD-03",
      "alias": "SINSE-VAL-001",
      "title": "Persistência PostgreSQL 16 e migração Watchlists 0009",
      "priority": "P0",
      "owner": "misto",
      "execution_domain": "postgres-core",
      "strategic_profile": {
        "operational_impact": 5,
        "risk": 5,
        "effort": 3
      },
      "state": "CONCLUIDA",
      "operational_required": true,
      "approved_for_autopilot": false,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Migração 0009_watchlists_outbox com paridade 1:1 em models.py",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Adapter SQLAlchemy, worker SKIP LOCKED, 8 rotas PEP e allowlists 0006..0009",
          "weight": 2,
          "done": true
        },
        {
          "id": "I3",
          "description": "Alinhamento final de migrate-db para 0009 após staging aprovado",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes unitários offline, bash -n (12/12) e AST 4/4 em verify_watchlists_pg16.sh",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "CI verify-postgres-ephemeral verde em PostgreSQL 16 (upgrade/downgrade/concorrência)",
          "weight": 2,
          "done": true
        },
        {
          "id": "V3",
          "description": "Staging validado com smoke tests e persistência após reinício",
          "weight": 2,
          "done": true
        }
      ],
      "completion_criterion": "verify-postgres-ephemeral verde em PG16 e smoke tests/rollback aprovados em staging.",
      "next_step": "VALIDADA_REAL / CONCLUIDA (CI #150 commit 67e1b17 SUCCESS em 2m 36s + staging manual #151 staging-watchlists-0009-acceptance SUCCESS em 56s). migrate-db alinhado para TARGET_REV=0009_watchlists_outbox (run_migrations=false por omissão)."
    },
    {
      "id": "TD-04",
      "title": "Armazenamento durável de documentos e multimédia",
      "priority": "P0",
      "owner": "misto",
      "execution_domain": "object-storage",
      "strategic_profile": {
        "operational_impact": 5,
        "risk": 5,
        "effort": 4
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Provisionamento de object storage privado (S3/MinIO/GCS) sem acesso público"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Contrato MediaBlobStore, read-back SHA-256 e bloqueio de URLs públicas",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Adapter durável S3/MinIO/GCS e reconciliação de órfãos",
          "weight": 3,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline do modo ephemeral fail-closed",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Persistência após redeploy e backup/restore conjunto com PG16",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Upload multimédia sobrevive a reinício/redeploy, valida checksum e é recuperável no restore com PostgreSQL.",
      "next_step": "Provisionar object storage privado e implementar o adapter correspondente."
    },
    {
      "id": "TD-05",
      "title": "Conectores e fontes externas reais / OSINT",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "connectors-osint",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 4,
        "effort": 4
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Autorização institucional, base legal, credenciais/SLAs e homologação de rede/egress OSINT"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Adapters OSINT/simulados, rate limiter, cache LRU e circuit breaker com OSINT_LIVE_ENABLED=false",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Adapters reais para fontes institucionais angolanas homologadas",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline/mocks de contratos, resiliência e bloqueio fail-closed",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Execução de scripts/verify_connectors_staging.sh e homologação assinada",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Pelo menos 1 conector real homologado em staging sem fallback silencioso para dados fictícios.",
      "next_step": "Aprovar base legal/credenciais/egress e executar verify_connectors_staging.sh em staging."
    },
    {
      "id": "TD-06",
      "title": "Provider de clearance e ciclo de vida de operadores",
      "priority": "P0",
      "owner": "misto",
      "execution_domain": "clearance-abac",
      "strategic_profile": {
        "operational_impact": 5,
        "risk": 5,
        "effort": 3
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Decisão institucional ADR-0001 e provisionamento real de credenciais/compartimentos"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "PEP (50 rotas protegidas / 59 totais), ABAC fail-closed e migrações 0004/0008",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Fluxo real de emissão, renovação, suspensão e revogação de clearance",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes unitários ABAC/ADR-0001/gating offline",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "verify_adr0001_clearance_pg16.sh verde e bloqueio imediato após revogação",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "CLEARANCE_PROVIDER_ENABLED=true apenas após ADR-0001 aprovado, PG16 verde e revogação auditada.",
      "next_step": "Fechar decisão ADR-0001 e executar verify_adr0001_clearance_pg16.sh em PG16 real."
    },
    {
      "id": "TD-07",
      "title": "GEO, PostGIS e dados oficiais IGCA",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "geo-postgis",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 4
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [
        "TD-03"
      ],
      "human_blockers": [
        "Dataset oficial IGCA com SHA-256 validado, extensão PostGIS aprovada e licença de tiles"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Contratos G1/G2/G3, isolamento geo_ref/geo_ops e trava PROVISIONAL_DERIVED",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Re-encadeamento do rascunho 0009_geo_postgis_foundation.sql após head Alembic vigente",
          "weight": 2,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline G1/G2/G3 e bloqueio de fronteiras provisórias",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "CI verify-postgis-ephemeral verde e ingestão IGCA com checksum validado",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Migração re-encadeada validada em PostGIS real com dataset oficial IGCA e checksum verificado.",
      "next_step": "Obter dataset oficial IGCA com SHA-256 validado, extensão PostGIS aprovada e licença de tiles antes de promover o rascunho re-encadeado (coordenar ordem com 0010_search_fts_pg16.sql).",
      "local_work_slices": [
        {
          "id": "TD-07.L1",
          "title": "Rebase seguro do rascunho SQL Geo/PostGIS sobre 0009_watchlists_outbox sem activar GEO_JURISDICTION_ENABLED",
          "execution_domain": "geo-sql-rebase",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 4,
          "effort": 2,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Rascunho SQL Geo re-encadeado sem colisão com 0009_watchlists_outbox, preservando flags GEO_* fail-closed e testes offline verdes.",
          "next_step": "Concluída localmente (revision 0010_geo_postgis_foundation sobre 0009_watchlists_outbox, BEGIN/COMMIT, CHECK origin SYNTHETIC_DEMO, rollback manual documentado e testes de guarda em Python/TS). Promoção Alembic aguarda bloqueio humano IGCA/PostGIS/licença."
        }
      ]
    },
    {
      "id": "TD-08",
      "title": "Resolução de entidades e correlação inteligente",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "analytics-entity",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 3,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Fornecimento de golden dataset não-sensível para medir precisão/revocação"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Motor determinístico v1 (CORR-KEY-01, CORR-ENTITY-01, CORR-WINDOW-01) com penalizações",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Normalização determinística de aliases angolanos, fuzzy matching (JW+trigram) e fusão reversível (backend/app/entity_resolution/domain.py, server/entityResolution.ts)",
          "weight": 2,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Paridade analítica offline validada (Python e TS, incluindo test_entity_resolution.py e entity-resolution.test.ts)",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Precisão/revocação/F1 medidas em golden dataset realista",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Taxas de falsos positivos/negativos medidas em benchmark reproduzível com reversão auditada.",
      "next_step": "Aguardar golden dataset não-sensível humano para medir precisão/revocação/F1.",
      "local_work_slices": [
        {
          "id": "TD-08.L1",
          "title": "Normalização determinística de aliases angolanos e fuzzy matching reversível (sem ML)",
          "execution_domain": "analytics-entity",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 3,
          "effort": 3,
          "acceptance_criterion": "Módulo puro testado offline em Python e TS preservando reversibilidade e proveniência (test_entity_resolution.py, entity-resolution.test.ts).",
          "next_step": "Concluída localmente."
        }
      ]
    },
    {
      "id": "TD-09",
      "title": "Grafo de entidades e análise de relações",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "dossier-graph",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-03",
        "TD-06"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Persistência relacional de nós, arestas, artefactos e cronologia (0006)",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Consultas multi-hop (CTEs recursivas), caminhos mínimos e centralidade básica",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de dossiers e integridade de nós/arestas",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Testes de carga multi-hop em PG16 respeitando clearance por nó/aresta",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Consultas multi-hop em PG16 com p95 aceitável e filtragem estrita de clearance sem fuga de topologia.",
      "next_step": "Após TD-03 e TD-06, implementar CTEs recursivas e medir latência em PG16.",
      "local_work_slices": [
        {
          "id": "TD-09.L1",
          "title": "SINSE-UI-GRAPH-001: Explorador Visual de Grafo de Vínculos (client-side zero-custo) + CTEs recursivas PG16 respeitando RBAC",
          "execution_domain": "ui-graph-explorer",
          "status": "DONE",
          "operational_impact": 5,
          "risk": 4,
          "effort": 2,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Explorador visual client-side (GraphExplorerPanel.tsx + graphExplorer.ts, sem Neo4j) com filtros por tipo/relação/estado/tecto de classificação, caminho mínimo, vizinhança, centralidade de grau e inspecção lateral RBAC/tear-line + domínio puro (backend/app/graph/domain.py) e adapter CTE recursivo PG16 parametrizado/PEP (backend/app/graph/pg_cte_adapter.py, scripts/verify_graph_cte_pg16.sh) validados offline (test_graph_cte.py, graph-explorer.test.ts).",
          "next_step": "Concluída localmente. Pendente validação PG16 real e activação de clearance (TD-06) na tarefa mãe TD-09."
        }
      ]
    },
    {
      "id": "TD-10",
      "title": "Orquestração e processamento assíncrono (worker PG SKIP LOCKED)",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "async-worker",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 4,
        "effort": 3
      },
      "state": "VALIDADA_CI",
      "operational_required": true,
      "depends_on": [
        "TD-03"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Outbox transaccional SKIP LOCKED, leases, backoff e dead-letter ledger",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Contratos puros de métricas de fila (idade, taxa dead-letter, recuperação) em backend/app/watchlists/metrics.py (sem exporter externo)",
          "weight": 1,
          "done": true
        },
        {
          "id": "I3",
          "description": "Ligação operacional read-only das métricas de outbox e telemetria do worker (WatchlistWorkerRunner, SqlAlchemyWatchlistRepository.collect_outbox_metrics_snapshot e /api/system/status restrito a jobs:read)",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Lógica de domínio, lifecycle e métricas puras de fila validados offline",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Concorrência multi-worker e recuperação após crash em PG16 real",
          "weight": 2,
          "done": true
        },
        {
          "id": "V3",
          "description": "Smoke test em CI/staging do snapshot autenticado outboxMetrics/watchlistWorker em PG16 real",
          "weight": 1,
          "done": false
        }
      ],
      "completion_criterion": "verify_watchlists_pg16.sh verde com múltiplos workers concorrentes sem duplicação nem perda de auditoria e snapshot autenticado outboxMetrics validado em PG16 real.",
      "next_step": "Correr CI/staging após push para validar o snapshot autenticado outboxMetrics/watchlistWorker em PG16 real (V3) e encerrar TD-10.",
      "local_work_slices": [
        {
          "id": "TD-10.L1",
          "title": "Contratos puros de métricas de fila (idade, taxa dead-letter, tempo de recuperação)",
          "execution_domain": "async-worker-metrics",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 3,
          "effort": 2,
          "acceptance_criterion": "Snapshot determinístico e alertas de saturação testados offline sem Prometheus/PG16 (test_outbox_metrics.py).",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-10.L2",
          "title": "Ligação operacional read-only das métricas de outbox e telemetria do worker em /api/system/status (fail-closed, jobs:read)",
          "execution_domain": "async-worker-metrics",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 4,
          "effort": 2,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Telemetria rolante thread-safe no runner, leitura minimizada/truncamento honesto no repositório SQL e exposição restrita a sessão + jobs:read em /api/system/status validados offline (test_outbox_metrics.py).",
          "next_step": "Concluída localmente. Aguarda smoke test ao vivo em PG16 real (V3)."
        }
      ]
    },
    {
      "id": "TD-11",
      "title": "Pesquisa documental indexada (FTS PostgreSQL) e exploração",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "search-fts",
      "strategic_profile": {
        "operational_impact": 5,
        "risk": 4,
        "effort": 3
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Execução real e benchmark FTS (10k–100k docs) em PostgreSQL 16 com extensão pg_trgm (após TD-03)"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Endpoint /api/search com RBAC, auditoria fail-closed e proveniência",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Domínio puro FTS PT/cursor/excerto seguro (backend/app/search/domain.py), porta/adapter de referência (backend/app/search/ports.py, reference_adapter.py) e rascunho SQL (schemas/migrations_draft/0010_search_fts_pg16.sql)",
          "weight": 2,
          "done": true
        },
        {
          "id": "I3",
          "description": "Adapter SQLAlchemy ligado a /api/search e promoção controlada do rascunho SQL sobre o head Alembic vigente",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de desacoplamento e proveniência documental",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Testes unitários offline do domínio FTS, cursor keyset, porta e rascunho SQL (test_search_fts_domain.py)",
          "weight": 1,
          "done": true
        },
        {
          "id": "V3",
          "description": "Benchmark de latência em volume 10k–100k docs em PG16 respeitando tear-line",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Pesquisa FTS em PG16 com latência controlada em 10k–100k docs mantendo classificação e auditoria.",
      "next_step": "Aguardar PostgreSQL 16 com pg_trgm (após TD-03) para promover 0010_search_fts_pg16.sql, ligar adapter SQLAlchemy e executar benchmark 10k–100k docs.",
      "local_work_slices": [
        {
          "id": "TD-11.L1",
          "title": "Domínio puro FTS PT, cursor keyset, excertos seguros e rascunho SQL 0010",
          "execution_domain": "search-fts",
          "status": "DONE",
          "operational_impact": 5,
          "risk": 4,
          "effort": 3,
          "acceptance_criterion": "Domínio puro e draft SQL validados por test_search_fts_domain.py.",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-11.L2",
          "title": "Porta SearchIndexPort e ReferenceSearchAdapter fail-closed offline",
          "execution_domain": "search-fts",
          "status": "DONE",
          "depends_on_local": [
            "TD-11.L1"
          ],
          "operational_impact": 4,
          "risk": 3,
          "effort": 2,
          "acceptance_criterion": "Porta pura sem imports de infra e adapter excluindo SYNTHETIC/FAILED/DEMO testados offline.",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-11.E1",
          "title": "Adapter SQLAlchemy e benchmark FTS 10k–100k docs em PG16 real",
          "execution_domain": "search-fts-pg16",
          "status": "BLOCKED_EXTERNAL",
          "depends_on_local": [
            "TD-11.L2"
          ],
          "external_blocker": "Exige PostgreSQL 16 com pg_trgm e execução de TD-03.",
          "acceptance_criterion": "Latência p95 controlada em 10k–100k docs respeitando tear-line.",
          "next_step": "Executar após TD-03 em PG16."
        },
        {
          "id": "TD-11.L3",
          "title": "Adapter SQLAlchemy FTS PG16 + pg_trgm, /api/search paginado por cursor e verify_search_fts_pg16.sh",
          "execution_domain": "search-fts-adapter",
          "status": "DONE",
          "depends_on_local": [
            "TD-11.L2"
          ],
          "operational_impact": 5,
          "risk": 4,
          "effort": 2,
          "approved_for_autopilot": true,
          "acceptance_criterion": "SqlAlchemySearchAdapter parametrizado/fail-honest em backend/app/search/infrastructure/adapters/sqlalchemy_adapter.py, flag SEARCH_FTS_PG_ENABLED=false em .env.example, /api/search com limit/cursor e scripts/verify_search_fts_pg16.sh validados offline (test_search_fts_adapter.py).",
          "next_step": "Concluída localmente; aguardar execução de scripts/verify_search_fts_pg16.sh e benchmark 10k–100k docs em PG16 real (TD-11.E1)."
        }
      ]
    },
    {
      "id": "TD-12",
      "title": "Briefings PDF, dossiers e divulgação controlada",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "dossiers-disclosure",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 5,
        "effort": 3
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [
        "TD-03",
        "TD-04",
        "TD-06"
      ],
      "human_blockers": [
        "Activação controlada de DOSSIERS_STORAGE_ENABLED=true e homologação jurídica"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Projecção tear-line recursiva, high-water mark e exportação PDF fail-closed",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Marcação visual multi-página completa validada contra storage e anexos reais",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de tear-line, PDF e bloqueio de override do cliente",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Exportação PDF em staging com clearance real e auditoria persistida",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "GET /api/dossiers/{id}/briefing.pdf em staging gera PDF íntegro sem vazamento acima do clearance.",
      "next_step": "Aguardar TD-03, TD-04, TD-06 e autorização para activar DOSSIERS_STORAGE_ENABLED em staging."
    },
    {
      "id": "TD-13",
      "title": "Modelo semântico comum (Ontology Layer)",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "ontology-schema",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 3,
        "effort": 2
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [],
      "human_blockers": [
        "Validação transversal multi-módulo em staging/PG16 (pesquisa, dossiers, grafo, GEO e alertas; depende de TD-03/TD-06/TD-07)"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Contratos parciais core.v1.json (4 entityType) e geo.v1.json",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Esquema schemas/contracts/ontology.v1.json, validador puro backend/app/ontology/domain.py e projecção MetadataRecord",
          "weight": 2,
          "done": true
        },
        {
          "id": "I3",
          "description": "Integração em runtime entre pesquisa, dossiers, grafo, GEO e alertas",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Paridade de contratos core.v1 offline",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Testes offline ontology.v1/high-water-mark/divulgação em Python e TS (test_ontology_contract.py, ontology-contract.test.ts)",
          "weight": 1,
          "done": true
        },
        {
          "id": "V3",
          "description": "Consulta consistente em pesquisa, dossiers, grafo, GEO e alertas em staging/PG16",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Entidade definida uma vez consultável em todos os módulos preservando origem e classificação.",
      "next_step": "Integrar project_metadata_record_to_ontology nos adapters operacionais após PG16/clearance/GEO reais (TD-03, TD-06, TD-07).",
      "local_work_slices": [
        {
          "id": "TD-13.L1",
          "title": "Contrato ontology.v1.json e validador/projecção Python puros",
          "execution_domain": "ontology-schema",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 3,
          "effort": 2,
          "acceptance_criterion": "Paridade com core.v1.json e regras high-water-mark aprovadas em test_ontology_contract.py.",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-13.L2",
          "title": "Paridade cross-runtime TypeScript/Node (tests/ontology-contract.test.ts)",
          "execution_domain": "ontology-schema",
          "status": "DONE",
          "depends_on_local": [
            "TD-13.L1"
          ],
          "operational_impact": 3,
          "risk": 3,
          "effort": 1,
          "acceptance_criterion": "npm test valida ontology.v1.json contra core.v1.json sem PII.",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-13.E1",
          "title": "Integração transversal em runtime multi-módulo em staging/PG16",
          "execution_domain": "ontology-runtime",
          "status": "BLOCKED_EXTERNAL",
          "depends_on_local": [
            "TD-13.L2"
          ],
          "external_blocker": "Exige PG16, clearance e GEO reais (TD-03, TD-06, TD-07).",
          "acceptance_criterion": "Entidade consultável com proveniência/classificação preservadas nos 5 módulos.",
          "next_step": "Executar após TD-03, TD-06 e TD-07."
        }
      ]
    },
    {
      "id": "TD-14",
      "title": "Linhagem e qualidade de dados ponta a ponta",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "lineage",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 4,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-03"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Versionamento append-only (0003/0005/0007/0009), SHA-256 e flags de conflito",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Contrato puro da cadeia de linhagem e propagação de obsolescência (backend/app/lineage/domain.py); falta integração persistida em runtime",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de auditoria, proveniência e propagação de obsolescência (test_lineage_domain.py)",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "verify_append_only_role_pg16.sh verde em PG16 real",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Cada conclusão expõe cadeia de proveniência consultável, versões e limitações verificadas em PG16.",
      "next_step": "Integrar backend/app/lineage/domain.py e validar role append-only em PG16 após TD-03.",
      "local_work_slices": [
        {
          "id": "TD-14.L1",
          "title": "Contrato puro da cadeia de linhagem conclusão→fontes e detecção de obsolescência",
          "execution_domain": "lineage-contract",
          "status": "DONE",
          "operational_impact": 3,
          "risk": 4,
          "effort": 2,
          "acceptance_criterion": "Modelo puro testado offline detectando fontes revogadas/obsoletas em cadeias de evidência (test_lineage_domain.py).",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-14.L2",
          "title": "Painel de Linhagem de Dados / Proveniência na UI sobre backend/app/lineage/domain.py",
          "execution_domain": "ui-lineage",
          "status": "DONE",
          "operational_impact": 3,
          "risk": 3,
          "effort": 2,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Gaveta/painel de proveniência expondo cadeia conclusão→artefactos→fontes/versões/obsolescência na UI com testes offline.",
          "next_step": "Concluída localmente (src/services/lineageProvenance.ts com paridade SHA-256, LineageProvenancePanel.tsx integrado em DossiersWorkspacePanel.tsx e tests/lineage-provenance.test.ts). Integração persistida em runtime e verify_append_only_role_pg16.sh permanecem pendentes em TD-14."
        }
      ]
    },
    {
      "id": "TD-15",
      "title": "Motor geral de workflows e acções controladas",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "workflow",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 4
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-03"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Fluxos específicos de triagem (0006) e transições de alertas (0009)",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Orquestração geral com regras, tarefas e aprovações humanas configuráveis",
          "weight": 3,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de triagem e transições de alerta",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Retoma após falha e auditoria por transição em PG16 real",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Fluxo configurável percorre etapas, retoma após falha e exige aprovação auditada em acções críticas.",
      "next_step": "Consolidar contratos de transição após prova de TD-03 em PG16."
    },
    {
      "id": "TD-16",
      "title": "Plataforma de modelos analíticos e IA governada",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "ml-governance",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 4,
        "effort": 5
      },
      "state": "BLOQUEADA_HUMANO",
      "operational_required": true,
      "depends_on": [
        "TD-08",
        "TD-14"
      ],
      "human_blockers": [
        "Aprovação institucional de governança de modelos ML/IA e hardware"
      ],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Stack ML/IA, model registry e monitorização de drift (ausentes)",
          "weight": 1,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Avaliação reproduzível de modelos sem promover hipótese a facto",
          "weight": 1,
          "done": false
        }
      ],
      "completion_criterion": "Modelos versionados com métricas reproduzíveis, rastreabilidade entrada→saída e rollback controlado.",
      "next_step": "Aguardar benchmark TD-08, linhagem TD-14 e aprovação institucional."
    },
    {
      "id": "TD-17",
      "title": "Ambiente analítico integrado multi-domínio",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "ui-workspace",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 2,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-11",
        "TD-13"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Shell de 4 zonas e MobileShell com painéis operacionais independentes",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Cruzamento unificado pesquisa→fontes→relações→cronologia sem perda de contexto",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Percurso integrado offline (test_integrated_journey_e2e.py)",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Filtros combinados e agregações validados em staging com operadores",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Caso percorre pesquisa, fontes, relações e cronologia com contexto preservado e RBAC aplicado.",
      "next_step": "Concluir evolução TD-11 e modelo comum TD-13 antes de unificar painéis.",
      "local_work_slices": [
        {
          "id": "TD-17.L1",
          "title": "SINSE-UI-TIMEMAP-001: Timeline Sincronizada com o Mapa (mantendo selo PROVISIONAL_DERIVED)",
          "execution_domain": "ui-timemap",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 2,
          "effort": 3,
          "approved_for_autopilot": true,
          "acceptance_criterion": "Barra temporal sincronizando eventos temporais e painel geográfico sem alterar selo PROVISIONAL_DERIVED nem activar fontes externas.",
          "next_step": "Concluída localmente (`src/geo/timeline.ts`, `src/components/GeoTimelineBar.tsx`, `src/components/GeoSituationalPanel.tsx`, `tests/geo-timeline.test.ts`). `TD-17` permanece `IMPLEMENTADA` até `TD-11`, `TD-13` e validação multi-domínio."
        }
      ]
    },
    {
      "id": "TD-18",
      "title": "Actualização contínua e medição de latência de fluxos",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "streaming-latency",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-03",
        "TD-05"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Polling incremental com cursor, outbox e cache LRU em memória",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Reconciliação de eventos fora de ordem/repetidos e medição de atraso",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de Watchlists e OSINT",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Latência alteração→disponibilidade medida em staging com fonte real",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Atraso de ingestão medido e recuperação comprovada após interrupções de rede/worker.",
      "next_step": "Aguardar TD-03 e primeira fonte homologada em TD-05."
    },
    {
      "id": "TD-19",
      "title": "Colaboração e contexto partilhado entre perfis",
      "priority": "P2",
      "owner": "misto",
      "execution_domain": "collaboration",
      "strategic_profile": {
        "operational_impact": 3,
        "risk": 3,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-06"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Compartimentos RBAC/ABAC e notas em alertas/atestações",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Handoff governado de contexto e histórico colaborativo entre perfis",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de compartimentos e consola administrativa",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Validação multi-perfil real com clearance activo (TD-06)",
          "weight": 2,
          "done": false
        }
      ],
      "completion_criterion": "Perfis distintos continuam o mesmo fluxo autorizado sem reconstruir contexto nem exceder nível.",
      "next_step": "Activar clearance real em TD-06 e testar handoff multi-perfil em staging."
    },
    {
      "id": "TD-20",
      "title": "Escalabilidade, observabilidade, code-splitting e operação",
      "priority": "P1",
      "owner": "misto",
      "execution_domain": "observability-perf",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 4,
        "effort": 3
      },
      "state": "IMPLEMENTADA",
      "operational_required": true,
      "depends_on": [
        "TD-03"
      ],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Health endpoint, scripts de homologação e baseline local de build/probes",
          "weight": 1,
          "done": true
        },
        {
          "id": "I2",
          "description": "Code-splitting Vite (manualChunks): entry caiu de 1,143.26 kB para 155.68 kB, zero chunks >500 kB",
          "weight": 1,
          "done": true
        },
        {
          "id": "I3",
          "description": "Instrumentação de métricas/SLO (Prometheus/OpenTelemetry ou equivalente)",
          "weight": 2,
          "done": false
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Testes offline de segurança e prontidão CI",
          "weight": 1,
          "done": true
        },
        {
          "id": "V2",
          "description": "Ensaio de carga p95 (k6/locust) e backup/restore RPO/RTO em ambiente real",
          "weight": 3,
          "done": false
        }
      ],
      "completion_criterion": "Latência p95 medida sob carga realista, bundle optimizado e backup/restore reproduzível validado.",
      "next_step": "Aguardar TD-03/TD-04/staging para instrumentação SLO, carga p95 (k6/locust) e restore RPO/RTO.",
      "local_work_slices": [
        {
          "id": "TD-20.L1",
          "title": "Code-splitting Vite (manualChunks) reduzindo chunks JS abaixo de 500 kB",
          "execution_domain": "frontend-build",
          "status": "DONE",
          "operational_impact": 4,
          "risk": 3,
          "effort": 2,
          "acceptance_criterion": "npm run build sem aviso >500 kB e sem chunks vazios; entry reduzido para 155.68 kB.",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-20.L2",
          "title": "Guarda automática de orçamento de bundle JS (<500 kB por chunk) em scripts/verify_offline.sh",
          "execution_domain": "frontend-build",
          "status": "DONE",
          "depends_on_local": [
            "TD-20.L1"
          ],
          "operational_impact": 3,
          "risk": 3,
          "effort": 1,
          "acceptance_criterion": "verify_offline.sh falha se qualquer dist/assets/*.js exceder 500 kB (passo [10/10]).",
          "next_step": "Concluída localmente."
        },
        {
          "id": "TD-20.E1",
          "title": "Ensaio de carga p95 (k6/locust) e backup/restore RPO/RTO em ambiente real",
          "execution_domain": "staging-load",
          "status": "BLOCKED_EXTERNAL",
          "external_blocker": "Exige k6/locust, staging PG16 e object storage (TD-03, TD-04).",
          "acceptance_criterion": "p95/RPO/RTO medidos e arquivados em ambiente real.",
          "next_step": "Executar após TD-03 e TD-04."
        }
      ]
    },
    {
      "id": "SINSE-NER-001",
      "title": "Extracção NER determinística PT-AO local sem LLM paga (regras/lexicon com proveniência)",
      "priority": "P2",
      "owner": "agente",
      "execution_domain": "analytics-ner-local",
      "strategic_profile": {
        "operational_impact": 4,
        "risk": 2,
        "effort": 3
      },
      "state": "CONCLUIDA",
      "operational_required": false,
      "approved_for_autopilot": true,
      "depends_on": [],
      "human_blockers": [],
      "implementation_criteria": [
        {
          "id": "I1",
          "description": "Módulo puro de extracção determinística PT-AO (pessoas, organizações, locais, datas e identificadores) com proveniência e high-water-mark",
          "weight": 2,
          "done": true
        },
        {
          "id": "I2",
          "description": "Testes unitários offline validando extracção, reversibilidade e ausência de LLM/PII externa",
          "weight": 1,
          "done": true
        }
      ],
      "validation_criteria": [
        {
          "id": "V1",
          "description": "Suite offline verde sem dependências externas pagas",
          "weight": 1,
          "done": true
        }
      ],
      "completion_criterion": "Extractor NER local determinístico PT-AO com proveniência e testes offline verdes.",
      "next_step": "Concluída (`backend/app/ner/domain.py`, `backend/app/ner/__init__.py`, `backend/tests/test_ner_domain.py`, `verify_offline.sh` `exit 0`)."
    }
  ],
  "candidate_gaps": [
    {
      "id": "GAP-PERF-001",
      "title": "Reduzir bundle JS principal de 1,143.26 kB com code-splitting no Vite",
      "priority": "P1",
      "source": "npm run build",
      "duplicate_of": "TD-20"
    },
    {
      "id": "GAP-DOC-001",
      "title": "Corrigir referência obsoleta a versions_candidate em README.md",
      "priority": "P2",
      "source": "inspecção 2026-12-29",
      "related_to": "SINSE-DOC-001"
    },
    {
      "id": "GAP-BACKUP-001",
      "title": "Simulacro coordenado de backup e restore PostgreSQL 0001..0009 com object storage durável (RPO/RTO)",
      "priority": "P0",
      "source": "docs/TECHNOLOGY_DEBT_REGISTER.md Secção 5",
      "related_to": "TD-04"
    }
  ]
}
```
<!-- EXECUTION_MANIFEST_END -->
