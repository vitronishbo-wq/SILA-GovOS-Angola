# SINSE 2.0 — Índice Operacional de Execução

<!-- GENERATED FILE — DO NOT EDIT MANUALLY -->
<!-- SOURCE: docs/TECHNOLOGY_DEBT_REGISTER.md | SCHEMA: 1.2.0 | DATE: 2026-12-31 -->

> **Ficheiro gerado automaticamente** por `python3 scripts/build_execution_index.py` a partir da fonte oficial `docs/TECHNOLOGY_DEBT_REGISTER.md`.
> **Regra:** Nunca editar este índice manualmente. Actualizar critérios, estados ou dependências no manifesto JSON da fonte oficial e regenerar.
> **Protocolo de sessão:** Ver `docs/AGENT_EXECUTION_PROTOCOL.md`.

---

## Resumo de Estado

- **Total de tarefas:** 28
- **Tarefas elegíveis integrais (prontas de ponta a ponta):** 5
- **Fatias locais acionáveis (`local_work_slices` OPEN sem bloqueio local):** 5 (total declaradas: 18, concluídas: 10)
- **Tarefas bloqueadas operacionalmente (não podem ir a `CONCLUIDA`/`VALIDADA_REAL`):** 15 *(inclui `BLOQUEADA_HUMANO` + tarefas `IMPLEMENTADA`/`VALIDADA_LOCALMENTE` com dependências/validações externas pendentes)*
- **Reabertas por regressão (`REABERTA`):** 0
- **Concluídas (`CONCLUIDA`):** 8
- **Validadas em ambiente real (`VALIDADA_REAL`):** 0

| Estado | Contagem |
| :--- | :---: |
| `PLANEADA` | 1 |
| `EM_EXECUCAO` | 0 |
| `BLOQUEADA_HUMANO` | 10 |
| `IMPLEMENTADA` | 8 |
| `VALIDADA_LOCALMENTE` | 0 |
| `VALIDADA_CI` | 1 |
| `VALIDADA_REAL` | 0 |
| `CONCLUIDA` | 8 |
| `REABERTA` | 0 |

---

## Selecção Estratégica Automática (Elegibilidade ≠ Prioridade Estratégica)

> **Nota operacional:** A selecção automática abaixo aplica-se apenas quando um agente está activo em sessão. **Não** existe daemon nem agendamento persistente em segundo plano neste repositório.
> **Separação fase vs tarefa inteira:** Uma tarefa bloqueada operacionalmente (ex.: à espera de PG16) **continua bloqueada** para `CONCLUIDA`/`VALIDADA_REAL`, mas as suas `local_work_slices` independentes permanecem acionáveis pelo selector.
> **Fórmula determinística (máx. 100 pts):** `impacto operacional (30)` + `risco (20)` + `desbloqueios DAG transitivos, saturação 6 (25)` + `ROI de esforço (15)` + `paralelismo seguro sem conflito de domínio (10)`.

- **Fila Piloto Automático (`approved_for_autopilot: true`):** `TD-09.L1` (`local_slice`, score **`68.00`**) — SINSE-UI-GRAPH-001: Explorador Visual de Grafo de Vínculos (client-side zero-custo) + CTEs recursivas PG16 respeitando RBAC
- **Próximo item seleccionado:** `TD-09.L1` (`local_slice`, `P2`, score **`68.00`**) — SINSE-UI-GRAPH-001: Explorador Visual de Grafo de Vínculos (client-side zero-custo) + CTEs recursivas PG16 respeitando RBAC
- **Próximo passo:** Próxima tarefa da fila Piloto Automático v2 (executar ao receber Avança).

| Ordem | ID | Tipo | Tarefa Mãe | Prio | Domínio | Score | Estado |
| :---: | :--- | :---: | :--- | :---: | :--- | :---: | :--- |
| 1 | `TD-09.L1` | `local_slice` | `TD-09` | `P2` | `ui-graph-explorer` | **68.00** | `SLICE_OPEN` |
| 2 | `TD-10` | `task` | `TD-10` | `P1` | `async-worker` | **63.17** | `VALIDADA_CI` |
| 3 | `TD-07.L1` | `local_slice` | `TD-07` | `P2` | `geo-sql-rebase` | **62.00** | `SLICE_OPEN` |
| 4 | `TD-20` | `task` | `TD-20` | `P1` | `observability-perf` | **59.00** | `IMPLEMENTADA` |
| 5 | `TD-14` | `task` | `TD-14` | `P2` | `lineage` | **57.17** | `IMPLEMENTADA` |
| 6 | `TD-14.L2` | `local_slice` | `TD-14` | `P2` | `ui-lineage` | **56.17** | `SLICE_OPEN` |
| 7 | `TD-01.L1` | `local_slice` | `TD-01` | `P1` | `media-ocr-local` | **55.00** | `SLICE_OPEN` |
| 8 | `SINSE-NER-001` | `task` | `SINSE-NER-001` | `P2` | `analytics-ner-local` | **51.00** | `PLANEADA` |
| 9 | `TD-17.L1` | `local_slice` | `TD-17` | `P2` | `ui-timemap` | **51.00** | `SLICE_OPEN` |
| 10 | `TD-15` | `task` | `TD-15` | `P2` | `workflow` | **46.00** | `IMPLEMENTADA` |

---

## Fatias Locais Independentes (`local_work_slices`)

| Slice ID | Tarefa | Domínio | Estado | Acionável? | Score | Critério de Aceitação / Bloqueio |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `TD-09.L1` | `TD-09` | `ui-graph-explorer` | `OPEN` | SIM | `68.00` | Explorador visual interactivo client-side (sem Neo4j) com filtros por tipo/classificação, caminho mínimo e inspecção lateral respeitando RBAC/tear-line + consultas CTE recursivas preparadas e testadas offline. |
| `TD-07.L1` | `TD-07` | `geo-sql-rebase` | `OPEN` | SIM | `62.00` | Rascunho SQL Geo re-encadeado sem colisão com 0009_watchlists_outbox, preservando flags GEO_* fail-closed e testes offline verdes. |
| `TD-14.L2` | `TD-14` | `ui-lineage` | `OPEN` | SIM | `56.17` | Gaveta/painel de proveniência expondo cadeia conclusão→artefactos→fontes/versões/obsolescência na UI com testes offline. |
| `TD-01.L1` | `TD-01` | `media-ocr-local` | `OPEN` | SIM | `55.00` | Adapter Tesseract implementando porta OcrEngine com resposta fail-honest NOT_CONFIGURED quando binário ausente e testes offline. |
| `TD-17.L1` | `TD-17` | `ui-timemap` | `OPEN` | SIM | `51.00` | Barra temporal sincronizando eventos temporais e painel geográfico sem alterar selo PROVISIONAL_DERIVED nem activar fontes externas. |
| `TD-11.L3` | `TD-11` | `search-fts-adapter` | `DONE` | NÃO | `70.50` | SqlAlchemySearchAdapter parametrizado/fail-honest em backend/app/search/infrastructure/adapters/sqlalchemy_adapter.py, flag SEARCH_FTS_PG_ENABLED=false em .env.example, /api/search com limit/cursor e scripts/verify_search_fts_pg16.sh validados offline (test_search_fts_adapter.py). |
| `TD-11.E1` | `TD-11` | `search-fts-pg16` | `BLOCKED_EXTERNAL` | NÃO | `67.50` | Exige PostgreSQL 16 com pg_trgm e execução de TD-03. |
| `TD-11.L1` | `TD-11` | `search-fts` | `DONE` | NÃO | `67.50` | Domínio puro e draft SQL validados por test_search_fts_domain.py. |
| `TD-11.L2` | `TD-11` | `search-fts` | `DONE` | NÃO | `60.50` | Porta pura sem imports de infra e adapter excluindo SYNTHETIC/FAILED/DEMO testados offline. |
| `TD-10.L1` | `TD-10` | `async-worker-metrics` | `DONE` | NÃO | `52.17` | Snapshot determinístico e alertas de saturação testados offline sem Prometheus/PG16 (test_outbox_metrics.py). |
| `TD-13.E1` | `TD-13` | `ontology-runtime` | `BLOCKED_EXTERNAL` | NÃO | `52.17` | Exige PG16, clearance e GEO reais (TD-03, TD-06, TD-07). |
| `TD-13.L1` | `TD-13` | `ontology-schema` | `DONE` | NÃO | `52.17` | Paridade com core.v1.json e regras high-water-mark aprovadas em test_ontology_contract.py. |
| `TD-14.L1` | `TD-14` | `lineage-contract` | `DONE` | NÃO | `50.17` | Modelo puro testado offline detectando fontes revogadas/obsoletas em cadeias de evidência (test_lineage_domain.py). |
| `TD-08.L1` | `TD-08` | `analytics-entity` | `DONE` | NÃO | `49.17` | Módulo puro testado offline em Python e TS preservando reversibilidade e proveniência (test_entity_resolution.py, entity-resolution.test.ts). |
| `TD-13.L2` | `TD-13` | `ontology-schema` | `DONE` | NÃO | `49.17` | npm test valida ontology.v1.json contra core.v1.json sem PII. |
| `TD-20.E1` | `TD-20` | `staging-load` | `BLOCKED_EXTERNAL` | NÃO | `49.00` | Exige k6/locust, staging PG16 e object storage (TD-03, TD-04). |
| `TD-20.L1` | `TD-20` | `frontend-build` | `DONE` | NÃO | `48.00` | npm run build sem aviso >500 kB e sem chunks vazios; entry reduzido para 155.68 kB. |
| `TD-20.L2` | `TD-20` | `frontend-build` | `DONE` | NÃO | `45.00` | verify_offline.sh falha se qualquer dist/assets/*.js exceder 500 kB (passo [10/10]). |

---

## Próximas Tarefas Elegíveis (Ordem Estratégica)

### TD-10 — Orquestração e processamento assíncrono (worker PG SKIP LOCKED)
- **Prioridade:** `P1` | **Score Estratégico:** `63.17` | **Domínio:** `async-worker` | **Responsável:** `misto` | **Estado:** `VALIDADA_CI`
- **Indicadores:** Implementação `100%` · Validação `100%` · Prontidão `PARCIAL`
- **Desbloqueios DAG:** 1 directos / 1 transitivos
- **Dependências:** `TD-03`
- **Critério de conclusão:** verify_watchlists_pg16.sh verde com múltiplos workers concorrentes sem duplicação nem perda de auditoria.
- **Próximo passo:** Evidência CI PG16 registada (SINSE CI/CD #146, ca6d103, main, SUCCESS em 2m 02s). Aguardar fecho de TD-03 em staging e ligação operacional das métricas de outbox.

### TD-20 — Escalabilidade, observabilidade, code-splitting e operação
- **Prioridade:** `P1` | **Score Estratégico:** `59.00` | **Domínio:** `observability-perf` | **Responsável:** `misto` | **Estado:** `IMPLEMENTADA`
- **Indicadores:** Implementação `50%` · Validação `25%` · Prontidão `PARCIAL`
- **Desbloqueios DAG:** 0 directos / 0 transitivos
- **Dependências:** `TD-03`
- **Critério de conclusão:** Latência p95 medida sob carga realista, bundle optimizado e backup/restore reproduzível validado.
- **Próximo passo:** Aguardar TD-03/TD-04/staging para instrumentação SLO, carga p95 (k6/locust) e restore RPO/RTO.

### TD-14 — Linhagem e qualidade de dados ponta a ponta
- **Prioridade:** `P2` | **Score Estratégico:** `57.17` | **Domínio:** `lineage` | **Responsável:** `misto` | **Estado:** `IMPLEMENTADA`
- **Indicadores:** Implementação `50%` · Validação `33%` · Prontidão `PARCIAL`
- **Desbloqueios DAG:** 1 directos / 1 transitivos
- **Dependências:** `TD-03`
- **Critério de conclusão:** Cada conclusão expõe cadeia de proveniência consultável, versões e limitações verificadas em PG16.
- **Próximo passo:** Integrar backend/app/lineage/domain.py e validar role append-only em PG16 após TD-03.

### SINSE-NER-001 — Extracção NER determinística PT-AO local sem LLM paga (regras/lexicon com proveniência)
- **Prioridade:** `P2` | **Score Estratégico:** `51.00` | **Domínio:** `analytics-ner-local` | **Responsável:** `agente` | **Estado:** `PLANEADA`
- **Indicadores:** Implementação `0%` · Validação `0%` · Prontidão `PARCIAL`
- **Desbloqueios DAG:** 0 directos / 0 transitivos
- **Dependências:** nenhuma
- **Critério de conclusão:** Extractor NER local determinístico PT-AO com proveniência e testes offline verdes.
- **Próximo passo:** Executar em conjunto com TD-01.L1 (aprovada para Piloto Automático v2).

### TD-15 — Motor geral de workflows e acções controladas
- **Prioridade:** `P2` | **Score Estratégico:** `46.00` | **Domínio:** `workflow` | **Responsável:** `agente` | **Estado:** `IMPLEMENTADA`
- **Indicadores:** Implementação `25%` · Validação `33%` · Prontidão `PARCIAL`
- **Desbloqueios DAG:** 0 directos / 0 transitivos
- **Dependências:** `TD-03`
- **Critério de conclusão:** Fluxo configurável percorre etapas, retoma após falha e exige aprovação auditada em acções críticas.
- **Próximo passo:** Consolidar contratos de transição após prova de TD-03 em PG16.

---

## Trabalho Paralelo Independente

Estas tarefas elegíveis não possuem dependências entre si nem partilham `execution_domain` — podem avançar em paralelo:

- `TD-10` (`P1`, domínio `async-worker`, score `63.17`) — Orquestração e processamento assíncrono (worker PG SKIP LOCKED)
- `TD-20` (`P1`, domínio `observability-perf`, score `59.00`) — Escalabilidade, observabilidade, code-splitting e operação
- `TD-14` (`P2`, domínio `lineage`, score `57.17`) — Linhagem e qualidade de dados ponta a ponta
- `SINSE-NER-001` (`P2`, domínio `analytics-ner-local`, score `51.00`) — Extracção NER determinística PT-AO local sem LLM paga (regras/lexicon com proveniência)
- `TD-15` (`P2`, domínio `workflow`, score `46.00`) — Motor geral de workflows e acções controladas

---

## Regressões e Tarefas Reabertas (`REABERTA`)

- Nenhuma tarefa em estado `REABERTA`.

---

## Tarefas Bloqueadas (Dependência, Humano ou Regressão)

| ID | Prioridade | Dono | Estado | Impl. | Val. | Prontidão | Causa do Bloqueio | Próximo Passo |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- | :--- |
| `TD-04` | `P0` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Bloqueio humano: Provisionamento de object storage privado (S3/MinIO/GCS) sem acesso público | Provisionar object storage privado e implementar o adapter correspondente. |
| `TD-06` | `P0` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Decisão institucional ADR-0001 e provisionamento real de credenciais/compartimentos | Fechar decisão ADR-0001 e executar verify_adr0001_clearance_pg16.sh em PG16 real. |
| `TD-01` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-04, TD-11 · Bloqueio humano: Selecção/infra de motor OCR isolado e corpus de avaliação PT-AO | Aguardar decisão de motor OCR isolado e conclusão de TD-04 e TD-11. |
| `TD-02` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-04, TD-10, TD-11 · Bloqueio humano: Selecção/infra de motor STT isolado (CPU/GPU) e política de retenção | Aguardar escolha de motor STT/hardware e fecho de TD-04, TD-10 e TD-11. |
| `TD-05` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Autorização institucional, base legal, credenciais/SLAs e homologação de rede/egress OSINT | Aprovar base legal/credenciais/egress e executar verify_connectors_staging.sh em staging. |
| `TD-11` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | Bloqueio humano: Execução real e benchmark FTS (10k–100k docs) em PostgreSQL 16 com extensão pg_trgm (após TD-03) | Aguardar PostgreSQL 16 com pg_trgm (após TD-03) para promover 0010_search_fts_pg16.sql, ligar adapter SQLAlchemy e executar benchmark 10k–100k docs. |
| `TD-12` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `67%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-04, TD-06 · Bloqueio humano: Activação controlada de DOSSIERS_STORAGE_ENABLED=true e homologação jurídica | Aguardar TD-03, TD-04, TD-06 e autorização para activar DOSSIERS_STORAGE_ENABLED em staging. |
| `TD-07` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Dataset oficial IGCA com SHA-256 validado, extensão PostGIS aprovada e licença de tiles | Obter dataset oficial IGCA/licença e re-encadear rascunho SQL sobre o head Alembic vigente. |
| `TD-08` | `P2` | `misto` | `IMPLEMENTADA` | `100%` | `25%` | `BLOQUEADA` | Bloqueio humano: Fornecimento de golden dataset não-sensível para medir precisão/revocação | Aguardar golden dataset não-sensível humano para medir precisão/revocação/F1. |
| `TD-09` | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-06 | Após TD-03 e TD-06, implementar CTEs recursivas e medir latência em PG16. |
| `TD-13` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | Bloqueio humano: Validação transversal multi-módulo em staging/PG16 (pesquisa, dossiers, grafo, GEO e alertas; depende de TD-03/TD-06/TD-07) | Integrar project_metadata_record_to_ontology nos adapters operacionais após PG16/clearance/GEO reais (TD-03, TD-06, TD-07). |
| `TD-16` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `0%` | `0%` | `BLOQUEADA` | Dependências não concluídas: TD-08, TD-14 · Bloqueio humano: Aprovação institucional de governança de modelos ML/IA e hardware | Aguardar benchmark TD-08, linhagem TD-14 e aprovação institucional. |
| `TD-17` | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-11, TD-13 | Concluir evolução TD-11 e modelo comum TD-13 antes de unificar painéis. |
| `TD-18` | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-05 | Aguardar TD-03 e primeira fonte homologada em TD-05. |
| `TD-19` | `P2` | `misto` | `IMPLEMENTADA` | `33%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-06 | Activar clearance real em TD-06 e testar handoff multi-perfil em staging. |

---

## Tabela Completa de Tópicos (Ordem por Prioridade e ID)

| ID | Alias | Título | Prio | Dono | Estado | Impl. | Val. | Prontidão | Dependências |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| `SINSE-ENV-001` | — | Restaurar defaults fail-closed em .env.example (desbloqueia verify_offline [4/9]) | `P0` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-GOV-001` | — | Sistema automatizado de índice de execução, protocolo, selecção estratégica e validação DAG | `P0` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `TD-03` | `SINSE-VAL-001` | Persistência PostgreSQL 16 e migração Watchlists 0009 | `P0` | `misto` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `TD-04` | — | Armazenamento durável de documentos e multimédia | `P0` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | — |
| `TD-06` | — | Provider de clearance e ciclo de vida de operadores | `P0` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | — |
| `SINSE-ENV-002` | — | Defaults fail-closed de WATCHLIST_WORKER_ENABLED e variáveis Watchlists em .env.example | `P1` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `TD-01` | — | OCR: reconhecimento de texto em imagens e PDFs digitalizados | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | `TD-04`, `TD-11` |
| `TD-02` | — | STT: transcrição de áudio e vídeo | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | `TD-04`, `TD-10`, `TD-11` |
| `TD-05` | — | Conectores e fontes externas reais / OSINT | `P1` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | — |
| `TD-10` | — | Orquestração e processamento assíncrono (worker PG SKIP LOCKED) | `P1` | `misto` | `VALIDADA_CI` | `100%` | `100%` | `PARCIAL` | `TD-03` |
| `TD-11` | — | Pesquisa documental indexada (FTS PostgreSQL) e exploração | `P1` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | — |
| `TD-12` | — | Briefings PDF, dossiers e divulgação controlada | `P1` | `misto` | `BLOQUEADA_HUMANO` | `67%` | `25%` | `BLOQUEADA` | `TD-03`, `TD-04`, `TD-06` |
| `TD-20` | — | Escalabilidade, observabilidade, code-splitting e operação | `P1` | `misto` | `IMPLEMENTADA` | `50%` | `25%` | `PARCIAL` | `TD-03` |
| `SINSE-CLEAN-001` | — | Rever rascunho schemas/migrations_draft/0004_abac_clearance.sql (preservado como referência activa) | `P2` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-CLEAN-002` | — | Substituir assert ... is not None por erros de domínio em adaptadores/repositórios de runtime | `P2` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-DOC-001` | — | Corrigir referência obsoleta a versions_candidate em README.md | `P2` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-DOC-002` | — | Alinhar métricas históricas na prosa de docs/TECHNOLOGY_DEBT_REGISTER.md com verify_offline.sh | `P2` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-NER-001` | — | Extracção NER determinística PT-AO local sem LLM paga (regras/lexicon com proveniência) | `P2` | `agente` | `PLANEADA` | `0%` | `0%` | `PARCIAL` | — |
| `TD-07` | — | GEO, PostGIS e dados oficiais IGCA | `P2` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | `TD-03` |
| `TD-08` | — | Resolução de entidades e correlação inteligente | `P2` | `misto` | `IMPLEMENTADA` | `100%` | `25%` | `BLOQUEADA` | — |
| `TD-09` | — | Grafo de entidades e análise de relações | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | `TD-03`, `TD-06` |
| `TD-13` | — | Modelo semântico comum (Ontology Layer) | `P2` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | — |
| `TD-14` | — | Linhagem e qualidade de dados ponta a ponta | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `PARCIAL` | `TD-03` |
| `TD-15` | — | Motor geral de workflows e acções controladas | `P2` | `agente` | `IMPLEMENTADA` | `25%` | `33%` | `PARCIAL` | `TD-03` |
| `TD-16` | — | Plataforma de modelos analíticos e IA governada | `P2` | `misto` | `BLOQUEADA_HUMANO` | `0%` | `0%` | `BLOQUEADA` | `TD-08`, `TD-14` |
| `TD-17` | — | Ambiente analítico integrado multi-domínio | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | `TD-11`, `TD-13` |
| `TD-18` | — | Actualização contínua e medição de latência de fluxos | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | `TD-03`, `TD-05` |
| `TD-19` | — | Colaboração e contexto partilhado entre perfis | `P2` | `misto` | `IMPLEMENTADA` | `33%` | `33%` | `BLOQUEADA` | `TD-06` |

---

## Lacunas Candidatas e Deduplicação

| ID | Prioridade | Classificação | Correspondência | Origem | Título e Justificação |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `GAP-BACKUP-001` | `P0` | `UNIQUE` | — | `docs/TECHNOLOGY_DEBT_REGISTER.md Secção 5` | Simulacro coordenado de backup e restore PostgreSQL 0001..0009 com object storage durável (RPO/RTO) — Sem duplicata detectada no registo oficial (elegível para promoção futura). |
| `GAP-PERF-001` | `P1` | `DUPLICATE` | `TD-20` | `npm run build` | Reduzir bundle JS principal de 1,143.26 kB com code-splitting no Vite — Marcada explicitamente como coberta por `TD-20`. |
| `GAP-DOC-001` | `P2` | `DUPLICATE` | `SINSE-DOC-001` | `inspecção 2026-12-29` | Corrigir referência obsoleta a versions_candidate em README.md — Sobreposição lexical (1.00) com `SINSE-DOC-001` — rever antes de promover. |

---

## Ordem Topológica (DAG Acíclico Verificado)

```text
SINSE-CLEAN-001 -> SINSE-CLEAN-002 -> SINSE-DOC-001 -> SINSE-DOC-002 -> SINSE-ENV-001 -> SINSE-ENV-002 -> SINSE-GOV-001 -> SINSE-NER-001 -> TD-03 -> TD-04 -> TD-05 -> TD-06 -> TD-07 -> TD-08 -> TD-09 -> TD-10 -> TD-11 -> TD-01 -> TD-02 -> TD-12 -> TD-13 -> TD-14 -> TD-15 -> TD-16 -> TD-17 -> TD-18 -> TD-19 -> TD-20
```
