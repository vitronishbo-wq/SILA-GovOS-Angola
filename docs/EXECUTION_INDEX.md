# SINSE 2.0 — Índice Operacional de Execução

<!-- GENERATED FILE — DO NOT EDIT MANUALLY -->
<!-- SOURCE: docs/TECHNOLOGY_DEBT_REGISTER.md | SCHEMA: 1.1.0 | DATE: 2026-12-29 -->

> **Ficheiro gerado automaticamente** por `python3 scripts/build_execution_index.py` a partir da fonte oficial `docs/TECHNOLOGY_DEBT_REGISTER.md`.
> **Regra:** Nunca editar este índice manualmente. Actualizar critérios, estados ou dependências no manifesto JSON da fonte oficial e regenerar.
> **Protocolo de sessão:** Ver `docs/AGENT_EXECUTION_PROTOCOL.md`.

---

## Resumo de Estado

- **Total de tarefas:** 23
- **Elegíveis agora (dependências satisfeitas):** 0
- **Bloqueadas (dependência, humano ou regressão):** 21
- **Reabertas por regressão (`REABERTA`):** 0
- **Concluídas (`CONCLUIDA`):** 2
- **Validadas em ambiente real (`VALIDADA_REAL`):** 0

| Estado | Contagem |
| :--- | :---: |
| `PLANEADA` | 0 |
| `EM_EXECUCAO` | 0 |
| `BLOQUEADA_HUMANO` | 11 |
| `IMPLEMENTADA` | 9 |
| `VALIDADA_LOCALMENTE` | 1 |
| `VALIDADA_CI` | 0 |
| `VALIDADA_REAL` | 0 |
| `CONCLUIDA` | 2 |
| `REABERTA` | 0 |

---

## Selecção Estratégica Automática (Elegibilidade ≠ Prioridade Estratégica)

> **Nota operacional:** A selecção automática abaixo aplica-se apenas quando um agente está activo em sessão. **Não** existe daemon nem agendamento persistente em segundo plano neste repositório.
> **Fórmula determinística (máx. 100 pts):** `impacto operacional (30)` + `risco (20)` + `desbloqueios DAG transitivos, saturação 6 (25)` + `ROI de esforço (15)` + `paralelismo seguro sem conflito de domínio (10)`. Tarefas bloqueadas **nunca** entram no ranking executável independentemente da pontuação.

- **Próxima tarefa seleccionada:** nenhuma (todas as tarefas restantes estão concluídas, reabertas ou bloqueadas).

---

## Próximas Tarefas Elegíveis (Ordem Estratégica)

- Nenhuma tarefa elegível sem bloqueios neste momento.
---

## Trabalho Paralelo Independente

- Sem múltiplas tarefas elegíveis em domínios distintos para paralelizar neste ciclo.

---

## Regressões e Tarefas Reabertas (`REABERTA`)

- Nenhuma tarefa em estado `REABERTA`.

---

## Tarefas Bloqueadas (Dependência, Humano ou Regressão)

| ID | Prioridade | Dono | Estado | Impl. | Val. | Prontidão | Causa do Bloqueio | Próximo Passo |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- | :--- |
| `SINSE-GOV-001` | `P0` | `agente` | `VALIDADA_LOCALMENTE` | `100%` | `67%` | `BLOQUEADA` | Bloqueio humano: Execução de scripts/build_execution_index.py --check em CI remoto (GitHub Actions) | Confirmar execução de scripts/build_execution_index.py --check no próximo push/PR em CI. |
| `TD-03` | `P0` | `misto` | `BLOQUEADA_HUMANO` | `80%` | `20%` | `BLOQUEADA` | Bloqueio humano: Execução real de verify-postgres-ephemeral (PG16) no CI remoto; Aplicação controlada em staging e decisão humana sobre migrate-db (fixado em 0008) | Executar CI PostgreSQL 16 no GitHub Actions e validar 0009 em staging antes de alterar migrate-db. |
| `TD-04` | `P0` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Bloqueio humano: Provisionamento de object storage privado (S3/MinIO/GCS) sem acesso público | Provisionar object storage privado e implementar o adapter correspondente. |
| `TD-06` | `P0` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Decisão institucional ADR-0001 e provisionamento real de credenciais/compartimentos | Fechar decisão ADR-0001 e executar verify_adr0001_clearance_pg16.sh em PG16 real. |
| `TD-01` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-04, TD-11 · Bloqueio humano: Selecção/infra de motor OCR isolado e corpus de avaliação PT-AO | Aguardar decisão de motor OCR isolado e conclusão de TD-04 e TD-11. |
| `TD-02` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-04, TD-10, TD-11 · Bloqueio humano: Selecção/infra de motor STT isolado (CPU/GPU) e política de retenção | Aguardar escolha de motor STT/hardware e fecho de TD-04, TD-10 e TD-11. |
| `TD-05` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Autorização institucional, base legal, credenciais/SLAs e homologação de rede/egress OSINT | Aprovar base legal/credenciais/egress e executar verify_connectors_staging.sh em staging. |
| `TD-10` | `P1` | `misto` | `IMPLEMENTADA` | `67%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-03 | Após TD-03 em PG16, validar concorrência multi-worker e adicionar métricas de fila. |
| `TD-11` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | Bloqueio humano: Execução real e benchmark FTS (10k–100k docs) em PostgreSQL 16 com extensão pg_trgm (após TD-03) | Aguardar PostgreSQL 16 com pg_trgm (após TD-03) para promover 0010_search_fts_pg16.sql, ligar adapter SQLAlchemy e executar benchmark 10k–100k docs. |
| `TD-12` | `P1` | `misto` | `BLOQUEADA_HUMANO` | `67%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-03, TD-04, TD-06 · Bloqueio humano: Activação controlada de DOSSIERS_STORAGE_ENABLED=true e homologação jurídica | Aguardar TD-03, TD-04, TD-06 e autorização para activar DOSSIERS_STORAGE_ENABLED em staging. |
| `TD-20` | `P1` | `misto` | `IMPLEMENTADA` | `25%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-03 | Avaliar code-splitting Vite localmente; aguardar TD-03/staging para carga p95 e restore. |
| `TD-07` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | Dependências não concluídas: TD-03 · Bloqueio humano: Dataset oficial IGCA com SHA-256 validado, extensão PostGIS aprovada e licença de tiles | Obter dataset oficial IGCA/licença e re-encadear rascunho SQL sobre o head Alembic vigente. |
| `TD-08` | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `25%` | `BLOQUEADA` | Bloqueio humano: Fornecimento de golden dataset não-sensível para medir precisão/revocação | Definir golden dataset não-sensível e evoluir normalização de aliases. |
| `TD-09` | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-03, TD-06 | Após TD-03 e TD-06, implementar CTEs recursivas e medir latência em PG16. |
| `TD-13` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | Bloqueio humano: Validação transversal multi-módulo em staging/PG16 (pesquisa, dossiers, grafo, GEO e alertas; depende de TD-03/TD-06/TD-07) | Integrar project_metadata_record_to_ontology nos adapters operacionais após PG16/clearance/GEO reais (TD-03, TD-06, TD-07). |
| `TD-14` | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-03 | Validar role append-only em PG16 após TD-03 e desenhar ligação conclusão→fontes. |
| `TD-15` | `P2` | `agente` | `IMPLEMENTADA` | `25%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-03 | Consolidar contratos de transição após prova de TD-03 em PG16. |
| `TD-16` | `P2` | `misto` | `BLOQUEADA_HUMANO` | `0%` | `0%` | `BLOQUEADA` | Dependências não concluídas: TD-08, TD-14 · Bloqueio humano: Aprovação institucional de governança de modelos ML/IA e hardware | Aguardar benchmark TD-08, linhagem TD-14 e aprovação institucional. |
| `TD-17` | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-11, TD-13 | Concluir evolução TD-11 e modelo comum TD-13 antes de unificar painéis. |
| `TD-18` | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-03, TD-05 | Aguardar TD-03 e primeira fonte homologada em TD-05. |
| `TD-19` | `P2` | `misto` | `IMPLEMENTADA` | `33%` | `33%` | `BLOQUEADA` | Dependências não concluídas: TD-06 | Activar clearance real em TD-06 e testar handoff multi-perfil em staging. |

---

## Tabela Completa de Tópicos (Ordem por Prioridade e ID)

| ID | Alias | Título | Prio | Dono | Estado | Impl. | Val. | Prontidão | Dependências |
| :--- | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| `SINSE-ENV-001` | — | Restaurar defaults fail-closed em .env.example (desbloqueia verify_offline [4/9]) | `P0` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `SINSE-GOV-001` | — | Sistema automatizado de índice de execução, protocolo, selecção estratégica e validação DAG | `P0` | `agente` | `VALIDADA_LOCALMENTE` | `100%` | `67%` | `BLOQUEADA` | — |
| `TD-03` | `SINSE-VAL-001` | Persistência PostgreSQL 16 e migração Watchlists 0009 | `P0` | `misto` | `BLOQUEADA_HUMANO` | `80%` | `20%` | `BLOQUEADA` | — |
| `TD-04` | — | Armazenamento durável de documentos e multimédia | `P0` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | — |
| `TD-06` | — | Provider de clearance e ciclo de vida de operadores | `P0` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | — |
| `TD-01` | — | OCR: reconhecimento de texto em imagens e PDFs digitalizados | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | `TD-04`, `TD-11` |
| `TD-02` | — | STT: transcrição de áudio e vídeo | `P1` | `misto` | `BLOQUEADA_HUMANO` | `25%` | `25%` | `BLOQUEADA` | `TD-04`, `TD-10`, `TD-11` |
| `TD-05` | — | Conectores e fontes externas reais / OSINT | `P1` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | — |
| `TD-10` | — | Orquestração e processamento assíncrono (worker PG SKIP LOCKED) | `P1` | `misto` | `IMPLEMENTADA` | `67%` | `33%` | `BLOQUEADA` | `TD-03` |
| `TD-11` | — | Pesquisa documental indexada (FTS PostgreSQL) e exploração | `P1` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | — |
| `TD-12` | — | Briefings PDF, dossiers e divulgação controlada | `P1` | `misto` | `BLOQUEADA_HUMANO` | `67%` | `25%` | `BLOQUEADA` | `TD-03`, `TD-04`, `TD-06` |
| `TD-20` | — | Escalabilidade, observabilidade, code-splitting e operação | `P1` | `misto` | `IMPLEMENTADA` | `25%` | `25%` | `BLOQUEADA` | `TD-03` |
| `SINSE-DOC-001` | — | Corrigir referência obsoleta a versions_candidate em README.md | `P2` | `agente` | `CONCLUIDA` | `100%` | `100%` | `PRONTA` | — |
| `TD-07` | — | GEO, PostGIS e dados oficiais IGCA | `P2` | `misto` | `BLOQUEADA_HUMANO` | `50%` | `25%` | `BLOQUEADA` | `TD-03` |
| `TD-08` | — | Resolução de entidades e correlação inteligente | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `25%` | `BLOQUEADA` | — |
| `TD-09` | — | Grafo de entidades e análise de relações | `P2` | `agente` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | `TD-03`, `TD-06` |
| `TD-13` | — | Modelo semântico comum (Ontology Layer) | `P2` | `misto` | `BLOQUEADA_HUMANO` | `75%` | `50%` | `BLOQUEADA` | — |
| `TD-14` | — | Linhagem e qualidade de dados ponta a ponta | `P2` | `misto` | `IMPLEMENTADA` | `50%` | `33%` | `BLOQUEADA` | `TD-03` |
| `TD-15` | — | Motor geral de workflows e acções controladas | `P2` | `agente` | `IMPLEMENTADA` | `25%` | `33%` | `BLOQUEADA` | `TD-03` |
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
SINSE-DOC-001 -> SINSE-ENV-001 -> SINSE-GOV-001 -> TD-03 -> TD-04 -> TD-05 -> TD-06 -> TD-07 -> TD-08 -> TD-09 -> TD-10 -> TD-11 -> TD-01 -> TD-02 -> TD-12 -> TD-13 -> TD-14 -> TD-15 -> TD-16 -> TD-17 -> TD-18 -> TD-19 -> TD-20
```
