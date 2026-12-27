# Checklist de Staging PostgreSQL 16 — Cadeia Candidata `0005_*` e Dossiers

- **Estado:** `BLOCKED` (aguarda ambiente de staging com PostgreSQL 16 + FastAPI + Alembic + SQLAlchemy ativos).
- **Flags obrigatórios até aprovação integral deste checklist:**
  - `DOSSIERS_STORAGE_ENABLED=false`
  - `CLEARANCE_PROVIDER_ENABLED=false` (`UnconfiguredClearanceProvider`)
- **Head ativa em `backend/alembic/versions/`:** `0004_abac_clearance` (4 ficheiros).
- **Cadeia linear candidata em `backend/alembic/versions_candidate/`:**
  `0004_abac_clearance` -> `0005_audit_events_append_only` -> `0005_dossiers_triage` (head único: `0005_dossiers_triage`).

---

## Gate 1 — Grafo Alembic Linear e Round-Trip (Head Único)

Executar em base efémera PostgreSQL 16:

```bash
APP_ENV=staging CONFIRM_EPHEMERAL_DB=true \
  EPHEMERAL_ADMIN_DATABASE_URL="postgresql://user:pass@localhost:5432/postgres" \
  bash scripts/verify_migrations_0005_dryrun.sh
```

Critérios de saída:
- [ ] `alembic heads` (com `versions:versions_candidate`) devolve **exactamente 1 linha**: `0005_dossiers_triage` (sem merge head nem fork).
- [ ] `alembic history` mostra ordem linear exacta:
  `0001_initial_foundation -> 0002_metadata_crosslink_jobs -> 0003_metadata_ver_append_only -> 0004_abac_clearance -> 0005_audit_events_append_only -> 0005_dossiers_triage`.
- [ ] Nenhuma migração `0005_*.py` foi movida para `backend/alembic/versions/`.
- [ ] Upgrade `0004 -> 0005_audit_events_append_only -> 0005_dossiers_triage` passa sem erros.
- [ ] Downgrade `0005_dossiers_triage -> 0004_abac_clearance` (sem `CASCADE`) termina com diff de catálogo `public` vazio (0 resíduos) e trigger `0003` intacto.

---

## Gate 2 — Schema, ORM e Integridade Relacional PG16

Executar em base efémera PostgreSQL 16:

```bash
APP_ENV=staging CONFIRM_EPHEMERAL_DB=true \
  EPHEMERAL_ADMIN_DATABASE_URL="postgresql://user:pass@localhost:5432/postgres" \
  bash scripts/verify_dossiers_triage_pg16.sh
```

Critérios de saída:
- [ ] 8 tabelas, 10 índices `ix_*`, 17 FKs `ON DELETE RESTRICT`, 3 `UNIQUE` compostas (`is_synthetic`) e 0 colunas `ARRAY` / `TEXT[]`.
- [ ] Segregação estrita `is_synthetic` (sintético <-> operacional bloqueado na DB e no repositório).
- [ ] `DISCARDED` exige envelope `DISCARDED_RETENTION_POLICY` sem vazamento de canary em `payload_json` nem `audit_events`.
- [ ] `Phase53LivePostgresIntegrationPlaceholder` executa sem `SKIP` (0 skips).

---

## Gate 3 — `PATCH /api/dossiers/{dossier_id}` (Classificação, Anti-Rebaixamento e Concorrência Real)

Executar contra FastAPI + PostgreSQL 16 com sessão autenticada e credenciação controlada em staging:

- [ ] **Sem alteração de classificação (`PATCH` só de título/estado):**
  - Resultado esperado: `HTTP 200`, `classification_rank` inalterado, evento `dossier.update` (`outcome='ALLOWED'`) com `previous_classification_rank == classification_rank`.
- [ ] **Promoção autorizada dentro do tecto (`rank` sobe, ex. `2 -> 3` com tecto `>= 3`):**
  - Resultado esperado: `HTTP 200`, `classification_rank=3`, evento `dossier.update` (`outcome='ALLOWED'`, `previous_classification_rank=2`).
  - Verificar especificamente ausência de `StaleDataError`, `InvalidRequestError` ou conflito de sessão após o `sa_update(...)` condicional + `row.*` + `flush()`.
- [ ] **Rebaixamento (`rank` desce, ex. `3 -> 2`):**
  - Resultado esperado: `HTTP 403`, código `CLASSIFICATION_DOWNGRADE_FORBIDDEN`, `classification_rank` permanece `3` na DB, evento `dossier.update.denied` (`outcome='DENIED'`).
- [ ] **Tentativas de contorno / `PATCH` parcial inconsistente:**
  - `classification_rank: null` -> `HTTP 403` `CLASSIFICATION_POLICY_VIOLATION` + auditoria `DENIED`.
  - `classification_rank: true/false` -> `HTTP 403` `CLASSIFICATION_POLICY_VIOLATION` + auditoria `DENIED`.
  - `archived_at_utc` sem `set_archived: true` -> `HTTP 403` `CLASSIFICATION_POLICY_VIOLATION` + auditoria `DENIED`.
  - Promoção acima do tecto de credenciação do sujeito -> `HTTP 403` `CLASSIFICATION_POLICY_VIOLATION` + auditoria `DENIED`.
- [ ] **Duas actualizações concorrentes reais (2 sessões SQLAlchemy / 2 ligações PG16 simultâneas sobre o mesmo `dossier_id`):**
  - Confirmar bloqueio de linha (`SELECT ... FOR UPDATE`) serializando as duas transações.
  - Sessão A promove `1 -> 3` e faz `COMMIT`; Sessão B (a tentar `1 -> 2` ou rebaixar para `2` após ler `1`) é bloqueada até o commit de A e então rejeita com `HTTP 403 CLASSIFICATION_DOWNGRADE_FORBIDDEN` (ou `409` caso ocorra divergência no guardião CAS `WHERE classification_rank == current_rank`).
  - Confirmar explicitamente que `sa_update(...)` + `synchronize_session` padrão do SQLAlchemy 2.0 não produz *stale object*, *rowcount == 0* espúrio na transação vencedora nem conflito no `flush()`.

---

## Gate 4 — `public.audit_events` Append-Only e Fail-Closed

- [ ] `chk_audit_events_outcome` rejeita qualquer `outcome` fora de `('ALLOWED', 'DENIED', 'INFO')` (`check_violation`).
- [ ] `trg_audit_events_append_only` rejeita `UPDATE` e `DELETE` em `public.audit_events` com mensagem `append-only`.
- [ ] Simulação de falha de escrita em `public.audit_events` (trigger `BEFORE INSERT` ou `REVOKE INSERT` para o utilizador da aplicação):
  - Mutações permitidas (`create_dossier`, `update_dossier`, `discard_triage_item`) retornam `HTTP 503 AUDIT_LOG_FAILED` com **rollback integral** (zero alteração parcial persistida).
  - Tentativas negadas (`403`) também falham fechadas com `HTTP 503 AUDIT_LOG_FAILED` caso a gravação da auditoria negada falhe.

---

## Gate 5 — Credenciação Fail-Closed (ADR-0001)

- [ ] Com `CLEARANCE_PROVIDER_ENABLED=false` (padrão), `UnconfiguredClearanceProvider` bloqueia divulgação de conteúdo acima de `PUBLICO` sem rebaixar o `classification_rank` persistido.
- [ ] Confirmar que `scripts/verify_adr0001_clearance_pg16.sh` passa em staging antes de qualquer avaliação de activação da credenciação.

---

## Gate 6 — Decisão de Promoção / Activação

Manter ambos os flags em `false` até que **todos** os critérios dos Gates 1 a 5 estejam marcados sem ressalvas:

- [ ] `DOSSIERS_STORAGE_ENABLED=false` (alterar para `true` apenas após promoção formal de `0005_audit_events_append_only` + `0005_dossiers_triage` e validação das pré-condições de arranque em `backend/app/dossiers_storage_gating.py`).
- [ ] `CLEARANCE_PROVIDER_ENABLED=false` (alterar para `true` apenas após aprovação ADR-0001 PG16).
