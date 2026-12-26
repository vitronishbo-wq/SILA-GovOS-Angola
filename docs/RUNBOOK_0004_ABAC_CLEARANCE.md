# Runbook Operacional — Aplicação Manual da Migração `0004_abac_clearance` (SINSE)

- **Estado:** `RUNBOOK_0004_READY / PRODUCTION_MIGRATION_NOT_EXECUTED`
- **Sistema:** SINSE (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Âmbito:** Aplicação manual em base de dados de produção da revisão Alembic `0004_abac_clearance` (`down_revision = 0003_metadata_ver_append_only`) mantendo o provider de credenciação **desactivado**.

---

## 1. Gates No-Touch (Manter Antes, Durante e Após)

| Gate | Valor Obrigatório | Local de Referência |
| --- | --- | --- |
| `CLEARANCE_PROVIDER_ENABLED` | `"false"` | `render.yaml`, `docker-compose.staging.yml` e variáveis Render |
| Provider em runtime | `UnconfiguredClearanceProvider()` | `backend/app/main.py:92` |
| `OSINT_LIVE_ENABLED` | `"false"` | `render.yaml`, `docker-compose.staging.yml` |
| Conectores externos | `simulated` | `docker-compose.staging.yml` |
| Cadeia Alembic em `backend/alembic/versions/` | Apenas `0001..0004` (`0005` ausente) | Repositório `main` |
| `docs/SPEC_0005_DOSSIERS_TRIAGE.md` | Intocada | Repositório `main` |
| Trigger de migração | Exclusivamente manual (`workflow_dispatch`) | `.github/workflows/ci.yml` (`migrate-db`) |

---

## 2. Pré-Migração (Pré-Condições Bloqueantes — Abortar se Qualquer Falhar)

1. **Identificação do ambiente e base de destino**
   - Confirmar que o secret `DATABASE_URL` (GitHub Actions) e o serviço `sinse-api` (Render) apontam para a **mesma** instância e base de dados de produção.
   - Confirmar versão do PostgreSQL (`>= 130000`, alvo homologado: `16`):
     ```sql
     SELECT current_database(), current_user, current_setting('server_version_num')::int;
     ```
2. **Backup recuperável (obrigatório)**
   - Criar snapshot/branch de backup imediato (ou `pg_dump --format=custom`) **antes** da execução.
   - Confirmar conclusão, timestamp UTC e identificador de recuperação.
3. **Revisão Alembic actual estritamente igual a `0003_metadata_ver_append_only`**
   ```sql
   SELECT version_num FROM alembic_version;
   ```
   - Esperado: **1 única linha** com valor exacto `0003_metadata_ver_append_only`.
   - Confirmar ausência prévia de `public.subject_clearances`:
     ```sql
     SELECT to_regclass('public.subject_clearances') IS NULL AS absent_before;
     ```
   - Esperado: `t`.
4. **Cadeia e CI no commit alvo em `main`**
   - Confirmar **1 único head** (`0004_abac_clearance`) e ausência de `0005` em `backend/alembic/versions/`.
   - Confirmar **CI verde** nesse exacto SHA: `verify-core` + `verify-postgres-ephemeral` (`verify_migrations_0004_dryrun.sh`, `verify_rollback_503_ephemeral.sh`, `verify_staging_homologation.sh --isolated`, `verify_adr0001_clearance_pg16.sh`).
5. **Integridade de `roles` e `role_permissions` face a `ROLE_MATRIX`**
   ```sql
   SELECT r.id, count(rp.permission) AS perm_count
   FROM roles r
   LEFT JOIN role_permissions rp ON rp.role_id = r.id
   GROUP BY r.id
   ORDER BY r.id;
   ```
   - Esperado (`backend/app/security.py: ROLE_MATRIX`): `administrator = 11`, `analyst = 9`, `auditor = 6`.
6. **Privilégio de auditoria pré-existente da role da aplicação**
   ```sql
   SELECT has_table_privilege('<APP_DB_USER>', 'public.audit_events', 'INSERT') AS audit_insert_ok;
   ```
   - Esperado: `t`.
7. **Confirmação de flags no Render antes da janela**
   - `CLEARANCE_PROVIDER_ENABLED = false` (ou ausente; nunca `true` nesta fase).
   - `OSINT_LIVE_ENABLED = false`.

---

## 3. Execução Manual (Não Automática)

> O job `migrate-db` em `.github/workflows/ci.yml` executa `cd backend && alembic upgrade head` exclusivamente via `workflow_dispatch` com `run_migrations=true`. Como `backend/alembic/versions/` contém apenas `0001..0004` (`0005` ausente), `head` resolve exclusivamente para `0004_abac_clearance`.

1. No GitHub Actions, abrir o workflow **`SINSE CI/CD`**.
2. Seleccionar **`Run workflow`**:
   - Branch: **`main`** (confirmar SHA exacto com CI verde).
   - Input `run_migrations`: **`true`**.
3. Aguardar conclusão de `verify-core` e `migrate-db`.
4. Registar URL do run, SHA do commit, timestamp UTC e responsável.
5. Em qualquer erro, **parar** (não repetir às cegas nem activar flags) e seguir para a Secção 5 (Rollback).

---

## 4. Pós-Migração e Smoke Checks

### 4.1 Verificação SQL (Schema, Constraints, Índices, Trigger e Privilégios)
```sql
-- 1. Versão Alembic exacta
SELECT version_num FROM alembic_version;
-- Esperado: 1 linha = 0004_abac_clearance

-- 2. Tabela e índices
SELECT
  to_regclass('public.subject_clearances') IS NOT NULL AS tbl_ok,
  to_regclass('public.ix_subject_clearances_active_user') IS NOT NULL AS idx_active_ok,
  to_regclass('public.ix_subject_clearances_granted_by') IS NOT NULL AS idx_grantor_ok;
-- Esperado: t | t | t

-- 3. As 6 CHECK constraints obrigatórias
SELECT conname
FROM pg_constraint
WHERE conrelid = 'public.subject_clearances'::regclass
  AND contype = 'c'
  AND conname LIKE 'chk_subject_clearances_%'
ORDER BY conname;
-- Esperado (exactamente 6):
--   chk_subject_clearances_break_glass_expiry
--   chk_subject_clearances_break_glass_reason
--   chk_subject_clearances_expiry_after_grant
--   chk_subject_clearances_finite_timestamps
--   chk_subject_clearances_no_self_grant
--   chk_subject_clearances_revoked_after_grant

-- 4. Chaves estrangeiras ON DELETE RESTRICT (confdeltype = 'r')
SELECT conname, confdeltype
FROM pg_constraint
WHERE conrelid = 'public.subject_clearances'::regclass
  AND contype = 'f'
ORDER BY conname;
-- Esperado: 2 FKs (user_id e granted_by_user_id) com confdeltype = 'r'

-- 5. Trigger append-only da 0003 intacto
SELECT count(*) FROM pg_trigger
WHERE tgname = 'trg_metadata_versions_append_only' AND NOT tgisinternal;
-- Esperado: 1

-- 6. Privilégios em audit_events e subject_clearances (role da aplicação)
SELECT
  has_table_privilege('<APP_DB_USER>', 'public.audit_events', 'INSERT') AS audit_insert_ok,
  has_table_privilege('<APP_DB_USER>', 'public.subject_clearances', 'SELECT') AS sc_select_ok;
-- Esperado: t | t (se sc_select_ok = f, conceder SELECT mínimo à role da app antes de qualquer futura activação do provider)

-- 7. Tabela nasce vazia (sem credenciações sintéticas em produção)
SELECT count(*) FROM public.subject_clearances;
-- Esperado: 0
```

### 4.2 Smoke Checks Render (Sem Alterar Dados Nem Flags)
- `GET https://<RENDER_API_URL>/api/health` → **HTTP `200`**.
- `GET https://<RENDER_API_URL>/api/system/status` → **HTTP `200`**, DB conectada e provider em estado `UNCONFIGURED` (`UnconfiguredClearanceProvider()` activo).
- Ausência de erros `500`/`503` nos logs do Render após `migrate-db`.
- `GET /api/commands` autenticado devolve os 8 comandos canónicos (`401` sem sessão — fail-closed).

---

## 5. Plano de Rollback (Sem `CASCADE`)

Accionar imediatamente perante qualquer falha pós-migração ou impacto operacional:

1. **Reversão Alembic explícita sem `CASCADE`:**
   ```bash
   cd backend && DATABASE_URL="<TARGET_DATABASE_URL>" alembic -c alembic.ini downgrade 0003_metadata_ver_append_only
   ```
   *(Apenas em contingência extrema: `DROP INDEX IF EXISTS ix_subject_clearances_granted_by; DROP INDEX IF EXISTS ix_subject_clearances_active_user; DROP TABLE IF EXISTS subject_clearances;` com actualização controlada de `alembic_version`.)*
2. **Verificação pós-rollback:**
   ```sql
   SELECT version_num FROM alembic_version; -- Esperado: 0003_metadata_ver_append_only
   SELECT
     to_regclass('public.subject_clearances') IS NULL AS tbl_removed,
     to_regclass('public.ix_subject_clearances_active_user') IS NULL AS idx1_removed,
     to_regclass('public.ix_subject_clearances_granted_by') IS NULL AS idx2_removed;
   -- Esperado: t | t | t
   SELECT count(*) FROM pg_trigger
   WHERE tgname = 'trg_metadata_versions_append_only' AND NOT tgisinternal;
   -- Esperado: 1
   ```
3. **Contingência de desastre:** restaurar o backup pré-migração registado na Secção 2.2 e manter `CLEARANCE_PROVIDER_ENABLED="false"`.

---

## 6. Critérios `PASS / FAIL`

| Critério | `PASS` | `FAIL` (acção) |
| --- | --- | --- |
| Backup pré-migração | Snapshot/dump concluído e recuperável | Abortar antes da Secção 3 |
| Revisão pré-migração | `0003_metadata_ver_append_only` (1 linha) | Abortar e reconciliar `alembic_version` |
| `ROLE_MATRIX` | `administrator=11`, `analyst=9`, `auditor=6` | Abortar e corrigir seed antes do bootstrap |
| Job `migrate-db` | `exit 0` com upgrade `0003 -> 0004` | Não repetir; avaliar rollback / diagnóstico |
| Revisão pós-migração | `0004_abac_clearance` (1 linha) | Executar rollback (Secção 5) |
| Objectos `0004` | Tabela + 2 índices + 6 `CHECK`s + 2 FKs `RESTRICT` | Executar rollback (Secção 5) |
| Trigger `0003` | `trg_metadata_versions_append_only` presente (`count=1`) | Executar rollback / restaurar backup |
| Auditoria | `audit_events` com privilégio `INSERT = t` | Bloquear qualquer futura activação do provider |
| Smoke checks API | `/api/health` e `/api/system/status` HTTP `200`, provider `UNCONFIGURED` | Diagnosticar / executar rollback |
| Gates No-Touch | `CLEARANCE_PROVIDER_ENABLED=false`, `OSINT_LIVE_ENABLED=false`, `0005` ausente | Reverter configuração imediatamente |

---

## 7. Evidências Obrigatórias para Fecho (Sem Segredos, Tokens ou PII) — **GATE OBRIGATÓRIO**

O fecho formal da migração `0004_abac_clearance` **é proibido** até que todos os itens abaixo estejam arquivados e validados em `PASS` (sem flexibilização):

1. **Registo de mudança**: arquivar todas as evidências abaixo explicitamente **sem segredos, tokens ou PII** (sem `DATABASE_URL`, palavras-passe, cookies ou identificadores pessoais).
2. **Commit & CI**:
   - [ ] SHA exacto do commit em `main`.
   - [ ] URL do run verde de `verify-core` + `verify-postgres-ephemeral` sobre esse exacto SHA.
3. **Backup pré-migração**:
   - [ ] Identificador do snapshot/dump pré-migração.
   - [ ] Timestamp UTC de conclusão.
   - [ ] Confirmação explícita de recuperabilidade.
4. **SQL pré-migração**:
   - [ ] `current_database()` e `server_version_num`.
   - [ ] `alembic_version = 0003_metadata_ver_append_only` (1 linha).
   - [ ] `ROLE_MATRIX (11/9/6)` (`administrator=11`, `analyst=9`, `auditor=6`).
   - [ ] `audit_insert_ok=t`.
5. **Execução manual**:
   - [ ] URL do `workflow_dispatch` (`migrate-db`, `run_migrations=true`).
   - [ ] Timestamp UTC de início e conclusão.
   - [ ] Responsável pela execução.
6. **SQL pós-migração**:
   - [ ] `alembic_version = 0004_abac_clearance` (1 linha).
   - [ ] `tbl_ok/idx_active_ok/idx_grantor_ok` = `t/t/t`.
   - [ ] Lista das 6 `CHECK`s (`chk_subject_clearances_break_glass_expiry`, `chk_subject_clearances_break_glass_reason`, `chk_subject_clearances_expiry_after_grant`, `chk_subject_clearances_finite_timestamps`, `chk_subject_clearances_no_self_grant`, `chk_subject_clearances_revoked_after_grant`).
   - [ ] 2 FKs com `confdeltype='r'` (`user_id`, `granted_by_user_id`).
   - [ ] Trigger `0003` (`trg_metadata_versions_append_only`) com `count=1`.
   - [ ] `audit_insert_ok=t`.
   - [ ] `sc_select_ok` registado explicitamente (`t` exigido antes de futura activação do provider).
   - [ ] `count(*)=0` em `public.subject_clearances`.
7. **Smoke checks Render**:
   - [ ] `GET /api/health` = HTTP `200`.
   - [ ] `GET /api/system/status` = HTTP `200` com provider `UNCONFIGURED`.
8. **Critério de fecho / Declaração final obrigatória**:
   - **Em sucesso (todos os itens acima em `PASS`):** registar exactamente:
     `MIGRATION_0004_APPLIED_IN_PROD / PROVIDER_DISABLED / OSINT_DISABLED / SPEC_0005_PENDING`
   - **Em caso de rollback:** registar explicitamente o estado de rollback e as evidências correspondentes da Secção 5 (revisão restaurada, ausência de objectos residuais, trigger `0003` intacto e saúde da API), **sem declarar a migração concluída**.
9. **Nota de governança**:
   - Qualquer alteração operacional subsequente (incluindo activação de `CLEARANCE_PROVIDER_ENABLED="true"`, limpeza de avisos Node.js 20 no CI, alteração de `OSINT_LIVE_ENABLED` ou início de `SPEC_0005` / revisão Alembic `0005`) exige **nova decisão humana independente** após todas as evidências desta secção estarem em `PASS`.
