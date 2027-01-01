# SINSE 2.0 — Diário de Entregas (`HISTORY.md`)

> **Append-only.** Cada entrega do Piloto Automático v2 acrescenta uma linha no fim da tabela.
> Alterações em migrações Alembic ou módulos de segurança/auth/RBAC/ABAC/PEP/clearance levam obrigatoriamente a tag **`[REVISAR_PRE_PROD]`** para auditoria antes de produção.

| Data (UTC) | ID | Estado | Tag | Ficheiros | Verificação | Nota |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-29 | `SINSE-ENV-001` | `CONCLUIDA` | `[REVISAR_PRE_PROD]` | `.env.example` | `verify_offline.sh` `exit 0` | Defaults *fail-closed* restaurados (`ALLOW_SYNTHETIC_HTTP_WRITES=false`, `GEO_*`). |
| 2026-12-29 | `SINSE-DOC-001` | `CONCLUIDA` | `—` | `README.md` | `verify_offline.sh` `exit 0` | Referência de migrações alinhada à cadeia linear `0001..0009`. |
| 2026-12-31 | `TD-03` | `VALIDADA_CI` | `[REVISAR_PRE_PROD]` | `backend/app/watchlists/infrastructure/adapters/sqlalchemy_repository.py`, `scripts/verify_watchlists_pg16.sh` | `SINSE CI/CD #146` (`ca6d103`) & `#147` (`2cf017c`) `SUCCESS` | Corrigida concorrência em `create_watchlist` e simulação de lease (`chk_watchlist_outbox_processing_lease`). |
| 2026-12-31 | `SINSE-GOV-001` | `CONCLUIDA` | `—` | `docs/TECHNOLOGY_DEBT_REGISTER.md`, `docs/EXECUTION_INDEX.md` | `build_execution_index.py --check` `exit 0` | Fechada após evidência CI reportada (`#146`, `ca6d103`). |
| 2026-12-31 | `TD-03` | `VALIDADA_CI` | `[REVISAR_PRE_PROD]` | `scripts/verify_watchlists_0009_staging.sh`, `.github/workflows/ci.yml`, `backend/tests/test_watchlists_0009_staging_script.py` | `verify_offline.sh` `exit 0` (`142` TS, `357` Py, `3` skip) | Ensaio manual isolado de staging `0009` preparado; `migrate-db` mantido em `0008`. |
| 2026-12-31 | `AUTOPILOT-V2` | `VALIDADA_LOCALMENTE` | `[REVISAR_PRE_PROD]` | `AGENTS.md`, `docs/HISTORY.md`, `docs/TECHNOLOGY_DEBT_REGISTER.md`, `scripts/build_execution_index.py`, `backend/tests/test_execution_index.py`, `.github/workflows/ci.yml` | `verify_offline.sh` `exit 0` (pós-edição) | Setup Piloto Automático v2: `approved_for_autopilot`, fast-path `docs-only` e guardião leve de PR. |
