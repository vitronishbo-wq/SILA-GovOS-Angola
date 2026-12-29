# SINSE 2.0

Plataforma institucional do Serviço de Informações e Segurança do Estado (República de Angola — Decreto Presidencial n.º 114/19), concebida com arquitectura **Single State, Dual Shell** (Desktop 4 zonas + `MobileShell`), controlo de acesso RBAC/ABAC fail-closed e contratos partilhados (`schemas/contracts/core.v1.json`).

## Estado Canónico de Infraestrutura e Migrações

- **Base Alembic activa de produção (fundação):** `0001`–`0003` (`0003_metadata_ver_append_only` com trigger append-only em `metadata_versions`).
- **Migração `0004_abac_clearance`:** presente em `backend/alembic/versions/0004_abac_clearance.py` (rascunho SQL de referência preservado em `schemas/migrations_draft/0004_abac_clearance.sql` sob `docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`). Execução manual controlada via `docs/RUNBOOK_0004_ABAC_CLEARANCE.md`.
- **Cadeia linear actual em `backend/alembic/versions/` (`0005`–`0009`):** o directório histórico `versions_candidate` já não existe; as migrações `0005_audit_events_append_only`, `0006_dossiers_triage`, `0007_media_assets_persistence`, `0008_role_permission_bootstrap` e o head linear `0009_watchlists_outbox_persistence` encontram-se em `backend/alembic/versions/` (com o job manual `migrate-db` em `.github/workflows/ci.yml` deliberadamente fixado em `0008_role_permission_bootstrap` até staging aprovado).
- **Flags fail-closed por omissão:**
  - `CLEARANCE_PROVIDER_ENABLED=false`
  - `OSINT_LIVE_ENABLED=false`
  - `DOSSIERS_STORAGE_ENABLED=false`

## Verificação Local

```bash
npx tsc --noEmit && npm run build && npm test
npx tsx --test tests/*.test.ts
python3 -m compileall -q backend && python3 -m unittest discover -s backend/tests -v
bash scripts/verify_offline.sh
```

## Documentação

- [`docs/API_PARITY.md`](docs/API_PARITY.md) — matriz de paridade FastAPI vs Express Preview e contrato único de runtime/CORS.
- [`docs/DEMO_RUNBOOK.md`](docs/DEMO_RUNBOOK.md) — guia actualizado de demonstração (shell de 4 zonas, `Ctrl+Shift+L`, `Ctrl+K`, selos `DADOS FICTÍCIOS`).
- [`docs/ROTEIRO_DEMO_28_12.md`](docs/ROTEIRO_DEMO_28_12.md) — roteiro de demonstração controlada alinhado com os guardrails.
- [`docs/ADR_0001_CLEARANCE_PARSE_ROWS.md`](docs/ADR_0001_CLEARANCE_PARSE_ROWS.md) — decisão arquitectural para parsing de credenciação ABAC.
- [`docs/RUNBOOK_0004_ABAC_CLEARANCE.md`](docs/RUNBOOK_0004_ABAC_CLEARANCE.md) — runbook manual da migração `0004_abac_clearance`.
- [`docs/SPEC_0005_DOSSIERS_TRIAGE.md`](docs/SPEC_0005_DOSSIERS_TRIAGE.md) — especificação técnica da candidata `0005`.
- [`docs/CONNECTORS_HOMOLOGATION.md`](docs/CONNECTORS_HOMOLOGATION.md) — critérios de homologação de conectores externos.
