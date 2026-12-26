# SINSE 2.0 — Roteiro de Demonstração Controlada (28/12/2026)

> **Âmbito:** demonstração institucional reproduzível com dados sintéticos não sensíveis (`fixtures/seed_angola_demo.json`), sem alterações ao shell de 4 zonas, ao contrato `schemas/contracts/core.v1.json`, ao domínio ou ao pipeline CI/CD.  
> **Aviso legal:** Decreto Presidencial n.º 114/19 — «Serviço de Informações e Segurança do Estado». Zero dados pessoais (PII) e zero carga em produção sem autorização explícita.

---

## Pré-requisitos e Dependências Externas

| Dependência | Estado esperado | Observação |
|---|---|---|
| Backend FastAPI (`render.yaml` / Render `sinse-api`) | `GET /api/health` → `200` | Recomendado para persistência PostgreSQL. `POST /api/metadata/correlate` também está espelhado no preview Node/Express (`server.ts`). Ver `docs/API_PARITY.md` e `docs/DEMO_RUNBOOK.md`. |
| PostgreSQL (Neon) + migrações `0001`–`0003` | `alembic current` == `0003_metadata_ver_append_only` | Trigger `trg_metadata_versions_append_only` garante imutabilidade no banco. |
| Frontend (Firebase Hosting `sila-govos-angola.web.app`) | `VITE_API_URL` apontando para o URL público do Render | Requer publicação via `deploy-firebase` (`push` em `main`). |
| Contas reais de demonstração | `administrator` (ou `analyst` + `auditor`) | `crosslink:execute` para Janela 2; `audit:read` para Janela 3. |
| Persistência Dossiers / Triagem | `DOSSIERS_STORAGE_ENABLED=false` (fail-closed) | **Sem persistência** de Dossiers/Triagem nem migração `0005` activa; rotas devolvem `503` e a UI exibe apenas pré-visualização sintética (`MODO DEMO / DADOS FICTÍCIOS — PERSISTÊNCIA INATIVA`) com escrita bloqueada. |
| Conectores OSINT externos | `OSINT_LIVE_ENABLED=false` (fail-closed) | **Sem chamadas externas ao vivo**; apenas modo offline/preview sintético não sensível. |

### Carga Idempotente (apenas ambiente de demonstração)

1. Validação local sem rede (dry-run):
   ```bash
   python3 scripts/load_demo_seed.py --mode dry-run
   ```
2. Carga real idempotente via API autenticada (2 etapas, sem segredos em código):
   ```bash
   export DEMO_IDENTIFIER="<identificador_demo>"
   export DEMO_PASSWORD="<palavra_passe_demo>"
   python3 scripts/load_demo_seed.py \
     --mode api \
     --api-url "https://<sinse-api>.onrender.com" \
     --confirm-demo
   ```
   - O script recusa correr em `APP_ENV=production` / `ENV=production` sem `--allow-production-demo` explícito e exige `--confirm-demo`.
   - Reexecutar o mesmo comando **não duplica** registos (`skipped`).

---

## Roteiro das Três Janelas (sobre a API real)

Autenticar previamente via `Ctrl+Shift+L` / `Cmd+Shift+L` (Etapa 1: Identificador → `Enter` → Etapa 2: Credencial).

### Janela 1 — Registo (Metadados e Histórico de Versões)

1. Abrir janela operacional (`Ctrl+K`) → separador **Metadados**.
2. Consultar o registo sintético `DEMO-KEY-CORR-01` (`entityType: processo`, `entityRef: ENT-MIN-DEMO-01`).
   - API real: `GET /api/metadata?entityType=processo`
3. Abrir o histórico de versões do registo (`DEMO-RT-2026-001` → `DEMO-RT-2026-001-R2`).
   - API real: `GET /api/metadata/{id}/versions` (ou `/history`).
   - Resultado real esperado: **v1** (`created`, `FONTE-DEMO-RT`, `prioridade: 3`) e **v2** (`updated`, `FONTE-DEMO-RT-REV`, `prioridade: 4`), preservando o snapshot original intacto.

### Janela 2 — Correlação (Síncrona, Determinística, sem TaskJob)

1. Abrir **nova janela independente** (`Ctrl+K`) → separador **Correlação** (mantendo a Janela 1 aberta).
2. Executar correlação real para `entityType: processo` (regra `correlate.v1`, limite `25`).
   - API real: `POST /api/metadata/correlate`
   - Resultado real esperado: `evaluated_records: 2`, `total_matches: 3`, exibindo para cada par:
     - `CORR-KEY-01` (`correlate.v1`) — chave partilhada `DEMO-KEY-CORR-01`
     - `CORR-ENTITY-01` (`correlate.v1`) — `processo` + `ENT-MIN-DEMO-01`
     - `CORR-WINDOW-01` (`correlate.v1`) — sobreposição temporal `2026-12-28`
     - Proveniências: `FONTE-DEMO-RO`, `FONTE-DEMO-RT-REV`
3. Repetir para `entityType: documento`:
   - Resultado real esperado: `evaluated_records: 1`, `total_matches: 0` (o registo arquivado `DEMO-DOC-ARQ-02` é excluído automaticamente).
4. Repetir para `entityType: evento`:
   - Resultado real esperado: `evaluated_records: 2`, `total_matches: 0` (janelas e chaves disjuntas — casos sem correspondência).
5. Usar **Limpar** para confirmar reset local isolado da janela.

### Janela 3 — Auditoria e Prova de Imutabilidade de Registo Arquivado

1. Abrir janela **Registo de Auditoria** (`Ctrl+Shift+A` — exige permissão `audit:read`).
   - API real: `GET /api/audit?limit=100`
   - Confirmar eventos reais gravados pelo servidor: `METADATA_CREATED`, `METADATA_UPDATED`, `METADATA_ARCHIVED`, `METADATA_CORRELATED`.
2. Demonstrar recusa real de alteração sobre o registo arquivado `DEMO-DOC-ARQ-02` (obter `{id_arquivado}` via `GET /api/metadata?entityType=documento&includeArchived=true`):
   ```bash
   curl -i -X PATCH "https://<sinse-api>.onrender.com/api/metadata/<id_arquivado>" \
     -H "Content-Type: application/json" \
     -H "X-Requested-With: SINSE-Client" \
     -H "Origin: https://sila-govos-angola.web.app" \
     -b cookie.txt \
     -d '{"provenance":"TENTATIVA-INVALIDA"}'
   ```
   - Resposta real esperada: **HTTP 400** (`Registo arquivado é imutável.`) + novo evento real em `GET /api/audit` (`METADATA_REJECTED_SCHEMA`, `outcome: DENIED`).
3. Na base PostgreSQL (opcional, fora do browser), confirmar que `UPDATE`/`DELETE` direto em `metadata_versions` é bloqueado pelo trigger `trg_metadata_versions_append_only` (migração `0003`).

---

## Itens Pendentes / Limitações Conhecidas

- **Pendente (UI):** o botão de arquivo e o separador **Metadados** no `WindowManager.tsx` listam apenas registos ativos (`includeArchived=false`); a demonstração da tentativa de `PATCH` num registo arquivado é feita via `curl`/cliente HTTP contra a API real.
- **Preview Express (actualizado):** `POST /api/metadata/correlate`, `GET /api/search` e `GET /api/documents` encontram-se espelhados em `server.ts`. Consulte `docs/API_PARITY.md` para a matriz exacta de paridade.
- **Guardrails de não-persistência e isolamento:** `DOSSIERS_STORAGE_ENABLED=false` (migração `0005` **não activa**; sem gravação de Dossiers/Triagem e com aviso explícito `MODO DEMO / DADOS FICTÍCIOS — PERSISTÊNCIA INATIVA` em fallback `503`) e `OSINT_LIVE_ENABLED=false` (zero chamadas externas OSINT ao vivo).
- **Pendente (Infraestrutura externa):** execução de metadados com banco durável depende do deploy ativo no Render, das migrações `0001`–`0003` e da publicação do build em `sila-govos-angola.web.app`.
