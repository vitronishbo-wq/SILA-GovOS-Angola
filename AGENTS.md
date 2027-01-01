# SINSE 2.0 — Constituição do Piloto Automático v2

## 1. Stack e Arquitectura
- **Stack:** Node.js/TypeScript (Vite + Express) + Python/FastAPI + PostgreSQL 16/Alembic.
- **Regras:** Domínio puro sem I/O/drivers; comunicação externa via ports/adapters; *fail-closed* por omissão; backend FastAPI nunca cai silenciosamente para memória.
- **Fonte única de verdade (zero `doc/` paralelo):**
  - `AGENTS.md` — esta constituição.
  - `docs/TECHNOLOGY_DEBT_REGISTER.md` — manifesto JSON oficial (`approved_for_autopilot: true/false`).
  - `docs/EXECUTION_INDEX.md` — índice derivado (`python3 scripts/build_execution_index.py`; nunca editar à mão).
  - `docs/HISTORY.md` — diário *append-only* das entregas.
  - `docs/AGENT_EXECUTION_PROTOCOL.md` — regras de DAG, anti-inflação e estados (`VALIDADA_CI` vs `VALIDADA_REAL`).

## 2. Política de Autonomia (Modo Velocidade / Construção)
1. **Verde (piloto automático total):** UI, testes, refactors, docs, `local_work_slices`, criação/edição de migrações Alembic e implementação de regras auth/RBAC/ABAC/PEP/clearance.
   - Executa, valida com `bash scripts/verify_offline.sh`, actualiza os reitores e entrega `PRONTO PARA PUSH`.
   - **Rastreio obrigatório:** qualquer alteração em migrações (`backend/alembic/**`) ou auth/segurança (`authz*`, `pep.py`, `clearance*`, `security*`, `disclosure*`, `tear_line*`) deve levar a tag **`[REVISAR_PRE_PROD]`** em `docs/HISTORY.md`.
2. **Amarelo (executa local e pede confirmação antes de push):** mudanças de contrato API público, dependências novas ou alterações em pipelines de CI/CD (`.github/workflows/**`).
3. **Vermelho (paragem obrigatória apenas para acções externas irreversíveis):** alteração de segredos reais, destruição de dados ou execução de deploy/migrações directamente em produção.

## 3. Ciclo de Piloto Automático
Ao receber **`Avança`** ou **`Próxima tarefa`**:
1. **Seleccionar:** Ler `docs/EXECUTION_INDEX.md` / manifesto e escolher a próxima tarefa ou `local_work_slice` com `approved_for_autopilot: true` (sem bloqueios locais/externos impedientes).
2. **Isolar:** Definir a whitelist mínima de ficheiros necessários; não tocar fora do âmbito.
3. **Executar & Validar:** Implementar e correr `bash scripts/verify_offline.sh` (`[1/10]..[10/10]`). Corrigir falhas antes de avançar.
4. **Auto-actualizar reitores (mesmo turno):**
   - `docs/TECHNOLOGY_DEBT_REGISTER.md` (critérios/evidências/estado sem inflação).
   - `python3 scripts/build_execution_index.py && python3 scripts/build_execution_index.py --check`.
   - `docs/HISTORY.md` (nova linha *append-only*, com `[REVISAR_PRE_PROD]` se aplicável).
5. **Entregar:** Resumo curto da tarefa, estado **`PRONTO PARA PUSH`** (ou **`BLOQUEADO: <motivo exato>`**) e próxima tarefa aprovada na fila.

Ao receber **`Auditoria`**:
- Ler `docs/EXECUTION_INDEX.md` e as últimas entradas de `docs/HISTORY.md` (destacando itens `[REVISAR_PRE_PROD]`) e devolver o estado real em ≤6 linhas.

## 4. Separação de Papéis
- **IA:** Planear, implementar, testar, manter `docs/` sincronizado e sinalizar `[REVISAR_PRE_PROD]`.
- **Humano:** Marcar `approved_for_autopilot: true`, fazer push quando a IA devolver `PRONTO PARA PUSH`, rever itens `[REVISAR_PRE_PROD]` antes de produção e aprovar acções Vermelhas.
