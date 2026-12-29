# SINSE 2.0 — Protocolo de Execução de Agentes (`AGENT_EXECUTION_PROTOCOL`)

Este protocolo é reutilizável em qualquer sessão de trabalho. Basta indicar um **ID** (ex.: `SINSE-ENV-001`, `TD-11`) ou tópico de `docs/EXECUTION_INDEX.md`.

- **Fonte oficial única:** `docs/TECHNOLOGY_DEBT_REGISTER.md` (manifesto JSON delimitado por `<!-- EXECUTION_MANIFEST_START -->` e `<!-- EXECUTION_MANIFEST_END -->`).
- **Índice operacional derivado:** `docs/EXECUTION_INDEX.md` (gerado apenas por `python3 scripts/build_execution_index.py` — **nunca** editar manualmente).

---

## Ciclo Obrigatório de Sessão

Ao receber um ID ou tópico, o agente executa os 7 passos abaixo na mesma sessão:

1. **Ler a fonte oficial e o âmbito real**
   - Consultar `docs/TECHNOLOGY_DEBT_REGISTER.md` (entrada textual + entrada JSON correspondente), `docs/EXECUTION_INDEX.md` e apenas os ficheiros de código/testes directamente relevantes.
   - Confirmar se todas as dependências estão satisfeitas e se não existe `BLOQUEADA_HUMANO` ou `REABERTA` a impedir a tarefa.

2. **Dimensionar fases organicamente**
   - Definir apenas as fases tecnicamente necessárias (sem fases artificiais nem antecipação de tarefas fora do âmbito pedido).
   - Preservar o ciclo de segurança do repositório: *Inspeccionar → Implementar → Build/Testar → Validar → Registar*.

3. **Executar localmente tudo o que estiver autorizado**
   - Executar sem pausas desnecessárias para aprovações intermediárias em alterações locais já autorizadas.
   - Não executar deploy, migrações em produção, `git commit` ou `git push` sem pedido explícito.
   - Não introduzir novas dependências ou bases de dados para manter governança.

4. **Corrigir falhas concretas dentro do âmbito**
   - Se uma falha encontrada estiver dentro do âmbito da tarefa, corrigi-la na mesma sessão.
   - Se estiver fora do âmbito, registá-la como `candidate_gaps` no manifesto JSON (evitando duplicatas via verificação automática do gerador).

5. **Executar testes adequados e reutilizar evidências válidas**
   - Executar os testes directamente relevantes e as verificações disponíveis no ambiente (`scripts/build_execution_index.py --check`, `backend/tests/test_execution_index.py`, `scripts/verify_offline.sh` quando aplicável).
   - Reutilizar evidências ainda válidas de passos não afectados, identificando explicitamente data e comando.
   - Nunca declarar uma verificação remota (CI, PG16, PostGIS, staging, produção) como executada sem evidência verificável.

6. **Isolar bloqueios humanos reais**
   - Delegar ao humano apenas o que exige acesso externo, credenciais, base de dados real, hardware, licença ou decisão/autorização institucional.
   - Descrever cada bloqueio de forma objectiva em `human_blockers` (o quê, porquê e acção necessária).

7. **Actualizar registo oficial e regenerar o índice antes de terminar**
   - Actualizar apenas `docs/TECHNOLOGY_DEBT_REGISTER.md` (critérios `done`, `state`, `human_blockers`, `regression_note`, `candidate_gaps` e evidências textuais).
   - Executar:
     ```bash
     python3 scripts/build_execution_index.py
     python3 scripts/build_execution_index.py --check
     ```
   - Confirmar saída `exit 0` no `--check` antes de apresentar o relatório final.

---

## Regras dos Três Indicadores e Estados

Cada tarefa possui **três indicadores independentes**, derivados exclusivamente dos critérios ponderados no manifesto JSON:

| Indicador | Regra |
| :--- | :--- |
| **Implementação (`%`)** | Soma ponderada de `implementation_criteria` com `done: true`. |
| **Validação (`%`)** | Soma ponderada de `validation_criteria` com `done: true`. |
| **Prontidão operacional** | `BLOQUEADA` (se houver dependência não concluída, `human_blockers`, estado `BLOQUEADA_HUMANO` ou impacto de `REABERTA`); `PARCIAL` (sem bloqueios, mas validação real exigida em falta); `PRONTA` (todos os requisitos obrigatórios cumpridos). |

### Estados Padronizados (9)

- `PLANEADA` — ainda não iniciada.
- `EM_EXECUCAO` — trabalho em curso.
- `BLOQUEADA_HUMANO` — exige acesso, autorização, credencial ou decisão humana.
- `IMPLEMENTADA` — alterações de código concluídas (ainda sem validação completa).
- `VALIDADA_LOCALMENTE` — testes locais aplicáveis aprovados.
- `VALIDADA_CI` — CI remoto aprovado com evidência.
- `VALIDADA_REAL` — ambiente real (staging/produção) aprovado com evidência.
- `CONCLUIDA` — **100%** implementação, **100%** validação, zero bloqueios, todas as dependências `CONCLUIDA` e prontidão `PRONTA`.
- `REABERTA` — regressão ou nova dependência invalidou conclusão anterior (`regression_note` obrigatório; propaga alerta às dependentes).

> **Anti-inflação:** Uma tarefa com 100% de código implementado mas dependente de PG16 real ou decisão humana permanece **bloqueada** (`operational_readiness: BLOQUEADA`) e **nunca** pode ser promovida para `CONCLUIDA` ou `VALIDADA_REAL`.

---

## Selecção Estratégica (Elegibilidade ≠ Prioridade Estratégica)

O gerador `scripts/build_execution_index.py` separa rigorosamente duas camadas:

1. **Elegibilidade da tarefa inteira (barreira obrigatória):** exige zero `unmet_deps`, zero `human_blockers`, estado diferente de `BLOQUEADA_HUMANO`/`CONCLUIDA`/`REABERTA`, sem impacto de regressão `REABERTA` a montante e `owner != "humano"`. Nenhuma pontuação contorna esta barreira.
2. **Fatias locais independentes (`local_work_slices`):** quando uma tarefa está operacionalmente bloqueada (ex.: `TD-20` à espera de PG16 em `TD-03`), fases locais sem dependência externa (`OPEN` e sem `depends_on_local` pendentes) permanecem **acionáveis** pelo selector. Concluir uma fatia local **nunca** remove bloqueios externos nem promove a tarefa mãe a `VALIDADA_CI`/`VALIDADA_REAL`/`CONCLUIDA`.
3. **Prioridade estratégica (pontuação 0–100):** aplicada às tarefas elegíveis **e** às fatias locais acionáveis com base em:
   - `impacto operacional` (**30 pts**, perfil `1..5`)
   - `risco` (**20 pts**, perfil `1..5`)
   - `desbloqueios DAG transitivos` (**25 pts**, calculado automaticamente excluindo dependentes `CONCLUIDA`; saturação em 6)
   - `ROI de esforço` (**15 pts**, perfil `1..5`, onde esforço menor gera maior retorno)
   - `paralelismo seguro` (**10 pts**, quando existe outro item acionável em `execution_domain` distinto)

Desempates determinísticos: mais desbloqueios transitivos → prioridade (`P0 < P1 < P2`) → tarefa integral antes de fatia → ID alfabético.

Comando de selecção directa:
```bash
python3 scripts/build_execution_index.py --select-next
python3 scripts/build_execution_index.py --select-next --format json
```

> **Distinção de contagens:** `BLOCKED_OPERATIONAL_COUNT` soma **todas** as tarefas que ainda não podem ir a `CONCLUIDA`/`VALIDADA_REAL` (`BLOQUEADA_HUMANO` + tarefas `IMPLEMENTADA`/`VALIDADA_LOCALMENTE` com dependências ou validações externas pendentes). Isso não significa ausência de trabalho local acionável (`ACTIONABLE_LOCAL_SLICES`).
> **Limite operacional honesto:** A execução automática e re-selecção ocorrem **apenas** enquanto o agente está activo numa sessão. Não existe daemon persistente nem agendamento em segundo plano quando o agente está inactivo.

---

## Formato do Relatório Final da Sessão

Toda sessão deve encerrar com:

1. **MANTER / CORRIGIR / ELIMINAR** (decisões objectivas).
2. **Ficheiros alterados** (lista exacta).
3. **Testes executados** (comandos, códigos de saída, totais, falhas e ignorados).
4. **Resultado do índice e selecção estratégica** (`build_execution_index.py --check`, `--select-next`, elegíveis, bloqueadas, reabertas, lacunas).
5. **Próximas tarefas elegíveis** e **bloqueios humanos reais**.
