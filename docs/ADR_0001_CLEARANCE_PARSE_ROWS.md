# ADR-0001: Semântica Fail-Closed e Resolução de Conflitos em `SqlAlchemyDraftClearanceProvider._parse_rows`

- **Sistema:** SINSE (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Estado:** APROVADO (Alternativa C — Implementação condicional à homologação; `CLEARANCE_PROVIDER` permanece `UnconfiguredClearanceProvider()`)
- **Âmbito:** `backend/app/clearance_provider.py` (`SqlAlchemyDraftClearanceProvider._parse_rows`) e migração `0004_abac_clearance` (originalmente `backend/alembic/versions_candidate/0004_abac_clearance.py`, hoje em `backend/alembic/versions/0004_abac_clearance.py` com rascunho em `schemas/migrations_draft/0004_abac_clearance.sql`; provider permanece desactivado)
- **Data de referência:** ARCHITECTURE_DECISIONS_APPROVED / IMPLEMENTATION_CONDITIONAL / PRODUCTION_BLOCKED

---

## 1. Contexto

A classe de rascunho `SqlAlchemyDraftClearanceProvider` (não activada em produção) lê linhas de `subject_clearances` (candidata `0004_abac_clearance`) para construir um `ClearanceLoadResult` consumido pelo PEP (`backend/app/pep.py`) e pelo motor ABAC (`backend/app/authz_abac.py`).

Antes de substituir `UnconfiguredClearanceProvider()`, é necessário formalizar o comportamento perante linhas corrompidas, conflitantes, inactivas ou rejeitadas por política, garantindo que **nenhuma anomalia estrutural ou de política possa elevar privilégios ou ser mascarada como ausência normal de credenciação (`NOT_FOUND`)**.

---

## 2. Taxonomia de Conflitos e Anomalias em `_parse_rows`

| Cenário | Classificação actual | Regra aplicada |
| --- | --- | --- |
| `user_id` ausente ou UUID inválido | `structural_integrity_errors += 1` | Rejeita e contamina o resultado do sujeito |
| `user_id` válido mas distinto do sujeito pedido | Ignorado defensivamente | Isolamento perante joins defeituosos |
| `clearance_rank` nulo ou fora da escala válida | `structural_integrity_errors += 1` | Fail-closed |
| `granted_at_utc` ausente, naive ou malformado | `structural_integrity_errors += 1` | Fail-closed |
| `expires_at_utc` não-nulo malformado, naive ou `<= granted_at_utc` | `structural_integrity_errors += 1` | Fail-closed (evita ignorar expiração corrompida) |
| `revoked_at_utc` não-nulo malformado, naive ou `< granted_at_utc` | `structural_integrity_errors += 1` | Fail-closed (evita ignorar revogação corrompida) |
| `compartment_code` não-nulo não-string ou fora de `^[A-Z0-9][A-Z0-9_-]{1,63}$` | `structural_integrity_errors += 1` | Alinhado com `CHECK` da candidata `0004` |
| `reason_ref` ausente ou `len(strip()) < 4` | `structural_integrity_errors += 1` | Alinhado com `CHECK` da candidata `0004` |
| `granted_by_user_id` nulo/vazio | `structural_integrity_errors += 1` | Fail-closed |
| `is_break_glass` não booleano | `structural_integrity_errors += 1` | Fail-closed |
| Auto-concessão (`granted_by_user_id == user_id`) | `policy_rejected_rows += 1` | Nunca concede rank nem compartimento |
| Outorgante inactivo (`grantor_active is not True`) | `policy_rejected_rows += 1` | Nunca concede rank nem compartimento |
| Break-glass sem `expires_at_utc` ou outorgante fora de `authorized_break_glass_grantors` | `policy_rejected_rows += 1` | Nunca concede rank nem compartimento |
| Linha válida mas futura, expirada ou revogada | `valid_inactive_rows += 1` | Não contribui para `max_rank` |
| **Caso misto (linhas válidas + linhas estruturalmente inválidas)** | `structural_integrity_errors > 0` | Devolve `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`) com `compartments=()` |
| **Caso só com linhas rejeitadas por política (`max_rank is None`, `valid_inactive_rows == 0`, `policy_rejected_rows > 0`)** | Fail-closed | Devolve `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`), nunca mascara como `NOT_FOUND` |
| **Caso misto (linha activa válida + linha bem-formada rejeitada por política)** | Atenção de decisão | Actualmente `max_rank` é devolvido com `CONFIGURED` usando apenas a(s) linha(s) activa(s) válida(s); compartimentos de linhas rejeitadas não são anexados |
| **Caso com linha válida inactiva + linha válida activa** | Comportamento normal | Apenas linhas activas contam para `max_rank` |

---

## 3. Alternativas Consideradas

### Alternativa A — Descartar silenciosamente linhas inválidas (*Best-Effort*)
- Ignora linhas com erro estrutural ou de política e utiliza o maior `clearance_rank` das linhas restantes.
- **Rejeitada:** Se uma revogação ou expiração estiver corrompida numa linha de alto privilégio, o erro seria mascarado ou permitiria continuar a operar com estado inconsistente.

### Alternativa B — Fail-Closed Total em Qualquer Rejeição (Estrutural ou Política)
- Qualquer linha com `structural_integrity_errors > 0` **ou** `policy_rejected_rows > 0` invalida todo o sujeito com `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`).
- **Prós:** Máxima estrita conservação de segurança; uma tentativa de auto-concessão ou grant de outorgante desactivado bloqueia imediatamente o sujeito até intervenção administrativa.
- **Contras:** A desactivação de um antigo outorgante (`grantor_active = false`) pode negar acesso operacional legítimo a utilizadores que detenham uma concessão válida posterior feita por outro outorgante activo (risco de negação de serviço operacional em cascata).

### Alternativa C — Fail-Closed Estrutural Estrito + Isolamento Determinístico de Política (Híbrida — Implementação Actual do Rascunho)
- Qualquer `structural_integrity_errors > 0` → **sempre** `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`), `compartments=()`.
- Apenas `policy_rejected_rows > 0` sem linha activa válida nem linha histórica inactiva válida → `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`).
- `policy_rejected_rows > 0` coexistindo com concessão válida activa (ex.: antigo grant revogado/auto-concedido neutralizado mas existe grant legítimo posterior) → concede apenas o `max_rank` e `compartments` provenientes das linhas legítimas activas.
- **Risco residual:** Uma anomalia de política (ex.: auto-concessão registada em BD) não bloqueia o sujeito se já existir uma linha activa válida; exige telemetria/auditoria de segurança específica para não passar despercebida.

---

## 4. Decisão Aprovada (Implementação Condicional à Homologação)

1. **Manter `CLEARANCE_PROVIDER = UnconfiguredClearanceProvider()`** em runtime até homologação efectiva da migração `0004_abac_clearance` em PostgreSQL 16 efémero.
2. **Aprovada a Alternativa C (Fail-Closed Estrutural Estrito)** com salvaguarda obrigatória de auditoria antes de activação em staging/produção:
   - **Salvaguarda 1 (Registo de Auditoria Obrigatório):** Sempre que `policy_rejected_rows > 0` coexistir com `status == CONFIGURED`, emitir evento de auditoria append-only **`CLEARANCE_POLICY_ROW_REJECTED`** com `user_id` e contagem de linhas rejeitadas (sem expor segredos ou tokens), preservando integralmente o trilho de auditoria. Se o writer de auditoria falhar, responder **`503 AUDIT_LOG_FAILED`** (fail-closed).
   - **Salvaguarda 2 (Política de Revogação / Compartimentos):** Na homologação pré-activação, confirmar que `compartments` efectivos excluem entradas expiradas/revogadas em `now_utc` antes de conceder acesso.
3. **Alternativa B** permanece documentada apenas como registo histórico de avaliação e não foi seleccionada para implementação.

---

## 5. Comportamento Fail-Closed Garantido

- `structural_integrity_errors > 0` → `ClearanceProviderStatus.UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`), nunca `CONFIGURED` nem `NOT_FOUND`.
- `max_rank is None` e `valid_inactive_rows == 0` e `policy_rejected_rows > 0` → `UNAVAILABLE` (`CLEARANCE_INTEGRITY_ERROR`).
- Excepções de BD, sessão ausente ou timeout → `UNAVAILABLE` (tecto efectivo permanece retido em `PUBLICO` ou negado conforme política PEP da rota).
- Proibido mascarar erros com HTTP `200`, valores de fallback sintéticos ou elevação implícita por `role_id == "administrator"`.

---

## 6. Consequências

- **Positivas:** Impede elevação silenciosa por corrupção de timestamps/revogações, preserva isolamento multi-utilizador e mantém compatibilidade com os `CHECK`s da candidata `0004_abac_clearance`.
- **Negativas / Trade-offs:** Exige que a camada de administração mantenha `reason_ref`, `granted_by_user_id` e timestamps UTC rigorosos; qualquer inconsistência de BD bloqueará o acesso do sujeito afectado até saneamento.
- **Critério de Saída para Activação:** Implementação do evento `CLEARANCE_POLICY_ROW_REJECTED` no provider + promoção autorizada de `0004_abac_clearance` + validação real em PostgreSQL 16 efémero (`verify_migrations_0004_dryrun.sh`, `verify_rollback_503_ephemeral.sh`, `verify_staging_homologation.sh --isolated`).
