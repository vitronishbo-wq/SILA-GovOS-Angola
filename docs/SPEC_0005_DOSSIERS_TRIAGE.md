# Especificação Técnica `0005` — Persistência de Dossiers, Triagem, Grafo e Linha Temporal

- **Sistema:** SINSE (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Estado:** FASE 5.1 CONCLUÍDA / SANEADA (`DOCS ONLY`) — Implementação pendente das Fases 5.2–5.4
- **Alembic Head Activa (código):** `0004_abac_clearance` (`backend/alembic/versions/0004_abac_clearance.py`)
- **Dependências Prévias:**
  - `ADR-0001` (Alternativa C — `CLEARANCE_POLICY_ROW_REJECTED` / `503 AUDIT_LOG_FAILED`) implementada em `backend/app/clearance_provider.py`.
  - `0004_abac_clearance` promovida e validada em PostgreSQL 16 efémero (`verify_migrations_0004_dryrun.sh`, `verify_rollback_503_ephemeral.sh`, `verify_staging_homologation.sh --isolated`, `verify_adr0001_clearance_pg16.sh`).
  - `CLEARANCE_PROVIDER_ENABLED="false"` e `UnconfiguredClearanceProvider()` mantidos até decisão humana separada de activação.
- **Restrição:** **NÃO** criar `backend/alembic/versions/0005_*.py` directamente nem executar DDL `0005` em produção. Na Fase 5.2, a revisão `0005_dossiers_triage.py` nasce isolada em `backend/alembic/versions_candidate/` e só é promovida após homologação PG16 e autorização explícita.

---

## 1. Objectivo e Princípios Inegociáveis

Definir o modelo relacional PostgreSQL 16 alvo para substituir o comportamento `503 fail-closed` (`DOSSIER_STORAGE_NOT_CONFIGURED` e `TRIAGE_STORAGE_NOT_CONFIGURED`) e os endpoints exclusivos de preview (`in-memory-preview`) por persistência durável, normalizada, auditada e reversível.

Princípios obrigatórios (alinhados com `backend/app/authz_abac.py`, `backend/app/dossiers.py` e `backend/app/connectors/osint_triage_service.py`):
1. **Separação estrita de evidência:** `FACT_CONFIRMED`, `METADATA`, `UNVERIFIED_CONTENT`, `SOURCE_UNAVAILABLE`.
2. **Fonte única de classificação MAC (`classification_rank`):** todas as tabelas usam `classification_rank SMALLINT NOT NULL CHECK (classification_rank BETWEEN 1 AND 4)` — alinhado exactamente com `0004_abac_clearance` e `backend/app/authz_abac.py` (`1=PUBLICO`, `2=RESERVADO`, `3=SECRETO`, `4=ULTRASSECRETO`). O rótulo textual `classification_level` é derivado exclusivamente de `authz_abac.CLEARANCE_LABELS` na camada de aplicação/API (proibido usar `'MUITO_SECRETO'` ou duplicar strings MAC na BD).
3. **Proveniência obrigatória:** `source`, `classification_rank`, `provenance_date_utc` (UTC ISO apenas quando comprovada), `validation_state`, `correlation_id` e `is_synthetic` imposto pelo servidor.
4. **Zero inferência sensível como facto:** arestas do grafo exigem `explicit_basis` não vazio (`>= 4` caracteres) e `evidence_artifact_id` válido do mesmo dossier e da mesma origem sintética/operacional; relações proibidas (`coincidencia`, `coincidence`, `inferred`, `inferred_association`, `possiveis_lacos`, `possible_link`, `rumour`, `rumor`, `same_person_guess`, `suspeita`, `suspicion`, `unverified_link`) são rejeitadas por contrato e `CHECK`.
5. **Isolamento declarativo sintético/operacional:** garantido pelo próprio PostgreSQL via `UNIQUE (dossier_id, is_synthetic)` e chaves estrangeiras compostas em todas as entidades filhas e na promoção de `triage_items`. Divulgação acima de `PUBLICO` permanece bloqueada enquanto `CLEARANCE_PROVIDER` for `UnconfiguredClearanceProvider()`.
6. **Auditoria transaccional append-only e fail-closed (`503`):** qualquer escrita crítica sem escrita correspondente em `audit_events` na mesma transacção sofre `ROLLBACK` total e devolve `HTTP 503` (`AUDIT_LOG_FAILED`).
7. **Normalização relacional e cadeia de custódia:** proibido uso de `TEXT[]` para compartimentos e proibido uso de `ON DELETE CASCADE` (todas as FKs usam `ON DELETE RESTRICT`).

---

## 2. Entidades, Chaves Primárias/Estrangeiras e Invariantes

### 2.1 `dossiers`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `dossier_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (dossier_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `title` | `VARCHAR(280)` | `NOT NULL`, `CHECK (length(btrim(title)) > 0)` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` (`1=PUBLICO`, `2=RESERVADO`, `3=SECRETO`, `4=ULTRASSECRETO`) |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL`, `CHECK (length(btrim(correlation_id)) > 0)` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_by_user_id` | `UUID` | `NOT NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(created_at_utc))` |
| `updated_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(updated_at_utc) AND updated_at_utc >= created_at_utc)` |
| `archived_at_utc` | `TIMESTAMPTZ` | `NULL`, `CHECK (archived_at_utc IS NULL OR (isfinite(archived_at_utc) AND archived_at_utc >= created_at_utc))` |

Chaves únicas adicionais:
- `UNIQUE (dossier_id, is_synthetic)` — alvo das FKs compostas que impedem mistura sintético ↔ operacional no motor PostgreSQL.

### 2.2 `triage_items` (Fila de Triagem / Quarentena OSINT)
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `item_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (item_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `provider_id` | `VARCHAR(64)` | `NOT NULL` |
| `source_id` | `VARCHAR(128)` | `NOT NULL` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `query_hash` | `CHAR(64)` | `NOT NULL`, `CHECK (query_hash ~ '^[0-9a-f]{64}$')` (SHA-256 hex, sem PII/segredo em claro) |
| `triage_status` | `VARCHAR(24)` | `NOT NULL`, `CHECK (triage_status IN ('QUARANTINED','PROMOTED','DISCARDED'))` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `payload_json` | `JSONB` | `NOT NULL` (em `DISCARDED`, ver contrato de anonimização abaixo) |
| `promoted_dossier_id` | `VARCHAR(128)` | `NULL` |
| `decision_by_user_id` | `UUID` | `NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `decision_reason` | `VARCHAR(280)` | `NULL` |
| `ingested_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(ingested_at_utc))` |
| `decided_at_utc` | `TIMESTAMPTZ` | `NULL`, `CHECK (decided_at_utc IS NULL OR (isfinite(decided_at_utc) AND decided_at_utc >= ingested_at_utc))` |

Restrições adicionais:
- **Segregação na promoção:** FK composta `FOREIGN KEY (promoted_dossier_id, is_synthetic) REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT` (quando `promoted_dossier_id IS NOT NULL`, impede promover item sintético para dossier operacional e vice-versa).
- **Coerência de ciclo de vida:**
  ```sql
  CHECK (
    (triage_status = 'QUARANTINED' AND decided_at_utc IS NULL AND decision_by_user_id IS NULL AND promoted_dossier_id IS NULL)
    OR (triage_status = 'PROMOTED' AND decided_at_utc IS NOT NULL AND decision_by_user_id IS NOT NULL AND promoted_dossier_id IS NOT NULL)
    OR (triage_status = 'DISCARDED' AND decided_at_utc IS NOT NULL AND decision_by_user_id IS NOT NULL AND promoted_dossier_id IS NULL)
  )
  ```
- **Contrato de anonimização em `DISCARDED`:**
  - `payload_json` é substituído pelo envelope mínimo canónico:
    ```json
    {"redacted":true,"reason":"DISCARDED_RETENTION_POLICY","redacted_at_utc":"<ISO-8601 UTC>","original_sha256":"<64-hex>"}
    ```
  - Restrição declarativa:
    ```sql
    CHECK (
      triage_status <> 'DISCARDED'
      OR (
        jsonb_typeof(payload_json) = 'object'
        AND payload_json ?& ARRAY['redacted','reason','redacted_at_utc','original_sha256']
        AND (payload_json->>'redacted')::boolean = TRUE
        AND payload_json->>'reason' = 'DISCARDED_RETENTION_POLICY'
        AND (payload_json->>'original_sha256') ~ '^[0-9a-f]{64}$'
      )
    )
    ```

### 2.3 `dossier_artifacts`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `artifact_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (artifact_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL` |
| `source_triage_item_id` | `VARCHAR(128)` | `NULL`, `FOREIGN KEY REFERENCES triage_items(item_id) ON DELETE RESTRICT` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `artifact_type` | `VARCHAR(64)` | `NOT NULL` |
| `bucket` | `VARCHAR(32)` | `NOT NULL`, `CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE'))` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` |
| `provenance_date_utc` | `TIMESTAMPTZ` | `NULL`, `CHECK (provenance_date_utc IS NULL OR isfinite(provenance_date_utc))` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `summary` | `VARCHAR(500)` | `NOT NULL` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(created_at_utc))` |

Chaves e FKs compostas:
- `FOREIGN KEY (dossier_id, is_synthetic) REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT`
- `UNIQUE (artifact_id, dossier_id, is_synthetic)` — garante integridade intra-dossier **e** segregação `is_synthetic` em `dossier_node_artifacts`, `dossier_edges` e `dossier_temporal_events`.

### 2.4 `dossier_nodes`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `node_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (node_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL` |
| `label` | `VARCHAR(200)` | `NOT NULL` |
| `node_type` | `VARCHAR(64)` | `NOT NULL` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` |
| `provenance_date_utc` | `TIMESTAMPTZ` | `NULL`, `CHECK (provenance_date_utc IS NULL OR isfinite(provenance_date_utc))` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(created_at_utc))` |

Chaves e FKs compostas:
- `FOREIGN KEY (dossier_id, is_synthetic) REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT`
- `UNIQUE (node_id, dossier_id, is_synthetic)`

Tabela associativa **`dossier_node_artifacts`**:
- Colunas: `(node_id, artifact_id, dossier_id, is_synthetic)`
- `PRIMARY KEY (node_id, artifact_id)`
- `FOREIGN KEY (node_id, dossier_id, is_synthetic) REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (artifact_id, dossier_id, is_synthetic) REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT`

### 2.5 `dossier_edges`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `edge_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (edge_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL` |
| `source_node_id` | `VARCHAR(128)` | `NOT NULL` |
| `target_node_id` | `VARCHAR(128)` | `NOT NULL` |
| `relation_type` | `VARCHAR(64)` | `NOT NULL`, `CHECK (lower(relation_type) NOT IN ('coincidencia','coincidence','inferred','inferred_association','possiveis_lacos','possible_link','rumour','rumor','same_person_guess','suspeita','suspicion','unverified_link'))` |
| `explicit_basis` | `VARCHAR(280)` | `NOT NULL`, `CHECK (length(btrim(explicit_basis)) >= 4)` |
| `evidence_artifact_id` | `VARCHAR(128)` | `NOT NULL` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(created_at_utc))` |

Chaves e restrições adicionais:
- `CHECK (source_node_id <> target_node_id)` (anti-loop).
- `FOREIGN KEY (dossier_id, is_synthetic) REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (source_node_id, dossier_id, is_synthetic) REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (target_node_id, dossier_id, is_synthetic) REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (evidence_artifact_id, dossier_id, is_synthetic) REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT`

### 2.6 `dossier_temporal_events`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `event_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (event_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL` |
| `node_id` | `VARCHAR(128)` | `NULL` |
| `artifact_id` | `VARCHAR(128)` | `NOT NULL` |
| `occurred_at_utc` | `TIMESTAMPTZ` | `NULL`, `CHECK (occurred_at_utc IS NULL OR isfinite(occurred_at_utc))` (nunca inventar data se não comprovada) |
| `label` | `VARCHAR(240)` | `NOT NULL` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `bucket` | `VARCHAR(32)` | `NOT NULL`, `CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE'))` |
| `classification_rank` | `SMALLINT` | `NOT NULL`, `CHECK (classification_rank BETWEEN 1 AND 4)` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(created_at_utc))` |

FKs compostas (`MATCH SIMPLE` permite `node_id IS NULL` sem violar a constraint):
- `FOREIGN KEY (dossier_id, is_synthetic) REFERENCES dossiers(dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (artifact_id, dossier_id, is_synthetic) REFERENCES dossier_artifacts(artifact_id, dossier_id, is_synthetic) ON DELETE RESTRICT`
- `FOREIGN KEY (node_id, dossier_id, is_synthetic) REFERENCES dossier_nodes(node_id, dossier_id, is_synthetic) ON DELETE RESTRICT`

### 2.7 `dossier_required_compartments` (Tabela Relacional Normalizada — sem `TEXT[]`)
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `compartment_code` | `VARCHAR(64)` | `NOT NULL`, `CHECK (compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$')` |
| `assigned_by_user_id` | `UUID` | `NOT NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `assigned_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()`, `CHECK (isfinite(assigned_at_utc))` |

Chave primária composta: `PRIMARY KEY (dossier_id, compartment_code)`. Alinhada estritamente com o regex de `compartment_code` de `0004_abac_clearance`.

*(Replicável no mesmo padrão normalizado para `artifact_required_compartments`, `node_required_compartments` ou `edge_required_compartments` caso haja granularidade sub-dossier; proibido uso de `TEXT[]`.)*

---

## 3. Índices Planeados

- `ix_dossiers_rank_archived` em `dossiers (classification_rank, archived_at_utc)`
- `ix_triage_status_ingested` em `triage_items (triage_status, ingested_at_utc DESC)`
- `ix_triage_correlation` em `triage_items (correlation_id)`
- `ix_artifacts_dossier_bucket` em `dossier_artifacts (dossier_id, bucket)`
- `ix_artifacts_dossier_rank` em `dossier_artifacts (dossier_id, classification_rank)`
- `ix_nodes_dossier_type` em `dossier_nodes (dossier_id, node_type)`
- `ix_edges_dossier_src_tgt` em `dossier_edges (dossier_id, source_node_id, target_node_id)`
- `ix_edges_evidence_artifact` em `dossier_edges (evidence_artifact_id)`
- `ix_temporal_dossier_occurred` em `dossier_temporal_events (dossier_id, occurred_at_utc NULLS LAST)`
- `ix_dossier_req_comp_code` em `dossier_required_compartments (compartment_code)`

---

## 4. Auditoria Append-Only, Transacções, Gating Fail-Closed e Reversibilidade

1. **Auditoria transaccional obrigatória:** todas as mutações (`dossier.create`, `triage.promote`, `triage.discard`, `artifact.attach`, `edge.create`, `event.create`) gravam em `audit_events` na **mesma transacção SQL** antes do `COMMIT`.
2. **Rollback atómico:** qualquer falha na escrita em `audit_events` desencadeia `session.rollback()` integral e devolve `HTTP 503` (`AUDIT_LOG_FAILED`).
3. **Sem `ON DELETE CASCADE`:** todas as FKs usam `ON DELETE RESTRICT` para preservar cadeia de custódia.
4. **Guards `503` e gating fail-closed (mesmo padrão de `CLEARANCE_PROVIDER_ENABLED`):**
   - Flag prevista para Fase 5.4: `DOSSIERS_STORAGE_ENABLED="false"` por omissão (ausente ou `"false"` → mantém `HTTP 503 DOSSIER_STORAGE_NOT_CONFIGURED` / `TRIAGE_STORAGE_NOT_CONFIGURED`).
   - Valor inválido na flag → bloqueia arranque (fail-closed).
   - Flag `"true"` exige pré-condições verificadas no arranque: `alembic_version = '0005_dossiers_triage'`, presença das 8 tabelas da `0005` e privilégio `INSERT` em `public.audit_events` (caso contrário impede arranque — fail-fast).
   - Divulgação acima de `PUBLICO` permanece bloqueada enquanto `CLEARANCE_PROVIDER` for `UnconfiguredClearanceProvider()`.
5. **Reversibilidade (`downgrade` sem `CASCADE`):** ordem exacta inversa de dependência cobrindo **todas as 8 tabelas**:
   `dossier_required_compartments` → `dossier_temporal_events` → `dossier_edges` → `dossier_node_artifacts` → `dossier_nodes` → `dossier_artifacts` → `triage_items` → `dossiers`.

---

## 5. Contratos de API e Frontend (Gap Actual → Alvo Fase 5.4)

- **Estado actual:**
  - FastAPI (`backend/app/main.py`) já expõe `/api/triage`, `/api/triage/{item_id}/promote`, `/api/triage/{item_id}/discard` (hoje `503` fail-closed).
  - `/api/dossiers*` existe apenas como preview Express (`/api/preview/dossiers` em `server/dossiersPreview.ts`) e **ainda não existe** no FastAPI.
- **Alvo da Fase 5.4:**
  - Expor `/api/dossiers` (leitura paginada e criação) e sub-rotas necessárias no FastAPI atrás de PEP central, `DOSSIERS_STORAGE_ENABLED` e auditoria transaccional.
  - Actualizar coordenadamente a matriz de propriedade em `src/api/runtime.ts`, `src/api/client.ts` e `src/components/DossiersWorkspacePanel.tsx` (chamando as novas rotas apenas em `runtime === 'fastapi-postgresql'`, sem mascarar `401/403/404/503`).
- **Paginação obrigatória (`/api/triage` e `/api/dossiers`):** valor padrão **`25`**, limite máximo **`100`** registos por pedido (rejeitar pedidos fora de `1..100` sem devolver dumps não paginados).

---

## 6. Decisões Aprovadas e Plano Faseado

1. **Classificação MAC canónica:** `classification_rank SMALLINT CHECK (1..4)`, rótulos derivados exclusivamente de `authz_abac.CLEARANCE_LABELS` (`PUBLICO`, `RESERVADO`, `SECRETO`, `ULTRASSECRETO`).
2. **Retenção e anonimização de `triage_items`:** preservar histórico e `audit_events` append-only; em `DISCARDED`, substituir `payload_json` pelo envelope redigido (`redacted`, `reason`, `redacted_at_utc`, `original_sha256`), mantendo metadados de rastreabilidade.
3. **Compartimentos obrigatórios:** tabela relacional normalizada `dossier_required_compartments` (PK `(dossier_id, compartment_code)`, `ON DELETE RESTRICT`, regex alinhada com `0004`). Proibido `TEXT[]`.
4. **Segregação `is_synthetic` declarativa:** `UNIQUE (dossier_id, is_synthetic)` + FKs compostas em `triage_items`, `dossier_artifacts`, `dossier_nodes`, `dossier_node_artifacts`, `dossier_edges` e `dossier_temporal_events` (impede mistura sintético ↔ operacional no próprio PostgreSQL).
5. **Execução faseada (`INSPECCIONAR → IMPLEMENTAR → BUILD → VALIDAR → PARAR`):**
   - **Fase 5.1 (`DOCS ONLY` — concluída):** saneamento desta especificação.
   - **Fase 5.2 (Migração candidata + PG16):** criar `backend/alembic/versions_candidate/0005_dossiers_triage.py`, testes AST/cadeia e harness `scripts/verify_migrations_0005_dryrun.sh` (round-trip `0004 ↔ 0005`, `CHECK`s, FKs compostas `is_synthetic`, `DISCARDED` redigido).
   - **Fase 5.3 (Ports + Adapter):** definir `DossierRepositoryPort` / `TriageRepositoryPort` puros (stdlib), modelos ORM em `backend/app/models.py` e adapter PostgreSQL com auditoria transaccional `503 AUDIT_LOG_FAILED` e paginação `25/100`.
   - **Fase 5.4 (API + Gating + UI):** expor `/api/dossiers*`, ligar `/api/triage*` atrás de `DOSSIERS_STORAGE_ENABLED="false"` com validação de startup, e actualizar `src/api/runtime.ts`, `src/api/client.ts` e `DossiersWorkspacePanel.tsx`.
   - **Produção `0005`:** permanece **`NÃO AUTORIZADA`** até conclusão das Fases 5.2–5.4, CI verde em PostgreSQL 16, promoção explícita e runbook manual dedicado (`workflow_dispatch`).
