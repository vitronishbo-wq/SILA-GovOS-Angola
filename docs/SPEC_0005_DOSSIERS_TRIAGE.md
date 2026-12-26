# Especificação Técnica `0005` — Persistência de Dossiers, Triagem, Grafo e Linha Temporal

- **Sistema:** SINSE (*Serviço de Informações e Segurança do Estado*, República de Angola — Decreto Presidencial n.º 114/19)
- **Estado:** DECISÕES APROVADAS / IMPLEMENTAÇÃO CONDICIONAL (FORA da cadeia Alembic activa)
- **Alembic Head Activa:** `0003_metadata_ver_append_only`
- **Dependência Prévia Obrigatória:** Promoção autorizada e homologação em PostgreSQL 16 efémero de `0004_abac_clearance` (actualmente em `backend/alembic/versions_candidate/0004_abac_clearance.py`)
- **Restrição:** **NÃO** criar `backend/alembic/versions/0005_*.py` nem executar DDL em produção sem autorização explícita e validação prévia de `0004`.

---

## 1. Objectivo e Princípios Inegociáveis

Definir o modelo relacional PostgreSQL 16 alvo para substituir o comportamento `503 fail-closed` (`DOSSIER_STORAGE_NOT_CONFIGURED` e `TRIAGE_STORAGE_NOT_CONFIGURED`) e os endpoints exclusivos de preview (`in-memory-preview`) por persistência durável auditada.

Princípios obrigatórios (alinhados com `backend/app/dossiers.py` e `backend/app/connectors/osint_triage_service.py`):
1. **Separação estrita de evidência:** `FACT_CONFIRMED`, `METADATA`, `UNVERIFIED_CONTENT`, `SOURCE_UNAVAILABLE`.
2. **Proveniência obrigatória:** `source`, `classification_level`, `provenance_date` (UTC ISO apenas quando comprovada), `validation_state`, `correlation_id`, e `is_synthetic` imposto pelo servidor.
3. **Zero inferência sensível como facto:** arestas do grafo exigem `explicit_basis` não vazio e `evidence_artifact_id` válido; relações proibidas (ex.: `coincidence`, `inferred_association`, `rumour`, `suspicion`) são rejeitadas por contrato e `CHECK`.
4. **Isolamento sintético/classificado:** registos sintéticos nunca se confundem com operacionais; divulgação acima de `PUBLICO` permanece bloqueada até activação homologada de `CLEARANCE_PROVIDER`.
5. **Auditoria transaccional append-only e fail-closed (`503`):** qualquer escrita crítica sem escrita correspondente na tabela de auditoria sofre `ROLLBACK` total e devolve `HTTP 503` (`AUDIT_LOG_FAILED`).

---

## 2. Entidades, Chaves Primárias/Estrangeiras e Invariantes

### 2.1 `dossiers`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `dossier_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (dossier_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `title` | `VARCHAR(280)` | `NOT NULL`, `CHECK (length(btrim(title)) > 0)` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_by_user_id` | `UUID` | `NOT NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |
| `updated_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |
| `archived_at_utc` | `TIMESTAMPTZ` | `NULL` |

### 2.2 `triage_items` (Fila de Triagem / Quarentena OSINT)
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `item_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (item_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `provider_id` | `VARCHAR(64)` | `NOT NULL` |
| `source_id` | `VARCHAR(128)` | `NOT NULL` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `query_hash` | `CHAR(64)` | `NOT NULL` (SHA-256 hex, sem PII/segredo em claro) |
| `triage_status` | `VARCHAR(24)` | `NOT NULL`, `CHECK (triage_status IN ('QUARANTINED','PROMOTED','DISCARDED'))` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `payload_json` | `JSONB` | `NOT NULL` |
| `promoted_dossier_id` | `VARCHAR(128)` | `NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `decision_by_user_id` | `UUID` | `NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `decision_reason` | `VARCHAR(280)` | `NULL` |
| `ingested_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |
| `decided_at_utc` | `TIMESTAMPTZ` | `NULL` |

Regra de integridade adicional: `CHECK ((triage_status = 'QUARANTINED' AND decided_at_utc IS NULL AND decision_by_user_id IS NULL) OR (triage_status IN ('PROMOTED','DISCARDED') AND decided_at_utc IS NOT NULL AND decision_by_user_id IS NOT NULL))`.

### 2.3 `dossier_artifacts`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `artifact_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (artifact_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `source_triage_item_id` | `VARCHAR(128)` | `NULL`, `FOREIGN KEY REFERENCES triage_items(item_id) ON DELETE RESTRICT` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `artifact_type` | `VARCHAR(64)` | `NOT NULL` |
| `bucket` | `VARCHAR(32)` | `NOT NULL`, `CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE'))` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `provenance_date_utc` | `TIMESTAMPTZ` | `NULL` (apenas quando comprovada) |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `summary` | `VARCHAR(500)` | `NOT NULL` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |

Nota: Chave única composta `(artifact_id, dossier_id)` para garantir integridade referencial intra-dossier em `dossier_edges` e `dossier_temporal_events`.

### 2.4 `dossier_nodes`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `node_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (node_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `label` | `VARCHAR(200)` | `NOT NULL` |
| `node_type` | `VARCHAR(64)` | `NOT NULL` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `provenance_date_utc` | `TIMESTAMPTZ` | `NULL` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |

Tabela associativa `dossier_node_artifacts` (`node_id`, `artifact_id`, `dossier_id`) com PK `(node_id, artifact_id)` e FKs compostas para garantir que um nó só vincula artefactos do mesmo dossier.

### 2.5 `dossier_edges`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `edge_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (edge_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `source_node_id` | `VARCHAR(128)` | `NOT NULL`, FK composta `(source_node_id, dossier_id) REFERENCES dossier_nodes(node_id, dossier_id) ON DELETE RESTRICT` |
| `target_node_id` | `VARCHAR(128)` | `NOT NULL`, FK composta `(target_node_id, dossier_id) REFERENCES dossier_nodes(node_id, dossier_id) ON DELETE RESTRICT` |
| `relation_type` | `VARCHAR(64)` | `NOT NULL`, `CHECK (lower(relation_type) NOT IN ('coincidencia','coincidence','inferred','inferred_association','possiveis_lacos','possible_link','rumour','rumor','same_person_guess','suspeita','suspicion','unverified_link'))` |
| `explicit_basis` | `VARCHAR(280)` | `NOT NULL`, `CHECK (length(btrim(explicit_basis)) >= 4)` |
| `evidence_artifact_id` | `VARCHAR(128)` | `NOT NULL`, FK composta `(evidence_artifact_id, dossier_id) REFERENCES dossier_artifacts(artifact_id, dossier_id) ON DELETE RESTRICT` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |

Restrição anti-loop: `CHECK (source_node_id <> target_node_id)`.

### 2.6 `dossier_temporal_events`
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `event_id` | `VARCHAR(128)` | `PRIMARY KEY`, `CHECK (event_id ~ '^[A-Za-z0-9._:-]{1,128}$')` |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `node_id` | `VARCHAR(128)` | `NULL`, FK composta `(node_id, dossier_id) REFERENCES dossier_nodes(node_id, dossier_id) ON DELETE RESTRICT` |
| `artifact_id` | `VARCHAR(128)` | `NOT NULL`, FK composta `(artifact_id, dossier_id) REFERENCES dossier_artifacts(artifact_id, dossier_id) ON DELETE RESTRICT` |
| `occurred_at_utc` | `TIMESTAMPTZ` | `NULL` (nunca inventar data se não comprovada) |
| `label` | `VARCHAR(240)` | `NOT NULL` |
| `source` | `VARCHAR(128)` | `NOT NULL` |
| `bucket` | `VARCHAR(32)` | `NOT NULL`, `CHECK (bucket IN ('FACT_CONFIRMED','METADATA','UNVERIFIED_CONTENT','SOURCE_UNAVAILABLE'))` |
| `classification_level` | `VARCHAR(32)` | `NOT NULL`, `CHECK (classification_level IN ('PUBLICO','RESERVADO','SECRETO','MUITO_SECRETO'))` |
| `validation_state` | `VARCHAR(24)` | `NOT NULL`, `CHECK (validation_state IN ('VERIFIED','UNVERIFIED','UNAVAILABLE','DISPUTED'))` |
| `correlation_id` | `VARCHAR(128)` | `NOT NULL` |
| `is_synthetic` | `BOOLEAN` | `NOT NULL DEFAULT FALSE` |
| `created_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |

### 2.7 `dossier_required_compartments` (Tabela Relacional Normalizada — sem `TEXT[]`)
| Coluna | Tipo | Restrições |
| --- | --- | --- |
| `dossier_id` | `VARCHAR(128)` | `NOT NULL`, `FOREIGN KEY REFERENCES dossiers(dossier_id) ON DELETE RESTRICT` |
| `compartment_code` | `VARCHAR(64)` | `NOT NULL`, `CHECK (compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$')` |
| `assigned_by_user_id` | `UUID` | `NOT NULL`, `FOREIGN KEY REFERENCES users(id) ON DELETE RESTRICT` |
| `assigned_at_utc` | `TIMESTAMPTZ` | `NOT NULL DEFAULT now()` |

Chave primária composta: `PRIMARY KEY (dossier_id, compartment_code)`. Alinhada estritamente com o formato regex de `compartment_code` definido na candidata `0004_abac_clearance`.

*(Replicável no mesmo padrão normalizado para `artifact_required_compartments`, `node_required_compartments` ou `edge_required_compartments` caso haja granularidade sub-dossier; proibido uso de `TEXT[]`.)*

---

## 3. Índices Planeados

- `ix_dossiers_class_archived` em `dossiers (classification_level, archived_at_utc)`
- `ix_triage_status_ingested` em `triage_items (triage_status, ingested_at_utc DESC)`
- `ix_triage_correlation` em `triage_items (correlation_id)`
- `ix_artifacts_dossier_bucket` em `dossier_artifacts (dossier_id, bucket)`
- `ix_artifacts_dossier_class` em `dossier_artifacts (dossier_id, classification_level)`
- `ix_nodes_dossier_type` em `dossier_nodes (dossier_id, node_type)`
- `ix_edges_dossier_src_tgt` em `dossier_edges (dossier_id, source_node_id, target_node_id)`
- `ix_edges_evidence_artifact` em `dossier_edges (evidence_artifact_id)`
- `ix_temporal_dossier_occurred` em `dossier_temporal_events (dossier_id, occurred_at_utc NULLS LAST)`
- `ix_dossier_req_comp_code` em `dossier_required_compartments (compartment_code)`

---

## 4. Auditoria Append-Only, Transacções e Guards `503`

1. **Ligações de auditoria:** Todas as mutações (`dossier.create`, `triage.promote`, `triage.discard`, `artifact.attach`, `edge.create`, `event.create`) devem gravar na tabela append-only `audit_events` na **mesma transacção SQL** antes do `COMMIT`.
2. **Rollback atómico:** Qualquer falha na inserção em `audit_events` (constraint, disco, permissão, timeout) desencadeia `session.rollback()` integral — nenhum dossier, artefacto ou mudança de estado de triagem pode persistir sem evento de auditoria.
3. **Sem `ON DELETE CASCADE`:** Todas as FKs usam `ON DELETE RESTRICT` para impedir eliminação silenciosa de cadeia de custódia ou evidências.
4. **Guards `503` obrigatórios:**
   - Enquanto não houver repositório PostgreSQL homologado e migração `0005` aplicada: `DOSSIER_STORAGE_NOT_CONFIGURED` / `TRIAGE_STORAGE_NOT_CONFIGURED` (`HTTP 503`).
   - Se escrita em `audit_events` falhar: `AUDIT_LOG_FAILED` (`HTTP 503`).
   - Divulgação acima de `PUBLICO` bloqueada enquanto `CLEARANCE_PROVIDER` for `UnconfiguredClearanceProvider()`.
5. **Reversibilidade (`downgrade`):** Remoção explícita na ordem inversa de dependência (`dossier_temporal_events` → `dossier_edges` → `dossier_node_artifacts` → `dossier_nodes` → `dossier_artifacts` → `triage_items` → `dossiers`), sem `CASCADE`.

---

## 5. Decisões Aprovadas

1. **Retenção e anonimização de `triage_items`:** preservar integralmente histórico e eventos de auditoria append-only; para registos em estado `DISCARDED`, anonimizar campos sensíveis de `payload_json` conforme política de retenção legal, mantendo `item_id`, `query_hash`, `correlation_id`, `decision_by_user_id`, `decided_at_utc` e `triage_status`.
2. **Compartimentos obrigatórios (`required_compartments`):** adoptar **tabela relacional normalizada** (`dossier_required_compartments`, PK composta `(dossier_id, compartment_code)`, `ON DELETE RESTRICT`, regex alinhado com `0004`). É proibido usar `TEXT[]`.
3. **Segregação `is_synthetic`:** segregação obrigatória e consistente em **`dossiers`, `dossier_artifacts`, `dossier_nodes` e `dossier_edges`** (impedir mistura entre dossier operacional `is_synthetic = FALSE` e artefactos/nós/arestas sintéticos `is_synthetic = TRUE`, reforçada no serviço e via `CHECK`/trigger na implementação `0005`).
4. **Paginação obrigatória de leitura (`/api/triage` e `/api/dossiers`):** valor **padrão `25`**, limite **máximo `100`** registos por pedido (rejeitar/limitar pedidos fora de `1..100` sem devolver dumps não paginados).
5. **Dependência de activação:** a revisão Alembic `0005` só poderá ser criada e aplicada após aprovação e homologação real de `0004_abac_clearance` em PostgreSQL 16 efémero e implementação da salvaguarda `CLEARANCE_POLICY_ROW_REJECTED` (ADR-0001).
