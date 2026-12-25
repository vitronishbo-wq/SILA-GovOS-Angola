-- =============================================================================
-- RASCUNHO NÃO-APLICADO — REFERÊNCIA ARQUITETURAL (NÃO EXECUTAR EM 0001..0003)
-- SINSE 2.0 — Fase ABAC/MAC: credenciações e compartimentos ativos
-- =============================================================================
-- Este ficheiro é apenas um rascunho de referência para futura migração Alembic
-- (0004_abac_clearance). As migrações existentes 0001..0003 não foram alteradas.
--
-- Pré-requisitos verificados contra 0001..0003 e docker-compose.staging.yml:
--   - PostgreSQL alvo confirmado: postgres:16-alpine (gen_random_uuid() e
--     isfinite(TIMESTAMPTZ) são nativos no PostgreSQL 13+; PG <= 12 exigiria
--     pgcrypto ou geração de UUID em Python como em 0001/0002).
--   - Revisão Alembic anterior EXATA: down_revision = '0003_metadata_ver_append_only'
--     (não usar '0003_metadata_versions_append_only', que é o nome do ficheiro).
--   - Tabelas existentes referenciadas: users(id, active, role_id) e
--     role_permissions(role_id, permission) da migração 0001_initial_foundation.
--   - Não existe tabela de concessores autorizados em 0001..0003; a autorização
--     de break-glass usa SINSE_BREAK_GLASS_GRANTORS + users.active = TRUE.
--
-- Escala MAC de referência:
--   1 = PUBLICO
--   2 = RESERVADO
--   3 = SECRETO
--   4 = ULTRASSECRETO
-- =============================================================================

CREATE TABLE IF NOT EXISTS subject_clearances (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    clearance_rank SMALLINT NOT NULL CHECK (clearance_rank BETWEEN 1 AND 4),
    compartment_code VARCHAR(64) NULL CHECK (
        compartment_code IS NULL
        OR compartment_code ~ '^[A-Z0-9][A-Z0-9_-]{1,63}$'
    ),
    is_break_glass BOOLEAN NOT NULL DEFAULT FALSE,
    granted_by_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    reason_ref VARCHAR(160) NOT NULL CHECK (length(btrim(reason_ref)) >= 4),
    granted_at_utc TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at_utc TIMESTAMPTZ NULL,
    revoked_at_utc TIMESTAMPTZ NULL,

    -- Break-glass nunca pode ser indefinido: expiração UTC obrigatória.
    CONSTRAINT chk_subject_clearances_break_glass_expiry
        CHECK (NOT is_break_glass OR expires_at_utc IS NOT NULL),
    -- Break-glass exige justificação verificável não-vazia (>= 4 caracteres).
    CONSTRAINT chk_subject_clearances_break_glass_reason
        CHECK (NOT is_break_glass OR length(btrim(reason_ref)) >= 4),
    -- Expiração deve ser estritamente posterior à concessão.
    CONSTRAINT chk_subject_clearances_expiry_after_grant
        CHECK (expires_at_utc IS NULL OR expires_at_utc > granted_at_utc),
    -- Revogação nunca anterior à concessão.
    CONSTRAINT chk_subject_clearances_revoked_after_grant
        CHECK (revoked_at_utc IS NULL OR revoked_at_utc >= granted_at_utc),
    -- Separação de funções: proibição de autoconcessão de credenciação.
    CONSTRAINT chk_subject_clearances_no_self_grant
        CHECK (user_id <> granted_by_user_id),
    -- Integridade temporal: proíbe timestamps 'infinity'/'-infinity' (PostgreSQL 13+).
    CONSTRAINT chk_subject_clearances_finite_timestamps
        CHECK (
            isfinite(granted_at_utc)
            AND (expires_at_utc IS NULL OR isfinite(expires_at_utc))
            AND (revoked_at_utc IS NULL OR isfinite(revoked_at_utc))
        )
);

COMMENT ON TABLE subject_clearances IS
    'Rascunho não-aplicado: credenciações MAC/ABAC e compartimentos com expiração e revogação.';

CREATE INDEX IF NOT EXISTS ix_subject_clearances_active_user
    ON subject_clearances (user_id, compartment_code, expires_at_utc)
    WHERE revoked_at_utc IS NULL;

CREATE INDEX IF NOT EXISTS ix_subject_clearances_granted_by
    ON subject_clearances (granted_by_user_id, granted_at_utc);

-- =============================================================================
-- PREDICADO DE REFERÊNCIA (PostgreSQL `@>` — TODOS os compartimentos obrigatórios)
-- =============================================================================
-- Parâmetros esperados (via query parametrizada):
--   $1 :: UUID        -> user_id do sujeito autenticado
--   $2 :: TIMESTAMPTZ -> instante UTC de avaliação (ex.: now())
--   $3 :: SMALLINT    -> required_clearance_rank do recurso (1..4)
--   $4 :: TEXT[]      -> required_compartments do recurso (ex.: ARRAY['OP_ALPHA','OP_BETA'])
--   $5 :: BOOLEAN     -> true se o sujeito for administrador técnico (SoD)
--   $6 :: VARCHAR(64) -> required_permission (validada contra role_permissions / ROLE_MATRIX)
--
-- Nota de segurança:
--   - TODOS os compartimentos listados em $4 devem estar ativos (`@>`).
--     Nenhuma opção permissiva (`&&`) pode contornar esta política.
--   - Na integração futura, validar também que granted_by_user_id pertence a
--     um concessor autorizado ativo (não apenas distinto de user_id), pois
--     migrações 0001..0003 ainda não possuem tabela de concessores autorizados.
--
-- SELECT
--     u.id AS user_id,
--     COALESCE(MAX(sc.clearance_rank), 0) AS effective_clearance_rank,
--     COALESCE(
--         ARRAY_AGG(DISTINCT sc.compartment_code)
--             FILTER (WHERE sc.compartment_code IS NOT NULL),
--         ARRAY[]::TEXT[]
--     ) AS active_compartments
-- FROM users u
-- INNER JOIN role_permissions rp
--     ON rp.role_id = u.role_id
--    AND rp.permission = $6
-- LEFT JOIN (
--     SELECT sc.*
--     FROM subject_clearances sc
--     INNER JOIN users g
--         ON g.id = sc.granted_by_user_id
--        AND g.active = TRUE
-- ) sc
--     ON sc.user_id = u.id
--    AND sc.revoked_at_utc IS NULL
--    AND sc.granted_at_utc <= $2
--    AND (sc.expires_at_utc IS NULL OR sc.expires_at_utc > $2)
--    AND (
--         NOT sc.is_break_glass
--         OR (
--             sc.expires_at_utc IS NOT NULL
--             AND sc.expires_at_utc > $2
--             AND sc.granted_by_user_id <> sc.user_id
--             AND length(btrim(sc.reason_ref)) >= 4
--         )
--    )
-- WHERE u.id = $1
--   AND u.active = TRUE
--   AND $3 BETWEEN 1 AND 4
--   AND ($4 IS NULL OR array_position($4, NULL) IS NULL)
-- GROUP BY u.id
-- HAVING
--     -- Separação de funções: admin técnico sem leitura de sigilo implícita.
--     NOT ($5 AND $3 >= 2)
--     AND NOT (u.role_id = 'administrator' AND $3 >= 2)
--     -- Clearance MAC suficiente.
--     AND COALESCE(MAX(sc.clearance_rank), 0) >= $3
--     -- TODOS os compartimentos obrigatórios do recurso devem estar ativos (`@>`).
--     AND (
--         COALESCE(cardinality($4), 0) = 0
--         OR COALESCE(
--             ARRAY_AGG(DISTINCT sc.compartment_code)
--                 FILTER (WHERE sc.compartment_code IS NOT NULL),
--             ARRAY[]::TEXT[]
--         ) @> $4
--     );
