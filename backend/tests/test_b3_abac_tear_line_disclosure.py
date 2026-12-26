from __future__ import annotations

import ast
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import (  # noqa: E402
    CLEARANCE_PUBLICO,
    CLEARANCE_RESERVADO,
    CLEARANCE_SECRETO,
    CLEARANCE_ULTRASSECRETO,
    CompartmentGrant,
    ResourceAttributes,
    SubjectClaims,
    evaluate_access,
)
from app.clearance_provider import (  # noqa: E402
    ClearanceLoadResult,
    ClearanceProviderStatus,
    InMemoryClearanceProvider,
    SqlAlchemyDraftClearanceProvider,
    UnconfiguredClearanceProvider,
)
from app.disclosure import (  # noqa: E402
    CLEARANCE_POLICY_CONFLICT_DENIED,
    CLEARANCE_PROVIDER_UNCONFIGURED,
    CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN,
    DISCLOSURE_ABOVE_PUBLICO_BLOCKED,
    DOSSIER_STORAGE_NOT_CONFIGURED,
    SYNTHETIC_PROVENANCE_MISMATCH,
    DisclosureError,
    DisclosureErrorCategory,
    classify_clearance_load_result,
    detect_policy_disqualified_clearance_conflict,
    disclose_dossier_minimized,
    disclose_record_with_tear_line,
    reject_client_authority_fields,
    require_approved_dossier_storage,
)
from app.dossiers import (  # noqa: E402
    DossierRecord,
    EvidenceBucket,
    GraphEdge,
    GraphNode,
    TimelineEvent,
    ValidationState,
    build_dossier_artifact,
)
from app.pep import (  # noqa: E402
    PROTECTED_RESOURCE_POLICIES,
    ROUTE_ACCESS_MATRIX,
    PolicyAuditError,
    PolicyDeniedError,
    TrustedPolicyConfig,
    enforce_policy,
    resolve_subject_claims,
)

FIXED_NOW = datetime(2026, 12, 25, 17, 50, 0, tzinfo=timezone.utc)
FIXED_CLOCK = lambda: FIXED_NOW.isoformat()
VALID_EXP = FIXED_NOW + timedelta(hours=1)
USER_UUID = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
GRANTOR_UUID = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
UNAUTH_GRANTOR_UUID = uuid.UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
RELEASE_AUTH = "CHEFIA_DIVULGACAO_01"
POLICY_CFG = TrustedPolicyConfig(
    authorized_break_glass_grantors=frozenset({str(GRANTOR_UUID)}),
    authorized_release_authorities=frozenset({RELEASE_AUTH}),
)


def _subject(
    *,
    role_id: str = "analyst",
    clearance_rank: int = CLEARANCE_SECRETO,
    compartments: tuple[CompartmentGrant, ...] = (),
    active: bool = True,
    token_exp: datetime | str | None = VALID_EXP,
    user_id: str = str(USER_UUID),
    is_technical_admin: bool | None = None,
) -> SubjectClaims:
    return SubjectClaims(
        user_id=user_id,
        role_id=role_id,
        clearance_rank=clearance_rank,
        compartments=compartments,
        active=active,
        is_technical_admin=is_technical_admin,
        token_expires_at_utc=token_exp,
        claims_valid=True,
    )


def _grant(
    code: str,
    *,
    grantor: str = str(GRANTOR_UUID),
    expires_at: datetime | None = None,
    revoked_at: datetime | None = None,
    is_break_glass: bool = False,
    reason_ref: str = "INC-2026-B3-OK",
) -> CompartmentGrant:
    return CompartmentGrant(
        compartment_code=code,
        granted_at_utc=FIXED_NOW - timedelta(hours=1),
        expires_at_utc=expires_at if expires_at is not None else FIXED_NOW + timedelta(hours=2),
        revoked_at_utc=revoked_at,
        is_break_glass=is_break_glass,
        granted_by_user_id=grantor,
        reason_ref=reason_ref,
    )


class B3AbacTearLineDisclosureTests(unittest.TestCase):
    def test_abac_mac_allow_deny_expiry_revocation_compartments_self_grant_and_sod(self) -> None:
        res_secret = ResourceAttributes(
            resource_id="dossier:b3:secret",
            required_permission="metadata:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_ALFA", "OP_BETA"),
            require_all_compartments=True,
        )

        # Allow: valid role, rank, ALL required active compartments, non-admin.
        ok = evaluate_access(
            _subject(compartments=(_grant("OP_ALFA"), _grant("OP_BETA"))),
            res_secret,
            now_utc=FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
        )
        self.assertTrue(ok.allowed)
        self.assertEqual(ok.reason_code, "ALLOW")

        # Missing one compartment -> DENY_COMPARTMENT_MISSING (ALL mandatory).
        miss = evaluate_access(
            _subject(compartments=(_grant("OP_ALFA"),)),
            res_secret,
            now_utc=FIXED_NOW,
        )
        self.assertFalse(miss.allowed)
        self.assertEqual(miss.reason_code, "DENY_COMPARTMENT_MISSING")

        # Expired compartment -> DENY_COMPARTMENT_EXPIRED.
        exp_c = evaluate_access(
            _subject(
                compartments=(
                    _grant("OP_ALFA"),
                    _grant("OP_BETA", expires_at=FIXED_NOW - timedelta(seconds=1)),
                )
            ),
            res_secret,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(exp_c.reason_code, "DENY_COMPARTMENT_EXPIRED")

        # Revoked compartment -> DENY_COMPARTMENT_REVOKED.
        rev_c = evaluate_access(
            _subject(
                compartments=(
                    _grant("OP_ALFA"),
                    _grant("OP_BETA", revoked_at=FIXED_NOW - timedelta(seconds=1)),
                )
            ),
            res_secret,
            now_utc=FIXED_NOW,
        )
        self.assertEqual(rev_c.reason_code, "DENY_COMPARTMENT_REVOKED")

        # Expired token & inactive subject.
        self.assertEqual(
            evaluate_access(_subject(token_exp=FIXED_NOW - timedelta(seconds=1)), res_secret, now_utc=FIXED_NOW).reason_code,
            "DENY_CLAIMS_EXPIRED",
        )
        self.assertEqual(
            evaluate_access(_subject(active=False), res_secret, now_utc=FIXED_NOW).reason_code,
            "DENY_SUBJECT_INACTIVE",
        )

        # Self-grant prohibition (grantor == subject user_id).
        self_g = evaluate_access(
            _subject(compartments=(_grant("OP_ALFA", grantor=str(USER_UUID)), _grant("OP_BETA"))),
            res_secret,
            now_utc=FIXED_NOW,
        )
        self.assertFalse(self_g.allowed)
        self.assertEqual(self_g.reason_code, "DENY_COMPARTMENT_MISSING")

        # Invalid break-glass (unauthorized grantor).
        bad_bg = evaluate_access(
            _subject(
                compartments=(
                    _grant("OP_ALFA", grantor=str(UNAUTH_GRANTOR_UUID), is_break_glass=True),
                    _grant("OP_BETA"),
                )
            ),
            res_secret,
            now_utc=FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
        )
        self.assertFalse(bad_bg.allowed)
        self.assertEqual(bad_bg.reason_code, "DENY_INVALID_BREAK_GLASS")

        # Technical admin SoD on classified resource.
        sod = evaluate_access(
            _subject(role_id="administrator", is_technical_admin=True, clearance_rank=CLEARANCE_ULTRASSECRETO),
            res_secret,
            now_utc=FIXED_NOW,
        )
        self.assertFalse(sod.allowed)
        self.assertEqual(sod.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

        # Unknown role & permissive compartment flag rejected.
        self.assertEqual(
            evaluate_access(_subject(role_id="ghost_role"), res_secret, now_utc=FIXED_NOW).reason_code,
            "DENY_UNKNOWN_ROLE",
        )
        permissive_res = ResourceAttributes(
            resource_id="dossier:b3:perm",
            required_permission="metadata:read",
            clearance_rank=CLEARANCE_PUBLICO,
            required_compartments=("OP_ALFA",),
            require_all_compartments=False,
        )
        self.assertEqual(
            evaluate_access(_subject(), permissive_res, now_utc=FIXED_NOW).reason_code,
            "DENY_PERMISSIVE_POLICY_FORBIDDEN",
        )

    def test_unknown_policy_provider_unavailable_and_error_category_separation(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []

        # Unknown policy (resource=None) fails closed with audit.
        with self.assertRaises(PolicyDeniedError) as ctx_unreg:
            enforce_policy(
                subject=_subject(),
                resource=None,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_unreg.exception.reason_code, "DENY_UNREGISTERED_RESOURCE_POLICY")
        self.assertEqual(audit_events[-1][0], "ACCESS_DENIED")

        # classify_clearance_load_result separates PROVIDER_UNAVAILABLE / POLICY_DENIED / DATA_ERROR.
        _, cat_unconf, code_unconf = classify_clearance_load_result(
            ClearanceLoadResult(status=ClearanceProviderStatus.UNCONFIGURED),
            required_rank=CLEARANCE_RESERVADO,
        )
        self.assertEqual(cat_unconf, DisclosureErrorCategory.PROVIDER_UNAVAILABLE)
        self.assertEqual(code_unconf, CLEARANCE_PROVIDER_UNCONFIGURED)

        _, cat_unavail, _ = classify_clearance_load_result(
            ClearanceLoadResult(status=ClearanceProviderStatus.UNAVAILABLE, reason_code="CLEARANCE_DB_UNAVAILABLE"),
            required_rank=CLEARANCE_PUBLICO,
            allow_unconfigured_public_ceiling=True,
        )
        self.assertEqual(cat_unavail, DisclosureErrorCategory.PROVIDER_UNAVAILABLE)

        _, cat_not_found, _ = classify_clearance_load_result(
            ClearanceLoadResult(status=ClearanceProviderStatus.NOT_FOUND, reason_code="CLEARANCE_RECORD_NOT_FOUND"),
            required_rank=CLEARANCE_PUBLICO,
        )
        self.assertEqual(cat_not_found, DisclosureErrorCategory.POLICY_DENIED)

        _, cat_bad_rank, _ = classify_clearance_load_result(
            ClearanceLoadResult(status=ClearanceProviderStatus.CONFIGURED, clearance_rank=99),
            required_rank=CLEARANCE_PUBLICO,
        )
        self.assertEqual(cat_bad_rank, DisclosureErrorCategory.DATA_ERROR)

        # Unconfigured provider never fabricates PUBLICO via resolve_subject_claims default.
        unconf_subject = resolve_subject_claims(
            user_id=str(USER_UUID),
            role_id="analyst",
            active=True,
            token_expires_at_utc=VALID_EXP,
            clearance_provider=UnconfiguredClearanceProvider(),
        )
        self.assertFalse(unconf_subject.claims_valid)

    def test_parse_rows_valid_vs_disqualified_conflict_fails_closed(self) -> None:
        """Tests valid + policy-disqualified conflict strictly as fail-closed denial without editing _parse_rows."""
        valid_row = {
            "user_id": str(USER_UUID),
            "clearance_rank": CLEARANCE_RESERVADO,
            "compartment_code": "OP_VALID",
            "is_break_glass": False,
            "granted_by_user_id": str(GRANTOR_UUID),
            "reason_ref": "atribuicao-valida",
            "granted_at_utc": FIXED_NOW - timedelta(hours=1),
            "expires_at_utc": FIXED_NOW + timedelta(hours=2),
            "revoked_at_utc": None,
            "grantor_active": True,
        }
        disqualified_self_grant = {
            "user_id": str(USER_UUID),
            "clearance_rank": CLEARANCE_ULTRASSECRETO,
            "compartment_code": "OP_SELF",
            "is_break_glass": False,
            "granted_by_user_id": str(USER_UUID),  # self-grant
            "reason_ref": "tentativa-auto",
            "granted_at_utc": FIXED_NOW - timedelta(hours=1),
            "expires_at_utc": FIXED_NOW + timedelta(hours=2),
            "revoked_at_utc": None,
            "grantor_active": True,
        }
        disqualified_inactive_grantor = {
            **valid_row,
            "compartment_code": "OP_INACT",
            "grantor_active": False,
        }
        disqualified_unauth_bg = {
            **valid_row,
            "compartment_code": "OP_BG",
            "is_break_glass": True,
            "granted_by_user_id": str(UNAUTH_GRANTOR_UUID),
        }

        # Existing protected _parse_rows is NOT modified; confirm conflict guard strictly denies every mixed case.
        for bad_row in (disqualified_self_grant, disqualified_inactive_grantor, disqualified_unauth_bg):
            conflict_res = detect_policy_disqualified_clearance_conflict(
                [valid_row, bad_row],
                user_id=USER_UUID,
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            )
            self.assertIsNotNone(conflict_res)
            assert conflict_res is not None
            self.assertEqual(conflict_res.status, ClearanceProviderStatus.UNAVAILABLE)
            self.assertEqual(conflict_res.reason_code, CLEARANCE_POLICY_CONFLICT_DENIED)
            self.assertFalse(conflict_res.is_usable)
            self.assertIsNone(conflict_res.clearance_rank)
            self.assertEqual(conflict_res.compartments, ())

        # Clean valid-only row passes conflict guard (returns None -> no conflict).
        self.assertIsNone(
            detect_policy_disqualified_clearance_conflict(
                [valid_row],
                user_id=USER_UUID,
                authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            )
        )

        # Also assert untouched _parse_rows never elevates rank via self-grant.
        draft_provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
        )
        raw_res = draft_provider._parse_rows([valid_row, disqualified_self_grant], USER_UUID, "analyst")
        self.assertNotEqual(raw_res.clearance_rank, CLEARANCE_ULTRASSECRETO)

    def test_tear_line_anti_leakage_client_authority_block_and_synthetic_isolation(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        source_record: dict[str, Any] = {
            "dossier_id": "dos-b3-1",
            "title": "Resumo Público Autorizado",
            "classification_rank": CLEARANCE_SECRETO,
            "secret_ref": "vault://sinse/secret/key",
            "granted_by_user_id": str(GRANTOR_UUID),
            "password_hash": "argon2id$secret",
            "internal_notes": "nota ultra secreta",
            "details": {
                "public_summary": "Informação pública verificada.",
                "raw_payload": {"token_hash": "abc123SECRET"},
                "sensitive_id": "INT-9999",
            },
            "is_synthetic": True,
        }
        provider = InMemoryClearanceProvider(
            {str(USER_UUID): (CLEARANCE_SECRETO, (_grant("OP_ALFA"),), False)}
        )
        resource = ResourceAttributes(
            resource_id="dossier:b3:tear",
            required_permission="metadata:read",
            clearance_rank=CLEARANCE_PUBLICO,
            required_compartments=(),
        )

        # 1. Valid Tear-Line downgrade strips forbidden keys, classified fields, and keeps provenance.
        proj = disclose_record_with_tear_line(
            source_record,
            subject=_subject(compartments=(_grant("OP_ALFA"),)),
            resource=resource,
            origin_classification=CLEARANCE_SECRETO,
            target_classification=CLEARANCE_PUBLICO,
            release_authority=RELEASE_AUTH,
            server_is_synthetic=True,
            actor="analista.b3",
            ip="127.0.0.1",
            audit_writer=lambda *args: audit_events.append(args),
            clearance_provider=provider,
            policy_config=POLICY_CFG,
            allowed_fields=("dossier_id", "title", "details.public_summary"),
            field_classifications={"details.sensitive_id": CLEARANCE_SECRETO},
            correlation_id="corr-b3-tl-1",
            parent_correlation_id="corr-b3-orig",
            now_utc=FIXED_NOW,
        )
        as_dict = proj.to_dict()
        self.assertEqual(as_dict["origin_classification"], "SECRETO")
        self.assertEqual(as_dict["target_classification"], "PUBLICO")
        self.assertTrue(as_dict["is_synthetic"])
        self.assertEqual(
            as_dict["payload"],
            {
                "dossier_id": "dos-b3-1",
                "title": "Resumo Público Autorizado",
                "details": {"public_summary": "Informação pública verificada."},
            },
        )
        # Ensure zero sensitive leakage in serialized output OR audit trail.
        rendered_proj = str(as_dict)
        rendered_audit = str(audit_events)
        for secret in ("vault://sinse/secret/key", "argon2id$secret", "nota ultra secreta", "abc123SECRET", "INT-9999"):
            self.assertNotIn(secret, rendered_proj)
            self.assertNotIn(secret, rendered_audit)
        # Source record never mutated.
        self.assertIn("internal_notes", source_record)
        # Projection payload is deeply immutable.
        with self.assertRaises(TypeError):
            proj.payload["title"] = "tamper"  # type: ignore[index]

        # 2. Client-supplied authority/classification/provenance rejected with DATA_ERROR.
        for bad_client in (
            {"classification_level": "PUBLICO"},
            {"release_authority": RELEASE_AUTH},
            {"is_synthetic": False},
            {"provenance": "forged"},
        ):
            with self.assertRaises(DisclosureError) as ctx_cli:
                reject_client_authority_fields(bad_client)
            self.assertEqual(ctx_cli.exception.category, DisclosureErrorCategory.DATA_ERROR)
            self.assertEqual(ctx_cli.exception.error_code, CLIENT_AUTHORITY_OVERRIDE_FORBIDDEN)

        # 3. Synthetic/real mismatch rejected fail-closed.
        with self.assertRaises(DisclosureError) as ctx_mix:
            disclose_record_with_tear_line(
                {**source_record, "is_synthetic": False},
                subject=_subject(),
                resource=resource,
                origin_classification=CLEARANCE_SECRETO,
                target_classification=CLEARANCE_PUBLICO,
                release_authority=RELEASE_AUTH,
                server_is_synthetic=True,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                clearance_provider=provider,
                policy_config=POLICY_CFG,
                allowed_fields=("dossier_id",),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_mix.exception.error_code, SYNTHETIC_PROVENANCE_MISMATCH)

        # 4. Target > PUBLICO blocked with UnconfiguredClearanceProvider.
        with self.assertRaises(DisclosureError) as ctx_unconf:
            disclose_record_with_tear_line(
                source_record,
                subject=_subject(),
                resource=resource,
                origin_classification=CLEARANCE_SECRETO,
                target_classification=CLEARANCE_RESERVADO,
                release_authority=RELEASE_AUTH,
                server_is_synthetic=True,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                clearance_provider=UnconfiguredClearanceProvider(),
                policy_config=POLICY_CFG,
                allowed_fields=("dossier_id",),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_unconf.exception.category, DisclosureErrorCategory.PROVIDER_UNAVAILABLE)
        self.assertEqual(ctx_unconf.exception.error_code, CLEARANCE_PROVIDER_UNCONFIGURED)

        # 5. Unauthorized release authority & elevation above origin denied.
        with self.assertRaises(DisclosureError) as ctx_auth:
            disclose_record_with_tear_line(
                source_record,
                subject=_subject(),
                resource=resource,
                origin_classification=CLEARANCE_SECRETO,
                target_classification=CLEARANCE_PUBLICO,
                release_authority="AUTORIDADE_INVALIDA",
                server_is_synthetic=True,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                clearance_provider=provider,
                policy_config=POLICY_CFG,
                allowed_fields=("dossier_id",),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_auth.exception.category, DisclosureErrorCategory.POLICY_DENIED)

        # 6. Audit write failure fails closed with AUDIT_FAILED (503).
        def failing_audit(*_args: Any) -> None:
            raise RuntimeError("AUDIT_STORAGE_DOWN")

        with self.assertRaises(DisclosureError) as ctx_aud:
            disclose_record_with_tear_line(
                source_record,
                subject=_subject(),
                resource=resource,
                origin_classification=CLEARANCE_SECRETO,
                target_classification=CLEARANCE_PUBLICO,
                release_authority=RELEASE_AUTH,
                server_is_synthetic=True,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=failing_audit,
                clearance_provider=provider,
                policy_config=POLICY_CFG,
                allowed_fields=("dossier_id",),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_aud.exception.category, DisclosureErrorCategory.AUDIT_FAILED)
        self.assertEqual(ctx_aud.exception.http_status, 503)

    def test_dossier_minimized_disclosure_storage_guard_and_protected_matrix_counts(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        art_pub = build_dossier_artifact(
            artifact_id="art-pub",
            source="registo_publico:v1",
            artifact_type="documento",
            bucket=EvidenceBucket.FACT_CONFIRMED,
            classification_level=CLEARANCE_PUBLICO,
            provenance_date="2026-12-20T10:00:00Z",
            validation_state=ValidationState.VERIFIED,
            correlation_id="corr-b3-dos",
            server_is_synthetic=True,
            summary="Facto público.",
        )
        art_sec = build_dossier_artifact(
            artifact_id="art-sec",
            source="fonte_interna:v1",
            artifact_type="nota",
            bucket=EvidenceBucket.UNVERIFIED_CONTENT,
            classification_level=CLEARANCE_SECRETO,
            provenance_date="2026-12-20T12:00:00Z",
            validation_state=ValidationState.UNVERIFIED,
            correlation_id="corr-b3-dos",
            server_is_synthetic=True,
            summary="Nota secreta que nunca pode sair.",
        )
        node_a = GraphNode("n-a", "A", "entidade", "s1", CLEARANCE_PUBLICO, None, ValidationState.VERIFIED, "corr-b3-dos", True, ("art-pub",))
        node_b = GraphNode("n-b", "B", "doc", "s1", CLEARANCE_PUBLICO, None, ValidationState.VERIFIED, "corr-b3-dos", True, ("art-pub",))
        edge_ab = GraphEdge("e-ab", "n-a", "n-b", "referenciado_em", "art-pub", "art-pub", "s1", CLEARANCE_PUBLICO, ValidationState.VERIFIED, True)
        ev_pub = TimelineEvent("ev-pub", "n-a", "art-pub", "2026-12-20T10:00:00Z", "Pub", "s1", EvidenceBucket.FACT_CONFIRMED, CLEARANCE_PUBLICO, ValidationState.VERIFIED, "corr-b3-dos", True)
        rec = DossierRecord(
            dossier_id="dos-b3",
            title="Dossier B3",
            classification_level=CLEARANCE_SECRETO,
            validation_state=ValidationState.VERIFIED,
            correlation_id="corr-b3-dos",
            is_synthetic=True,
            artifacts=(art_pub, art_sec),
            graph_nodes=(node_a, node_b),
            graph_edges=(edge_ab,),
            timeline_events=(ev_pub,),
        )

        # Unconfigured provider retains > PUBLICO and strips internal classification_rank.
        minimized = disclose_dossier_minimized(
            rec,
            subject=_subject(clearance_rank=CLEARANCE_PUBLICO),
            actor="analista.b3",
            ip="127.0.0.1",
            audit_writer=lambda *args: audit_events.append(args),
            target_classification=CLEARANCE_PUBLICO,
            clearance_provider=UnconfiguredClearanceProvider(),
            now_utc=FIXED_NOW,
        )
        self.assertEqual(minimized["clearance_ceiling"], "PUBLICO")
        self.assertEqual(minimized["clearance_locked_reason"], CLEARANCE_PROVIDER_UNCONFIGURED)
        self.assertEqual(minimized["withheld_classified_items"], 1)
        self.assertNotIn("classification_rank", str(minimized))
        self.assertNotIn("Nota secreta que nunca pode sair.", str(minimized))

        # Requesting target > PUBLICO while unconfigured fails closed (503).
        with self.assertRaises(DisclosureError) as ctx_high:
            disclose_dossier_minimized(
                rec,
                subject=_subject(clearance_rank=CLEARANCE_SECRETO),
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                target_classification=CLEARANCE_SECRETO,
                clearance_provider=UnconfiguredClearanceProvider(),
                now_utc=FIXED_NOW,
            )
        self.assertEqual(ctx_high.exception.error_code, DISCLOSURE_ABOVE_PUBLICO_BLOCKED)
        self.assertEqual(ctx_high.exception.http_status, 503)

        # Storage guard fails closed with 503 DOSSIER_STORAGE_NOT_CONFIGURED.
        with self.assertRaises(DisclosureError) as ctx_store:
            require_approved_dossier_storage(
                dossier_repo=None,
                actor="analista.b3",
                ip="127.0.0.1",
                audit_writer=lambda *args: audit_events.append(args),
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx_store.exception.category, DisclosureErrorCategory.STORAGE_NOT_CONFIGURED)
        self.assertEqual(ctx_store.exception.error_code, DOSSIER_STORAGE_NOT_CONFIGURED)
        self.assertEqual(ctx_store.exception.http_status, 503)

        # Verify exact untouched protected invariants (29 protected / 38 total + UnconfiguredClearanceProvider).
        self.assertEqual(len(PROTECTED_RESOURCE_POLICIES), 29)
        self.assertEqual(len(ROUTE_ACCESS_MATRIX), 38)
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)
        # Ensure disclosure module remains pure stdlib (no fastapi/sqlalchemy/psycopg/urllib imports).
        disc_tree = ast.parse((ROOT / "backend" / "app" / "disclosure.py").read_text(encoding="utf-8"))
        forbidden_imports = {"fastapi", "sqlalchemy", "psycopg", "urllib", "http", "socket"}
        for node in ast.walk(disc_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden_imports)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden_imports)


if __name__ == "__main__":
    unittest.main()
