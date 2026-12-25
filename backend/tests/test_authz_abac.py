from __future__ import annotations

import copy
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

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
from app.security import ROLE_MATRIX  # noqa: E402
from app.tear_line import project_tear_line  # noqa: E402


class AuthzAbacAndTearLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base_now = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
        self.valid_token_exp = self.base_now + timedelta(minutes=30)
        self.authorized_grantors = ("director-1", "sec-officer-1")
        self.authorized_authorities = ("DIR-OPERACOES-01", "OFICIAL-DESCLASS-02")

    def test_allow_only_when_all_required_compartments_are_active(self) -> None:
        self.assertIn("documents:read", ROLE_MATRIX["analyst"][1])
        subject = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=self.base_now - timedelta(hours=2),
                    expires_at_utc=self.base_now + timedelta(hours=4),
                    granted_by_user_id="sec-officer-1",
                    reason_ref="CASO-2026-001",
                ),
                CompartmentGrant(
                    compartment_code="OP_BETA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                    reason_ref="CASO-2026-002",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        resource = ResourceAttributes(
            resource_id="doc-101",
            required_permission="documents:read",
            clearance_rank="SECRETO",
            required_compartments=("OP_ALPHA", "OP_BETA"),
        )

        decision = evaluate_access(subject, resource, now_utc=self.base_now)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason_code, "ALLOW")
        self.assertEqual(decision.matched_compartments, ("OP_ALPHA", "OP_BETA"))
        self.assertEqual(decision.effective_clearance_rank, CLEARANCE_SECRETO)
        self.assertEqual(decision.required_clearance_rank, CLEARANCE_SECRETO)
        self.assertTrue(all(decision.checks.values()))

    def test_partial_compartment_match_and_permissive_flag_are_denied(self) -> None:
        subject = SubjectClaims(
            user_id="analyst-2",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        resource = ResourceAttributes(
            resource_id="doc-102",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_ALPHA", "OP_BETA"),
        )
        decision = evaluate_access(subject, resource, now_utc=self.base_now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "DENY_COMPARTMENT_MISSING")
        self.assertEqual(decision.matched_compartments, ("OP_ALPHA",))

        permissive_resource = ResourceAttributes(
            resource_id="doc-102",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_ALPHA", "OP_BETA"),
            require_all_compartments=False,
        )
        permissive_decision = evaluate_access(
            subject, permissive_resource, now_utc=self.base_now
        )
        self.assertFalse(permissive_decision.allowed)
        self.assertEqual(
            permissive_decision.reason_code, "DENY_PERMISSIVE_POLICY_FORBIDDEN"
        )

    def test_deny_missing_compartment_even_with_rank_4(self) -> None:
        subject = SubjectClaims(
            user_id="analyst-rank4",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_OTHER",
                    granted_at_utc=self.base_now - timedelta(days=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        resource = ResourceAttributes(
            resource_id="doc-top-secret",
            required_permission="search:execute",
            clearance_rank=CLEARANCE_RESERVADO,
            required_compartments=("OP_SIGILO",),
        )

        decision = evaluate_access(subject, resource, now_utc=self.base_now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "DENY_COMPARTMENT_MISSING")
        self.assertTrue(decision.checks["rbac"])
        self.assertTrue(decision.checks["clearance_rank"])
        self.assertFalse(decision.checks["compartments"])

    def test_deny_rbac_even_with_rank_4_and_matching_compartment(self) -> None:
        self.assertNotIn("documents:read", ROLE_MATRIX["auditor"][1])
        subject = SubjectClaims(
            user_id="auditor-1",
            role_id="auditor",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        resource = ResourceAttributes(
            resource_id="doc-103",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_PUBLICO,
            required_compartments=("OP_ALPHA",),
        )

        decision = evaluate_access(subject, resource, now_utc=self.base_now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "DENY_RBAC_PERMISSION")
        self.assertFalse(decision.checks["rbac"])

    def test_break_glass_requires_authorized_grantor_justification_and_expiry(self) -> None:
        expires_at = self.base_now + timedelta(minutes=15)
        resource = ResourceAttributes(
            resource_id="doc-bg",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            required_compartments=("OP_EMERG",),
        )
        valid_bg = SubjectClaims(
            user_id="analyst-bg",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_EMERG",
                    granted_at_utc=self.base_now - timedelta(minutes=1),
                    expires_at_utc=expires_at,
                    is_break_glass=True,
                    granted_by_user_id="director-1",
                    reason_ref="INCIDENTE-42",
                ),
            ),
            token_expires_at_utc=self.base_now + timedelta(hours=1),
        )

        # Allowed before expiry when grantor is in authorized allowlist.
        before = evaluate_access(
            valid_bg,
            resource,
            now_utc=expires_at - timedelta(seconds=1),
            authorized_break_glass_grantors=self.authorized_grantors,
        )
        self.assertTrue(before.allowed)
        self.assertEqual(before.matched_compartments, ("OP_EMERG",))

        # Denied automatically at exact expiry timestamp.
        at_expiry = evaluate_access(
            valid_bg,
            resource,
            now_utc=expires_at,
            authorized_break_glass_grantors=self.authorized_grantors,
        )
        self.assertFalse(at_expiry.allowed)
        self.assertEqual(at_expiry.reason_code, "DENY_COMPARTMENT_EXPIRED")
        self.assertEqual(at_expiry.expired_compartments, ("OP_EMERG",))

        # Denied when authorized grantor allowlist is missing or excludes grantor.
        self.assertEqual(
            evaluate_access(valid_bg, resource, now_utc=self.base_now).reason_code,
            "DENY_INVALID_BREAK_GLASS",
        )
        self.assertEqual(
            evaluate_access(
                valid_bg,
                resource,
                now_utc=self.base_now,
                authorized_break_glass_grantors=("other-officer",),
            ).reason_code,
            "DENY_INVALID_BREAK_GLASS",
        )

        # Denied for indefinite break-glass, short reason, self-grant (case-insensitive), or missing grantor.
        for bad_grant in (
            CompartmentGrant(
                compartment_code="OP_EMERG",
                granted_at_utc=self.base_now - timedelta(minutes=1),
                expires_at_utc=None,
                is_break_glass=True,
                granted_by_user_id="director-1",
                reason_ref="INCIDENTE-43",
            ),
            CompartmentGrant(
                compartment_code="OP_EMERG",
                granted_at_utc=self.base_now - timedelta(minutes=1),
                expires_at_utc=expires_at,
                is_break_glass=True,
                granted_by_user_id="director-1",
                reason_ref="ok",
            ),
            CompartmentGrant(
                compartment_code="OP_EMERG",
                granted_at_utc=self.base_now - timedelta(minutes=1),
                expires_at_utc=expires_at,
                is_break_glass=True,
                granted_by_user_id="ANALYST-BG",
                reason_ref="INCIDENTE-44",
            ),
            CompartmentGrant(
                compartment_code="OP_EMERG",
                granted_at_utc=self.base_now - timedelta(minutes=1),
                expires_at_utc=expires_at,
                is_break_glass=True,
                granted_by_user_id=None,
                reason_ref="INCIDENTE-45",
            ),
        ):
            sub = SubjectClaims(
                user_id="analyst-bg",
                role_id="analyst",
                clearance_rank=CLEARANCE_ULTRASSECRETO,
                compartments=(bad_grant,),
                token_expires_at_utc=self.valid_token_exp,
            )
            dec = evaluate_access(
                sub,
                resource,
                now_utc=self.base_now,
                authorized_break_glass_grantors=("director-1", "analyst-bg"),
            )
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.reason_code, "DENY_INVALID_BREAK_GLASS")

        # Inconsistent expiry (<= granted_at_utc) fails closed.
        bad_time = SubjectClaims(
            user_id="analyst-bg",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_EMERG",
                    granted_at_utc=self.base_now,
                    expires_at_utc=self.base_now - timedelta(seconds=1),
                    is_break_glass=True,
                    granted_by_user_id="director-1",
                    reason_ref="INCIDENTE-46",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(
                bad_time,
                resource,
                now_utc=self.base_now,
                authorized_break_glass_grantors=self.authorized_grantors,
            ).reason_code,
            "DENY_COMPARTMENT_EXPIRED",
        )

    def test_revoked_inconsistent_and_self_granted_compartments_are_denied(self) -> None:
        resource = ResourceAttributes(
            resource_id="doc-delta",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_DELTA", "OP_EPSILON"),
        )
        revoked_subject = SubjectClaims(
            user_id="analyst-rev",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_DELTA",
                    granted_at_utc=self.base_now - timedelta(hours=3),
                    revoked_at_utc=self.base_now - timedelta(minutes=5),
                    granted_by_user_id="sec-officer-1",
                ),
                CompartmentGrant(
                    compartment_code="OP_EPSILON",
                    granted_at_utc=self.base_now - timedelta(hours=3),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        dec_rev = evaluate_access(revoked_subject, resource, now_utc=self.base_now)
        self.assertFalse(dec_rev.allowed)
        self.assertEqual(dec_rev.reason_code, "DENY_COMPARTMENT_REVOKED")
        self.assertEqual(dec_rev.matched_compartments, ("OP_EPSILON",))
        self.assertEqual(dec_rev.revoked_compartments, ("OP_DELTA",))

        inconsistent_rev = SubjectClaims(
            user_id="analyst-rev",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_DELTA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    revoked_at_utc=self.base_now - timedelta(hours=2),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(inconsistent_rev, resource, now_utc=self.base_now).reason_code,
            "DENY_COMPARTMENT_REVOKED",
        )

        self_granted = SubjectClaims(
            user_id="analyst-self",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_DELTA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="ANALYST-SELF",
                ),
                CompartmentGrant(
                    compartment_code="OP_EPSILON",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            token_expires_at_utc=self.valid_token_exp,
        )
        dec_self = evaluate_access(self_granted, resource, now_utc=self.base_now)
        self.assertFalse(dec_self.allowed)
        self.assertEqual(dec_self.reason_code, "DENY_COMPARTMENT_MISSING")

    def test_separation_of_duties_for_technical_admin(self) -> None:
        admin = SubjectClaims(
            user_id="admin-1",
            role_id="administrator",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_ALPHA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                ),
            ),
            is_technical_admin=False,  # Cannot bypass SoD for administrator role.
            token_expires_at_utc=self.valid_token_exp,
        )
        classified_doc = ResourceAttributes(
            resource_id="doc-res",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_RESERVADO,
            required_compartments=("OP_ALPHA",),
        )
        public_status = ResourceAttributes(
            resource_id="sys-health",
            required_permission="system:read",
            clearance_rank=CLEARANCE_PUBLICO,
        )

        denied = evaluate_access(admin, classified_doc, now_utc=self.base_now)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

        allowed_public = evaluate_access(admin, public_status, now_utc=self.base_now)
        self.assertTrue(allowed_public.allowed)
        self.assertEqual(allowed_public.reason_code, "ALLOW")

        analyst_flagged_tech = SubjectClaims(
            user_id="dual-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            is_technical_admin=True,
            compartments=admin.compartments,
            token_expires_at_utc=self.valid_token_exp,
        )
        denied_dual = evaluate_access(
            analyst_flagged_tech, classified_doc, now_utc=self.base_now
        )
        self.assertFalse(denied_dual.allowed)
        self.assertEqual(denied_dual.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

    def test_fail_closed_on_invalid_missing_or_expired_claims_and_role_matrix(self) -> None:
        res = ResourceAttributes(
            resource_id="doc-pub",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_PUBLICO,
        )
        valid_sub = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            token_expires_at_utc=self.valid_token_exp,
        )

        # Missing token expiry fails closed.
        missing_exp = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            token_expires_at_utc=None,
        )
        self.assertEqual(
            evaluate_access(missing_exp, res, now_utc=self.base_now).reason_code,
            "DENY_MISSING_CLAIMS_EXPIRY",
        )
        # Naive clock
        naive_now = datetime(2026, 12, 25, 12, 0, 0)
        self.assertEqual(
            evaluate_access(valid_sub, res, now_utc=naive_now).reason_code,
            "DENY_INVALID_CLOCK",
        )
        # Bool rank rejected (bool is subclass of int in Python)
        bool_rank = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=True,  # type: ignore[arg-type]
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(bool_rank, res, now_utc=self.base_now).reason_code,
            "DENY_INVALID_SUBJECT_CLAIMS",
        )
        # Out-of-range rank
        bad_rank = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=5,
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(bad_rank, res, now_utc=self.base_now).reason_code,
            "DENY_INVALID_SUBJECT_CLAIMS",
        )
        # Expired token claim
        expired_tok = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            token_expires_at_utc=self.base_now - timedelta(seconds=1),
        )
        self.assertEqual(
            evaluate_access(expired_tok, res, now_utc=self.base_now).reason_code,
            "DENY_CLAIMS_EXPIRED",
        )
        # Invalid claims flag
        invalid_sub = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            claims_valid=False,
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(invalid_sub, res, now_utc=self.base_now).reason_code,
            "DENY_INVALID_SUBJECT_CLAIMS",
        )
        # Unknown role
        unknown_role = SubjectClaims(
            user_id="u-9",
            role_id="superuser",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            token_expires_at_utc=self.valid_token_exp,
        )
        self.assertEqual(
            evaluate_access(unknown_role, res, now_utc=self.base_now).reason_code,
            "DENY_UNKNOWN_ROLE",
        )
        # Malformed role_matrix (string permissions would otherwise allow substring match).
        bad_matrix = {"analyst": ("Analista", "documents:read")}
        self.assertEqual(
            evaluate_access(
                valid_sub,
                res,
                now_utc=self.base_now,
                role_matrix=bad_matrix,  # type: ignore[arg-type]
            ).reason_code,
            "DENY_INVALID_ROLE_MATRIX",
        )

    def test_tear_line_default_deny_nested_lists_and_immutability(self) -> None:
        original = {
            "id": "REC-01",
            "summary": "Síntese operacional",
            "secret_note": "NÃO DIVULGAR",
            "is_synthetic": False,
            "details": {
                "region": "Luanda",
                "source_channel": "FONTE-HUM-99",
                "raw_coordinates": [-8.838, 13.234],
            },
            "events": [
                {
                    "type": "deslocacao",
                    "area": "Viana",
                    "agent_code": "AGT-007",
                }
            ],
            "nested_groups": [[{"label": "ok", "cipher": "XYZ"}]],
            "tags": ["prioridade"],
        }
        snapshot_before = copy.deepcopy(original)

        projection = project_tear_line(
            original,
            origin_classification="SECRETO",
            target_classification="RESERVADO",
            release_authority="DIR-OPERACOES-01",
            authorized_authorities=self.authorized_authorities,
            allowed_fields=(
                "id",
                "summary",
                "is_synthetic",
                "details.region",
                "events.type",
                "events.area",
                "nested_groups.label",
                "tags",
            ),
            redact_fields=("details.raw_coordinates",),
            field_classifications={"details.source_channel": "SECRETO"},
            correlation_id="corr-child-02",
            parent_correlation_id="corr-origin-01",
            is_synthetic=False,
            projected_at_utc=self.base_now,
        )

        # Source record is completely untouched.
        self.assertEqual(original, snapshot_before)
        # Real data stays real.
        self.assertFalse(projection.is_synthetic)
        # Provenance & redaction trail recorded cleanly.
        self.assertEqual(projection.correlation_id, "corr-child-02")
        self.assertEqual(projection.parent_correlation_id, "corr-origin-01")
        self.assertEqual(projection.origin_classification, "SECRETO")
        self.assertEqual(projection.target_classification, "RESERVADO")
        self.assertEqual(projection.release_authority, "DIR-OPERACOES-01")
        self.assertEqual(
            projection.redacted_fields,
            (
                "details.raw_coordinates",
                "details.source_channel",
                "events.agent_code",
                "nested_groups.cipher",
                "secret_note",
            ),
        )
        self.assertNotIn("secret_note", projection.payload)
        self.assertNotIn("raw_coordinates", projection.payload["details"])
        self.assertNotIn("source_channel", projection.payload["details"])
        self.assertNotIn("agent_code", projection.payload["events"][0])
        self.assertNotIn("cipher", projection.payload["nested_groups"][0][0])
        self.assertEqual(projection.payload["details"]["region"], "Luanda")
        self.assertEqual(projection.payload["events"][0]["area"], "Viana")
        self.assertEqual(projection.payload["nested_groups"][0][0]["label"], "ok")

        # Mutating returned projection export does not affect original or stored payload.
        exported = projection.to_dict()
        exported["payload"]["tags"].append("mutado")
        exported["payload"]["events"][0]["area"] = "alterado"
        self.assertEqual(original["tags"], ["prioridade"])
        self.assertEqual(original["events"][0]["area"], "Viana")
        self.assertEqual(projection.payload["tags"], ("prioridade",))
        self.assertEqual(projection.payload["events"][0]["area"], "Viana")

    def test_tear_line_fails_closed_on_missing_or_contradictory_rules(self) -> None:
        record = {
            "id": "REC-02",
            "is_synthetic": False,
            "details": {"region": "Benguela", "secret": "TOP"},
        }

        # No release rule at all.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
            )

        # field_classifications missing a nested leaf fails closed.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                field_classifications={
                    "id": "PUBLICO",
                    "is_synthetic": "PUBLICO",
                    "details.region": "RESERVADO",
                    # details.secret omitted -> ambiguous/denied
                },
            )

        # Contradictory allow + high classification.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id", "details.secret"),
                field_classifications={"details.secret": "SECRETO"},
            )

        # Contradictory allow + redact.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id", "details.region"),
                redact_fields=("details.region",),
            )

        # Invented / unauthorized release authority.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="AUTORIDADE-INVENTADA",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id",),
            )

        # Classification upgrade prohibited.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="PUBLICO",
                target_classification="SECRETO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id",),
            )

        # Cannot flip real data to synthetic.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id", "is_synthetic"),
                is_synthetic=True,
            )

        # Blank parent_correlation_id or correlation_id rejected.
        with self.assertRaises(ValueError):
            project_tear_line(
                record,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="DIR-OPERACOES-01",
                authorized_authorities=self.authorized_authorities,
                allowed_fields=("id",),
                parent_correlation_id="   ",
            )


if __name__ == "__main__":
    unittest.main()
