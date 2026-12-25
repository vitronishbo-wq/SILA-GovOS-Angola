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

    def test_allow_intersection_rbac_clearance_and_compartment(self) -> None:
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
                    compartment_code="OP_GAMMA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="sec-officer-1",
                    reason_ref="CASO-2026-002",
                ),
            ),
            token_expires_at_utc=self.base_now + timedelta(minutes=30),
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
        self.assertEqual(decision.matched_compartments, ("OP_ALPHA",))
        self.assertEqual(decision.effective_clearance_rank, CLEARANCE_SECRETO)
        self.assertEqual(decision.required_clearance_rank, CLEARANCE_SECRETO)
        self.assertTrue(all(decision.checks.values()))

    def test_require_all_compartments_denies_partial_intersection(self) -> None:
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
        )
        resource = ResourceAttributes(
            resource_id="doc-102",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_ALPHA", "OP_BETA"),
            require_all_compartments=True,
        )

        decision = evaluate_access(subject, resource, now_utc=self.base_now)
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason_code, "DENY_COMPARTMENT_MISSING")
        self.assertEqual(decision.matched_compartments, ("OP_ALPHA",))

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

    def test_break_glass_expiration_with_injectable_clock(self) -> None:
        expires_at = self.base_now + timedelta(minutes=15)
        subject = SubjectClaims(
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
        )
        resource = ResourceAttributes(
            resource_id="doc-bg",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            required_compartments=("OP_EMERG",),
        )

        before = evaluate_access(
            subject, resource, now_utc=expires_at - timedelta(seconds=1)
        )
        self.assertTrue(before.allowed)
        self.assertEqual(before.matched_compartments, ("OP_EMERG",))

        at_expiry = evaluate_access(subject, resource, now_utc=expires_at)
        self.assertFalse(at_expiry.allowed)
        self.assertEqual(at_expiry.reason_code, "DENY_COMPARTMENT_EXPIRED")
        self.assertEqual(at_expiry.expired_compartments, ("OP_EMERG",))

        # Break-glass without explicit expiry fails closed.
        indefinite_bg = SubjectClaims(
            user_id="analyst-bg",
            role_id="analyst",
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_EMERG",
                    granted_at_utc=self.base_now - timedelta(minutes=1),
                    expires_at_utc=None,
                    is_break_glass=True,
                    granted_by_user_id="director-1",
                    reason_ref="INCIDENTE-43",
                ),
            ),
        )
        denied_indefinite = evaluate_access(
            indefinite_bg, resource, now_utc=self.base_now
        )
        self.assertFalse(denied_indefinite.allowed)
        self.assertEqual(denied_indefinite.reason_code, "DENY_COMPARTMENT_EXPIRED")

    def test_revoked_and_self_granted_compartments_are_denied(self) -> None:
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
            ),
        )
        resource = ResourceAttributes(
            resource_id="doc-delta",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_SECRETO,
            required_compartments=("OP_DELTA",),
        )
        dec_rev = evaluate_access(revoked_subject, resource, now_utc=self.base_now)
        self.assertFalse(dec_rev.allowed)
        self.assertEqual(dec_rev.reason_code, "DENY_COMPARTMENT_REVOKED")

        self_granted = SubjectClaims(
            user_id="analyst-self",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
            compartments=(
                CompartmentGrant(
                    compartment_code="OP_DELTA",
                    granted_at_utc=self.base_now - timedelta(hours=1),
                    granted_by_user_id="analyst-self",
                ),
            ),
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
        )
        denied_dual = evaluate_access(
            analyst_flagged_tech, classified_doc, now_utc=self.base_now
        )
        self.assertFalse(denied_dual.allowed)
        self.assertEqual(denied_dual.reason_code, "DENY_SOD_TECHNICAL_ADMIN")

    def test_fail_closed_on_invalid_or_expired_claims(self) -> None:
        res = ResourceAttributes(
            resource_id="doc-pub",
            required_permission="documents:read",
            clearance_rank=CLEARANCE_PUBLICO,
        )
        valid_sub = SubjectClaims(
            user_id="analyst-1",
            role_id="analyst",
            clearance_rank=CLEARANCE_SECRETO,
        )

        # Naive clock
        naive_now = datetime(2026, 12, 25, 12, 0, 0)
        self.assertEqual(
            evaluate_access(valid_sub, res, now_utc=naive_now).reason_code,
            "DENY_INVALID_CLOCK",
        )
        # Bool rank rejected (bool is subclass of int in Python)
        bool_rank = SubjectClaims(
            user_id="analyst-1", role_id="analyst", clearance_rank=True  # type: ignore[arg-type]
        )
        self.assertEqual(
            evaluate_access(bool_rank, res, now_utc=self.base_now).reason_code,
            "DENY_INVALID_SUBJECT_CLAIMS",
        )
        # Out-of-range rank
        bad_rank = SubjectClaims(
            user_id="analyst-1", role_id="analyst", clearance_rank=5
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
        )
        self.assertEqual(
            evaluate_access(invalid_sub, res, now_utc=self.base_now).reason_code,
            "DENY_INVALID_SUBJECT_CLAIMS",
        )
        # Unknown role
        unknown_role = SubjectClaims(
            user_id="u-9", role_id="superuser", clearance_rank=CLEARANCE_ULTRASSECRETO
        )
        self.assertEqual(
            evaluate_access(unknown_role, res, now_utc=self.base_now).reason_code,
            "DENY_UNKNOWN_ROLE",
        )

    def test_tear_line_projection_read_only_and_real_data_flag(self) -> None:
        original = {
            "id": "REC-01",
            "summary": "Síntese operacional",
            "details": {
                "region": "Luanda",
                "source_channel": "FONTE-HUM-99",
                "raw_coordinates": [-8.838, 13.234],
            },
            "tags": ["prioridade"],
        }
        snapshot_before = copy.deepcopy(original)

        projection = project_tear_line(
            original,
            origin_classification="SECRETO",
            target_classification="RESERVADO",
            release_authority="DIR-OPERACOES-01",
            redact_fields=("details.raw_coordinates",),
            field_classifications={"details.source_channel": "SECRETO"},
            correlation_id="corr-child-02",
            parent_correlation_id="corr-origin-01",
            is_synthetic=False,
            projected_at_utc=self.base_now,
        )

        # Source record is untouched.
        self.assertEqual(original, snapshot_before)
        # Real data never flips to synthetic.
        self.assertFalse(projection.is_synthetic)
        # Provenance & redaction trail recorded cleanly.
        self.assertEqual(projection.correlation_id, "corr-child-02")
        self.assertEqual(projection.parent_correlation_id, "corr-origin-01")
        self.assertEqual(projection.origin_classification, "SECRETO")
        self.assertEqual(projection.target_classification, "RESERVADO")
        self.assertEqual(projection.release_authority, "DIR-OPERACOES-01")
        self.assertEqual(
            projection.redacted_fields,
            ("details.raw_coordinates", "details.source_channel"),
        )
        self.assertNotIn("raw_coordinates", projection.payload["details"])
        self.assertNotIn("source_channel", projection.payload["details"])
        self.assertEqual(projection.payload["details"]["region"], "Luanda")

        # Mutating returned projection copy does not affect original or stored payload.
        exported = projection.to_dict()
        exported["payload"]["tags"].append("mutado")
        self.assertEqual(original["tags"], ["prioridade"])
        self.assertEqual(projection.payload["tags"], ["prioridade"])

        # Illegal upgrade and missing release authority fail closed.
        with self.assertRaises(ValueError):
            project_tear_line(
                original,
                origin_classification="PUBLICO",
                target_classification="SECRETO",
                release_authority="DIR-01",
            )
        with self.assertRaises(ValueError):
            project_tear_line(
                original,
                origin_classification="SECRETO",
                target_classification="RESERVADO",
                release_authority="   ",
            )


if __name__ == "__main__":
    unittest.main()
