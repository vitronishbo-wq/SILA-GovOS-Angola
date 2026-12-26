"""Unit tests for ADR-0001 Alternative C in SqlAlchemyDraftClearanceProvider._parse_rows."""
from __future__ import annotations

import json
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.authz_abac import (  # noqa: E402
    CLEARANCE_RESERVADO,
    CLEARANCE_SECRETO,
    CLEARANCE_ULTRASSECRETO,
)
from app.clearance_provider import (  # noqa: E402
    AUDIT_LOG_FAILED_CODE,
    CLEARANCE_POLICY_ROW_REJECTED_EVENT,
    ClearanceAuditError,
    ClearanceProviderStatus,
    SqlAlchemyDraftClearanceProvider,
    UnconfiguredClearanceProvider,
    activate_clearance_provider,
)

FIXED_NOW = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)
USER_UUID = uuid.UUID("11111111-1111-4111-8111-111111111111")
OTHER_USER_UUID = uuid.UUID("22222222-2222-4222-8222-222222222222")
GRANTOR_UUID = uuid.UUID("33333333-3333-4333-8333-333333333333")
UNAUTH_GRANTOR_UUID = uuid.UUID("44444444-4444-4444-8444-444444444444")


def _base_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "user_id": str(USER_UUID),
        "clearance_rank": CLEARANCE_RESERVADO,
        "compartment_code": "OP_VALID",
        "is_break_glass": False,
        "granted_by_user_id": str(GRANTOR_UUID),
        "reason_ref": "OFICIO-2026-001",
        "granted_at_utc": FIXED_NOW - timedelta(hours=1),
        "expires_at_utc": FIXED_NOW + timedelta(hours=2),
        "revoked_at_utc": None,
        "grantor_active": True,
    }
    row.update(overrides)
    return row


class Adr0001ClearanceParseRowsTests(unittest.TestCase):
    def test_valid_rows_configure_clearance_without_rejection_audit(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det)),
        )
        rows = [
            _base_row(clearance_rank=CLEARANCE_RESERVADO, compartment_code="OP_ALPHA"),
            _base_row(clearance_rank=CLEARANCE_SECRETO, compartment_code="OP_BETA"),
        ]
        result = provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(result.status, ClearanceProviderStatus.CONFIGURED)
        self.assertEqual(result.clearance_rank, CLEARANCE_SECRETO)
        self.assertEqual({g.compartment_code for g in result.compartments}, {"OP_ALPHA", "OP_BETA"})
        self.assertEqual(audit_events, [])

    def test_structural_error_aborts_fail_closed_even_with_valid_and_policy_rows(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det)),
        )
        valid_row = _base_row(clearance_rank=CLEARANCE_RESERVADO, compartment_code="OP_VALID")
        self_grant_row = _base_row(
            clearance_rank=CLEARANCE_ULTRASSECRETO,
            compartment_code="OP_SELF",
            granted_by_user_id=str(USER_UUID),
        )
        structural_cases = {
            "bad_rank": _base_row(clearance_rank=99),
            "naive_granted": _base_row(granted_at_utc=datetime(2026, 12, 25, 11, 0, 0)),
            "corrupt_expires": _base_row(expires_at_utc="invalid-ts"),
            "expires_before_grant": _base_row(expires_at_utc=FIXED_NOW - timedelta(hours=2)),
            "corrupt_revoked": _base_row(revoked_at_utc="bad-rev"),
            "bad_compartment": _base_row(compartment_code="invalid!!"),
            "short_reason": _base_row(reason_ref="abc"),
            "missing_grantor": _base_row(granted_by_user_id=None),
            "non_bool_break_glass": _base_row(is_break_glass="false"),
            "malformed_user_id": _base_row(user_id="not-a-uuid"),
        }
        for label, bad_row in structural_cases.items():
            with self.subTest(case=label):
                audit_events.clear()
                result = provider._parse_rows([valid_row, self_grant_row, bad_row], USER_UUID, "analyst")
                self.assertEqual(result.status, ClearanceProviderStatus.UNAVAILABLE)
                self.assertEqual(result.reason_code, "CLEARANCE_INTEGRITY_ERROR")
                self.assertIsNone(result.clearance_rank)
                self.assertEqual(result.compartments, ())
                self.assertEqual(audit_events, [])

    def test_policy_conflict_rejects_rows_and_emits_mandatory_audit(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det)),
        )
        rows = [
            _base_row(clearance_rank=CLEARANCE_RESERVADO, compartment_code="OP_VALID"),
            _base_row(
                clearance_rank=CLEARANCE_ULTRASSECRETO,
                compartment_code="OP_SELF",
                granted_by_user_id=str(USER_UUID),
                reason_ref="SECRET_TOKEN_SELF",
            ),
            _base_row(
                clearance_rank=CLEARANCE_ULTRASSECRETO,
                compartment_code="OP_INACTIVE",
                grantor_active=False,
                reason_ref="SECRET_TOKEN_INACTIVE",
            ),
            _base_row(
                clearance_rank=CLEARANCE_ULTRASSECRETO,
                compartment_code="OP_BG_UNAUTH",
                is_break_glass=True,
                granted_by_user_id=str(UNAUTH_GRANTOR_UUID),
                reason_ref="SECRET_TOKEN_BG_UNAUTH",
            ),
            _base_row(
                clearance_rank=CLEARANCE_ULTRASSECRETO,
                compartment_code="OP_BG_NO_EXP",
                is_break_glass=True,
                expires_at_utc=None,
                reason_ref="SECRET_TOKEN_BG_NO_EXP",
            ),
        ]
        result = provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(result.status, ClearanceProviderStatus.CONFIGURED)
        self.assertEqual(result.clearance_rank, CLEARANCE_RESERVADO)
        self.assertEqual({g.compartment_code for g in result.compartments}, {"OP_VALID"})

        self.assertEqual(len(audit_events), 1)
        event, actor, outcome, ip, detail_raw = audit_events[0]
        self.assertEqual(event, CLEARANCE_POLICY_ROW_REJECTED_EVENT)
        self.assertEqual(actor, f"user:{str(USER_UUID).lower()}")
        self.assertEqual(outcome, "DENIED")
        self.assertEqual(ip, "internal")
        self.assertNotIn("SECRET_TOKEN", detail_raw)
        self.assertNotIn("OP_SELF", detail_raw)

        detail = json.loads(detail_raw)
        self.assertEqual(detail["user_id"], str(USER_UUID).lower())
        self.assertEqual(detail["policy_rejected_rows"], 4)
        self.assertEqual(
            detail["rejection_reasons"],
            [
                "BREAK_GLASS_MISSING_EXPIRY",
                "BREAK_GLASS_UNAUTHORIZED",
                "INACTIVE_GRANTOR",
                "SELF_GRANT",
            ],
        )

    def test_policy_rejected_only_rows_fail_closed_and_audit(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det)),
        )
        rows = [
            _base_row(granted_by_user_id=str(USER_UUID), compartment_code="OP_SELF"),
        ]
        result = provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(result.status, ClearanceProviderStatus.UNAVAILABLE)
        self.assertEqual(result.reason_code, "CLEARANCE_INTEGRITY_ERROR")
        self.assertEqual(result.compartments, ())
        self.assertEqual(len(audit_events), 1)
        self.assertEqual(audit_events[0][0], CLEARANCE_POLICY_ROW_REJECTED_EVENT)

    def test_audit_writer_failure_raises_503_audit_log_failed(self) -> None:
        def broken_writer(*_args: str) -> None:
            raise OSError("audit_events unavailable")

        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=broken_writer,
        )
        rows = [
            _base_row(clearance_rank=CLEARANCE_RESERVADO, compartment_code="OP_VALID"),
            _base_row(clearance_rank=CLEARANCE_ULTRASSECRETO, granted_by_user_id=str(USER_UUID)),
        ]
        with self.assertRaises(ClearanceAuditError) as ctx:
            provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.code, AUDIT_LOG_FAILED_CODE)

    def test_audit_writer_does_not_swallow_keyboard_interrupt(self) -> None:
        def interrupt_writer(*_args: str) -> None:
            raise KeyboardInterrupt()

        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=interrupt_writer,
        )
        rows = [
            _base_row(clearance_rank=CLEARANCE_RESERVADO, compartment_code="OP_VALID"),
            _base_row(clearance_rank=CLEARANCE_ULTRASSECRETO, granted_by_user_id=str(USER_UUID)),
        ]
        with self.assertRaises(KeyboardInterrupt):
            provider._parse_rows(rows, USER_UUID, "analyst")

    def test_unrelated_subject_policy_rejection_is_isolated(self) -> None:
        audit_events: list[tuple[str, str, str, str, str]] = []
        provider = SqlAlchemyDraftClearanceProvider(
            session_factory=None,
            clock=lambda: FIXED_NOW,
            authorized_break_glass_grantors=(str(GRANTOR_UUID),),
            audit_writer=lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det)),
        )
        rows = [
            _base_row(user_id=str(USER_UUID), clearance_rank=CLEARANCE_RESERVADO),
            _base_row(user_id=str(OTHER_USER_UUID), grantor_active=False),
        ]
        result = provider._parse_rows(rows, USER_UUID, "analyst")
        self.assertEqual(result.status, ClearanceProviderStatus.CONFIGURED)
        self.assertEqual(result.clearance_rank, CLEARANCE_RESERVADO)
        self.assertEqual(audit_events, [])

    def test_default_provider_stays_unconfigured_and_factory_forwards_audit_writer(self) -> None:
        self.assertIsInstance(activate_clearance_provider(), UnconfiguredClearanceProvider)
        audit_events: list[tuple[str, str, str, str, str]] = []
        writer = lambda ev, act, out, ip, det: audit_events.append((ev, act, out, ip, det))  # noqa: E731
        provider = activate_clearance_provider(
            "sqlalchemy-draft-0004",
            schema_0004_approved=True,
            session_factory=lambda: None,
            audit_writer=writer,
        )
        assert isinstance(provider, SqlAlchemyDraftClearanceProvider)
        provider._parse_rows(
            [_base_row(), _base_row(grantor_active=False)],
            USER_UUID,
            "analyst",
        )
        self.assertEqual(len(audit_events), 1)
        self.assertEqual(audit_events[0][0], CLEARANCE_POLICY_ROW_REJECTED_EVENT)


if __name__ == "__main__":
    unittest.main()
