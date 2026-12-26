from __future__ import annotations

import ast
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.authz_abac import CLEARANCE_PUBLICO  # noqa: E402
from app.connectors.osint_providers import (  # noqa: E402
    OSINT_PROVIDERS,
    OsintSettings,
    RdapNetworkProvider,
)
from app.connectors.osint_triage_service import (  # noqa: E402
    TRIAGE_MUTATION_DISABLED,
    TRIAGE_STORAGE_NOT_CONFIGURED,
    TriageStorageNotConfiguredError,
    build_osint_registry,
    execute_osint_provider_query,
    execute_triage_mutation_blocked,
    get_osint_providers_status,
    get_triage_queue_status,
)
from app.connectors.service import AuditPersistenceError, ConnectorValidationError  # noqa: E402
from app.pep import (  # noqa: E402
    OSINT_RESOURCE_POLICIES,
    PROTECTED_RESOURCE_POLICIES,
    ROUTE_ACCESS_MATRIX,
    PolicyDeniedError,
    resolve_subject_claims,
)

FIXED_NOW = datetime(2026, 12, 25, 17, 30, 0, tzinfo=timezone.utc)
FIXED_CLOCK = lambda: FIXED_NOW.isoformat()
VALID_EXP = FIXED_NOW + timedelta(hours=1)


def _valid_subject(role_id: str = "analyst") -> Any:
    return resolve_subject_claims(
        user_id=f"{role_id}-1",
        role_id=role_id,
        active=True,
        token_expires_at_utc=VALID_EXP,
        clearance_provider=None,
        allow_unconfigured_public_baseline=True,
    )


class OsintTriageIntegrationTests(unittest.TestCase):
    def test_defaults_fail_closed_separate_mode_health_provenance_and_never_claim_ligado(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        registry = build_osint_registry(env={})
        self.assertFalse(registry.settings.live_enabled)
        self.assertEqual(registry.ids(), OSINT_PROVIDERS)

        items = get_osint_providers_status(
            registry,
            subject=_valid_subject("analyst"),
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=audit,
            audit_on_allow=False,
            now_utc=FIXED_NOW,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(len(items), 4)
        for item in items:
            self.assertEqual(item["mode"], "disabled")
            self.assertEqual(item["health"], "INDISPONIVEL")
            self.assertEqual(item["error_code"], "OSINT_LIVE_DISABLED")
            self.assertFalse(item["live_enabled"])
            self.assertFalse(item["live_probe_verified"])
            self.assertFalse(item["is_synthetic"])
            prov = item["provenance"]
            self.assertEqual(prov["checked_at_utc"], FIXED_NOW.isoformat())
            self.assertIsNone(prov["last_probe_at_utc"])
            self.assertFalse(prov["live_probe_verified"])
            self.assertTrue(prov["endpoint_valid"])

        # Even with OSINT_LIVE_ENABLED=true, status never claims LIGADO without verified probe.
        live_registry = build_osint_registry(
            env={"OSINT_LIVE_ENABLED": "true", "OSINT_USER_AGENT": "SINSE-Test/1.0"}
        )
        live_items = get_osint_providers_status(
            live_registry,
            subject=_valid_subject("analyst"),
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=audit,
            audit_on_allow=False,
            now_utc=FIXED_NOW,
            clock=FIXED_CLOCK,
        )
        for item in live_items:
            self.assertEqual(item["mode"], "live")
            self.assertEqual(item["health"], "INDISPONIVEL")
            self.assertEqual(item["error_code"], "CONNECTIVITY_NOT_VERIFIED")
            self.assertFalse(item["live_probe_verified"])

    def test_pep_denials_missing_subject_unknown_provider_and_audit_failure(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        def failing_audit(_ev: str, _act: str, _out: str, _ip: str, _det: str) -> None:
            raise RuntimeError("DB_AUDIT_DOWN")

        registry = build_osint_registry(env={})

        # Missing subject fails closed with ACCESS_DENIED audit.
        with self.assertRaises(PolicyDeniedError) as ctx_missing:
            get_osint_providers_status(
                registry,
                subject=None,
                actor="anon",
                ip="127.0.0.1",
                audit_writer=audit,
            )
        self.assertEqual(ctx_missing.exception.reason_code, "DENY_MISSING_SUBJECT_CLAIMS")

        # Auditor lacks search:execute -> denied by PEP.
        with self.assertRaises(PolicyDeniedError):
            execute_osint_provider_query(
                registry,
                provider_id="rdap_network",
                query="example.com",
                limit=5,
                actor="auditor.sinse",
                ip="127.0.0.1",
                subject=_valid_subject("auditor"),
                audit_writer=audit,
            )

        # Unknown provider rejected before dispatch.
        with self.assertRaises(ConnectorValidationError):
            execute_osint_provider_query(
                registry,
                provider_id="unregistered_source",
                query="example.com",
                limit=5,
                actor="analista.sinse",
                ip="127.0.0.1",
                subject=_valid_subject("analyst"),
                audit_writer=audit,
            )

        # Expired claims fail closed with DENY_CLAIMS_EXPIRED.
        with self.assertRaises(PolicyDeniedError) as ctx_exp:
            get_osint_providers_status(
                registry,
                subject=_valid_subject("analyst"),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                now_utc=VALID_EXP + timedelta(seconds=1),
            )
        self.assertEqual(ctx_exp.exception.reason_code, "DENY_CLAIMS_EXPIRED")

        # Audit persistence failure on status and query fails closed (AuditPersistenceError).
        with self.assertRaises(AuditPersistenceError):
            get_osint_providers_status(
                registry,
                subject=_valid_subject("analyst"),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=failing_audit,
                audit_on_allow=True,
                now_utc=FIXED_NOW,
            )

        with self.assertRaises(AuditPersistenceError):
            execute_osint_provider_query(
                registry,
                provider_id="rdap_network",
                query="example.com",
                limit=5,
                actor="analista.sinse",
                ip="127.0.0.1",
                subject=_valid_subject("analyst"),
                audit_writer=failing_audit,
                now_utc=FIXED_NOW,
            )

        # Closed OSINT_RESOURCE_POLICIES covers exactly the 4 canonical providers.
        self.assertEqual(set(OSINT_RESOURCE_POLICIES.keys()), set(OSINT_PROVIDERS))
        for pol in OSINT_RESOURCE_POLICIES.values():
            self.assertEqual(pol.clearance_rank, CLEARANCE_PUBLICO)
            self.assertEqual(pol.required_permission, "search:execute")

    def test_query_reuses_osint_adapter_strips_pii_and_redacts_audit(self) -> None:
        transport_calls: list[str] = []
        audit_events: list[dict[str, Any]] = []

        def fake_transport(url: str, _headers: dict[str, str], _timeout: float) -> tuple[int, Any]:
            transport_calls.append(url)
            return (
                200,
                {
                    "objectClassName": "domain",
                    "handle": "DOM-1",
                    "ldhName": "example.com",
                    "status": ["active"],
                    "remarks": [{"description": "leak@example.com"}],
                    "vcardArray": ["vcard", []],
                },
            )

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        # Disabled default never invokes transport.
        disabled_rdap = RdapNetworkProvider(
            settings=OsintSettings(live_enabled=False),
            transport=fake_transport,
            clock=FIXED_CLOCK,
        )
        disabled_reg = build_osint_registry(providers_override={"rdap_network": disabled_rdap})
        res_disabled = execute_osint_provider_query(
            disabled_reg,
            provider_id="rdap_network",
            query="example.com",
            limit=3,
            correlation_id="corr-dis-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            subject=_valid_subject("analyst"),
            audit_writer=audit,
            now_utc=FIXED_NOW,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(transport_calls, [])
        self.assertEqual(res_disabled["mode"], "disabled")
        self.assertEqual(res_disabled["health"], "INDISPONIVEL")
        self.assertEqual(res_disabled["error_code"], "OSINT_LIVE_DISABLED")
        self.assertIsNone(res_disabled["payload"])
        self.assertFalse(res_disabled["provenance"]["live_probe_verified"])

        # Enabled adapter with injected transport strips PII & audits query_hash without raw query/email.
        enabled_rdap = RdapNetworkProvider(
            settings=OsintSettings(live_enabled=True),
            transport=fake_transport,
            clock=FIXED_CLOCK,
        )
        enabled_reg = build_osint_registry(providers_override={"rdap_network": enabled_rdap})
        res_ok = execute_osint_provider_query(
            enabled_reg,
            provider_id="rdap_network",
            query="example.com",
            limit=3,
            correlation_id="corr-ok-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            subject=_valid_subject("analyst"),
            audit_writer=audit,
            now_utc=FIXED_NOW,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(len(transport_calls), 1)
        self.assertEqual(res_ok["mode"], "live")
        self.assertEqual(res_ok["health"], "LIGADO")
        self.assertIsNone(res_ok["error_code"])
        self.assertFalse(res_ok["is_synthetic"])
        self.assertTrue(res_ok["provenance"]["live_probe_verified"])
        # Confirm PII keys removed by reused adapter.
        self.assertNotIn("leak@example.com", str(res_ok["payload"]))
        self.assertNotIn("vcardArray", str(res_ok["payload"]))
        self.assertTrue(any(ev["event"] == "OSINT_QUERY" for ev in audit_events))
        self.assertFalse(any("leak@example.com" in ev["detail"] for ev in audit_events))

    def test_triage_fails_closed_with_503_contract_without_storage(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def audit(ev: str, act: str, out: str, ip: str, det: str) -> None:
            audit_events.append({"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det})

        def failing_audit(_ev: str, _act: str, _out: str, _ip: str, _det: str) -> None:
            raise RuntimeError("DB_AUDIT_DOWN")

        with self.assertRaises(TriageStorageNotConfiguredError) as ctx_list:
            get_triage_queue_status(
                triage_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=FIXED_CLOCK,
            )
        payload = ctx_list.exception.to_response_payload()
        self.assertEqual(payload["code"], TRIAGE_STORAGE_NOT_CONFIGURED)
        self.assertEqual(payload["mode"], "unavailable")
        self.assertEqual(payload["health"], "INDISPONIVEL")
        self.assertEqual(payload["error_code"], TRIAGE_STORAGE_NOT_CONFIGURED)
        self.assertEqual(payload["items"], [])
        self.assertEqual(payload["total"], 0)
        self.assertFalse(payload["actionsEnabled"])
        self.assertEqual(payload["provenance"]["storage_mode"], "unavailable")

        for action in ("promote", "discard"):
            with self.assertRaises(TriageStorageNotConfiguredError) as ctx_mut:
                execute_triage_mutation_blocked(
                    action=action,
                    item_id="item-001",
                    triage_repo=None,
                    actor="analista.sinse",
                    ip="127.0.0.1",
                    audit_writer=audit,
                    clock=FIXED_CLOCK,
                )
            self.assertEqual(ctx_mut.exception.error_code, TRIAGE_STORAGE_NOT_CONFIGURED)

        # Even if a repo placeholder were passed, mutations stay blocked until homologated.
        with self.assertRaises(TriageStorageNotConfiguredError) as ctx_disabled:
            execute_triage_mutation_blocked(
                action="promote",
                item_id="item-001",
                triage_repo=object(),
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
                clock=FIXED_CLOCK,
            )
        self.assertEqual(ctx_disabled.exception.error_code, TRIAGE_MUTATION_DISABLED)

        # Invalid item_id rejected before audit.
        with self.assertRaises(ConnectorValidationError):
            execute_triage_mutation_blocked(
                action="promote",
                item_id="../escape",
                triage_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=audit,
            )

        # Audit failure fails closed even on triage 503 paths.
        with self.assertRaises(AuditPersistenceError):
            get_triage_queue_status(
                triage_repo=None,
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=failing_audit,
            )

        self.assertEqual(
            [ev["event"] for ev in audit_events],
            ["TRIAGE_STATUS_BLOCKED", "TRIAGE_PROMOTE_BLOCKED", "TRIAGE_DISCARD_BLOCKED", "TRIAGE_PROMOTE_BLOCKED"],
        )

    def test_main_wiring_invariants_and_v1_route_preservation(self) -> None:
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        tree = ast.parse(main_src, filename="backend/app/main.py")

        self.assertIn("CLEARANCE_PROVIDER: ClearanceProvider = UnconfiguredClearanceProvider()", main_src)
        self.assertIn('OSINT_REGISTRY: OsintProviderRegistry = build_osint_registry()', main_src)
        self.assertIn('status_code=503, content=exc.to_response_payload()', main_src)

        # Verify OsintQueryRequest forbids extra client fields (no spoofing mode/health/is_synthetic).
        found_extra_forbid = False
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "OsintQueryRequest":
                class_src = ast.unparse(node)
                found_extra_forbid = "extra='forbid'" in class_src or 'extra="forbid"' in class_src
        self.assertTrue(found_extra_forbid, "OsintQueryRequest must set ConfigDict(extra='forbid').")

        # Verify all 5 new routes exist in PEP matrices alongside intact v1 routes.
        expected_new = {
            ("GET", "/api/connectors/osint/status"),
            ("POST", "/api/connectors/osint/{provider_id}/query"),
            ("GET", "/api/triage"),
            ("POST", "/api/triage/{item_id}/promote"),
            ("POST", "/api/triage/{item_id}/discard"),
        }
        self.assertTrue(expected_new.issubset(set(PROTECTED_RESOURCE_POLICIES.keys())))
        self.assertTrue(expected_new.issubset(set(ROUTE_ACCESS_MATRIX.keys())))
        # v1 routes preserved untouched.
        self.assertIn(("GET", "/api/connectors/status"), ROUTE_ACCESS_MATRIX)
        self.assertIn(("POST", "/api/connectors/{domain}/query"), ROUTE_ACCESS_MATRIX)


if __name__ == "__main__":
    unittest.main()
