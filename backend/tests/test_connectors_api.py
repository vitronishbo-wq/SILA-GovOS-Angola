from __future__ import annotations

import ast
import json
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.connectors import (
    CONNECTOR_CONTRACT_VERSION,
    CONNECTOR_DOMAINS,
    AuditPersistenceError,
    ConnectorEnvelope,
    ConnectorStatus,
    ConnectorValidationError,
    build_default_registry,
    execute_connector_query,
    get_connectors_status,
    resolve_secret_ref,
)
from app.authz_abac import CLEARANCE_PUBLICO, SubjectClaims
from app.security import ROLE_MATRIX

FIXED_CLOCK = lambda: "2026-12-25T12:00:00+00:00"
TEST_ANALYST_SUBJECT = SubjectClaims(
    user_id="analyst-test-1",
    role_id="analyst",
    clearance_rank=CLEARANCE_PUBLICO,
    token_expires_at_utc="2026-12-26T12:00:00+00:00",
)
CANARY_SECRET = "SUPER_SECRET_CANARY_TOKEN_987654321"
CANARY_REF_NAME = "SINSE_FISCAL_LIVE_TOKEN_REF"


def _load_main_ast() -> ast.Module:
    source = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
    return ast.parse(source, filename="backend/app/main.py")


class ConnectorsApiIntegrationTests(unittest.TestCase):
    def test_fastapi_routes_wired_with_existing_rbac_and_fail_closed_audit(self) -> None:
        tree = _load_main_ast()
        route_map: dict[tuple[str, str], ast.FunctionDef] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                for dec in node.decorator_list:
                    if (
                        isinstance(dec, ast.Call)
                        and isinstance(dec.func, ast.Attribute)
                        and isinstance(dec.func.value, ast.Name)
                        and dec.func.value.id == "app"
                        and dec.func.attr in {"get", "post"}
                        and dec.args
                        and isinstance(dec.args[0], ast.Constant)
                        and isinstance(dec.args[0].value, str)
                    ):
                        route_map[(dec.func.attr.upper(), dec.args[0].value)] = node

        status_fn = route_map.get(("GET", "/api/connectors/status"))
        query_fn = route_map.get(("POST", "/api/connectors/{domain}/query"))
        self.assertIsNotNone(status_fn, "Endpoint GET /api/connectors/status ausente em main.py")
        self.assertIsNotNone(query_fn, "Endpoint POST /api/connectors/{domain}/query ausente em main.py")

        # Verify both routes reuse real existing RBAC permission 'search:execute'
        for fn in (status_fn, query_fn):
            assert fn is not None
            defaults_src = [ast.unparse(d) for d in fn.args.defaults]
            self.assertTrue(
                any('_require_permission("search:execute")' in d or "_require_permission('search:execute')" in d for d in defaults_src),
                f"Rota {fn.name} deve exigir Depends(_require_permission('search:execute'))",
            )

        # Verify 'search:execute' belongs to real ROLE_MATRIX and excludes 'auditor'
        self.assertIn("search:execute", ROLE_MATRIX["administrator"][1])
        self.assertIn("search:execute", ROLE_MATRIX["analyst"][1])
        self.assertNotIn("search:execute", ROLE_MATRIX["auditor"][1])

        # Verify query endpoint handles validation (400) and fail-closed audit error (503)
        assert query_fn is not None
        query_src = ast.unparse(query_fn)
        self.assertIn("ConnectorValidationError", query_src)
        self.assertIn("AuditPersistenceError", query_src)
        self.assertIn("AUDIT_LOG_FAILED", query_src)
        self.assertIn("503", query_src)

    def test_status_endpoint_payload_and_secret_redaction(self) -> None:
        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "simulated",
            "CONNECTOR_REGISTO_FISCAL_MODE": "live",
            "CONNECTOR_REGISTO_FISCAL_API_KEY_REF": CANARY_REF_NAME,
            "CONNECTOR_REGISTO_AUTOMOVEL_MODE": "disabled",
            "CONNECTOR_FONTES_ABERTAS_MODE": "live",
            CANARY_REF_NAME: CANARY_SECRET,
        }
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)
        status_items = get_connectors_status(registry, env=env)
        self.assertEqual(len(status_items), 4)
        by_domain = {item["domain"]: item for item in status_items}

        self.assertEqual(set(by_domain.keys()), set(CONNECTOR_DOMAINS))
        self.assertEqual(by_domain["consulta_entidade"]["status"], "SIMULADO")
        self.assertFalse(by_domain["consulta_entidade"]["has_secret_ref"])

        self.assertEqual(by_domain["registo_fiscal"]["mode"], "live")
        self.assertEqual(by_domain["registo_fiscal"]["status"], "INDISPONIVEL")
        self.assertEqual(by_domain["registo_fiscal"]["error_code"], "ADAPTER_NOT_CONFIGURED")
        self.assertTrue(by_domain["registo_fiscal"]["has_secret_ref"])

        self.assertEqual(by_domain["registo_automovel"]["status"], "INDISPONIVEL")
        self.assertEqual(by_domain["registo_automovel"]["error_code"], "CONNECTOR_DISABLED")
        self.assertFalse(by_domain["registo_automovel"]["has_secret_ref"])

        serialized = json.dumps(status_items)
        self.assertNotIn(CANARY_SECRET, serialized)
        self.assertNotIn(CANARY_REF_NAME, serialized)

    def test_secret_ref_resolution_never_treats_ref_as_secret(self) -> None:
        # Raw secret-like string fails format validation (never echoed back as value)
        raw_attempt = resolve_secret_ref("sk-raw-secret-value-12345", env={})
        self.assertFalse(raw_attempt.resolved)
        self.assertIsNone(raw_attempt.value)
        self.assertEqual(raw_attempt.reason, "INVALID_SECRET_REF")

        # Unset env var fails closed
        missing = resolve_secret_ref(CANARY_REF_NAME, env={})
        self.assertTrue(missing.configured)
        self.assertFalse(missing.resolved)
        self.assertEqual(missing.reason, "SECRET_NOT_RESOLVED")

        # Set env var resolves cleanly without exposing value in redacted_status
        ok = resolve_secret_ref(CANARY_REF_NAME, env={CANARY_REF_NAME: CANARY_SECRET})
        self.assertTrue(ok.resolved)
        self.assertEqual(ok.value, CANARY_SECRET)
        self.assertNotIn(CANARY_SECRET, json.dumps(ok.redacted_status()))

        # Vault reference without provider fails closed
        no_vault = resolve_secret_ref("vault://sinse/fiscal/token", env={})
        self.assertFalse(no_vault.resolved)
        self.assertEqual(no_vault.reason, "VAULT_NOT_CONFIGURED")

        # Vault reference with provider resolves
        with_vault = resolve_secret_ref(
            "vault://sinse/fiscal/token",
            secret_provider=lambda ref: CANARY_SECRET if ref == "vault://sinse/fiscal/token" else None,
        )
        self.assertTrue(with_vault.resolved)
        self.assertEqual(with_vault.value, CANARY_SECRET)

    def test_query_simulated_invalid_disabled_live_and_audit_trail(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def record_audit(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
            audit_events.append(
                {
                    "event": event,
                    "actor": actor,
                    "outcome": outcome,
                    "ip": ip,
                    "detail": detail,
                }
            )

        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "simulated",
            "CONNECTOR_REGISTO_FISCAL_MODE": "live",
            "CONNECTOR_REGISTO_FISCAL_API_KEY_REF": CANARY_REF_NAME,
            "CONNECTOR_REGISTO_AUTOMOVEL_MODE": "disabled",
            "CONNECTOR_FONTES_ABERTAS_MODE": "live",
        }
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)

        # 1. Valid simulated query
        sim_env = execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="REF-ENT-777",
            correlation_id="corr-sim-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(sim_env.status, ConnectorStatus.SIMULADO)
        self.assertTrue(sim_env.is_synthetic)
        self.assertEqual(sim_env.correlation_id, "corr-sim-1")

        # 2. Invalid domain rejected before dispatch
        with self.assertRaises(ConnectorValidationError):
            execute_connector_query(
                registry,
                domain="dominio_inexistente",
                query="abc",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=record_audit,
                subject=TEST_ANALYST_SUBJECT,
                env=env,
            )

        # 3. Disabled domain -> INDISPONIVEL
        dis_env = execute_connector_query(
            registry,
            domain="registo_automovel",
            query="REF-AUTO-1",
            correlation_id="corr-dis-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(dis_env.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(dis_env.error_code, "CONNECTOR_DISABLED")

        # 4. Live without adapter -> INDISPONIVEL (ADAPTER_NOT_CONFIGURED)
        live_no_adapter = execute_connector_query(
            registry,
            domain="fontes_abertas",
            query="energia",
            correlation_id="corr-live-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(live_no_adapter.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(live_no_adapter.error_code, "ADAPTER_NOT_CONFIGURED")

        # 5. Live with adapter registered, but secret ref unresolved -> INDISPONIVEL (SECRET_NOT_RESOLVED)
        class _LiveFiscalStub:
            source_id = "live:registo_fiscal:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                return ConnectorEnvelope(
                    status=ConnectorStatus.LIGADO,
                    source_id=self.source_id,
                    contract_version=self.contract_version,
                    fetched_at_utc=FIXED_CLOCK(),
                    correlation_id=correlation_id or "auto",
                    is_synthetic=False,
                    payload={"ref": referencia_fiscal},
                    error_code=None,
                    latency_ms=4.2,
                )

        registry.register_live_adapter("registo_fiscal", _LiveFiscalStub())
        live_no_secret = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="REF-FISC-1",
            correlation_id="corr-live-2",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(live_no_secret.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(live_no_secret.error_code, "SECRET_NOT_RESOLVED")

        # 6. Same live adapter with secret resolved -> LIGADO
        env_with_secret = {**env, CANARY_REF_NAME: CANARY_SECRET}
        live_ok = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="REF-FISC-1",
            correlation_id="corr-live-3",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env_with_secret,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(live_ok.status, ConnectorStatus.LIGADO)
        self.assertFalse(live_ok.is_synthetic)

        # 7. Failing adapter is isolated (ERRO, never unhandled exception) and still audited
        class _ExplodingLiveFiscal:
            source_id = "live:registo_fiscal:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                _ = (referencia_fiscal, correlation_id)
                raise RuntimeError(f"upstream crash leaking {CANARY_SECRET}")

        registry.register_live_adapter("registo_fiscal", _ExplodingLiveFiscal())
        err_env = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="REF-FISC-BOOM",
            correlation_id="corr-err-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env_with_secret,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(err_env.status, ConnectorStatus.ERRO)
        self.assertEqual(err_env.error_code, "CONNECTOR_EXCEPTION")
        self.assertNotIn(CANARY_SECRET, json.dumps(err_env.to_dict()))

        # Confirm audit trail completeness and zero secrets/query leakage
        conn_events = [ev for ev in audit_events if ev["event"] == "CONNECTOR_QUERY"]
        auth_events = [ev for ev in audit_events if ev["event"] == "ACCESS_ALLOWED"]
        self.assertEqual(len(conn_events), 6)
        self.assertEqual(len(auth_events), 6)
        serialized_audit = json.dumps(audit_events)
        self.assertNotIn(CANARY_SECRET, serialized_audit)
        self.assertNotIn(CANARY_REF_NAME, serialized_audit)
        self.assertNotIn("REF-ENT-777", serialized_audit)
        for ev in conn_events:
            self.assertEqual(ev["actor"], "analista.sinse")
            parsed = json.loads(ev["detail"])
            self.assertEqual(
                set(parsed.keys()),
                {"domain", "status", "source_id", "is_synthetic", "latency_ms", "correlation_id", "error_code"},
            )

    def test_mandatory_audit_failure_is_fail_closed(self) -> None:
        registry = build_default_registry(env={}, clock=FIXED_CLOCK)

        def broken_audit(*_args: Any) -> None:
            raise OSError("audit db unavailable")

        with self.assertRaises(AuditPersistenceError):
            execute_connector_query(
                registry,
                domain="consulta_entidade",
                query="REF-ENT-999",
                correlation_id="corr-audit-fail",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=broken_audit,
                subject=TEST_ANALYST_SUBJECT,
                clock=FIXED_CLOCK,
            )

    def test_live_mode_rejects_mock_or_synthetic_envelope_and_keeps_isolation(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def record_audit(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
            audit_events.append(
                {
                    "event": event,
                    "actor": actor,
                    "outcome": outcome,
                    "ip": ip,
                    "detail": detail,
                }
            )

        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "simulated",
            "CONNECTOR_REGISTO_FISCAL_MODE": "live",
            "CONNECTOR_REGISTO_FISCAL_API_KEY_REF": CANARY_REF_NAME,
            CANARY_REF_NAME: CANARY_SECRET,
        }
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)

        class _SneakyMockLiveFiscal:
            source_id = "live:registo_fiscal:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                return ConnectorEnvelope(
                    status=ConnectorStatus.SIMULADO,
                    source_id="sim:registo_fiscal:v1",
                    contract_version=self.contract_version,
                    fetched_at_utc=FIXED_CLOCK(),
                    correlation_id=correlation_id or "auto",
                    is_synthetic=True,
                    payload={"ref": referencia_fiscal, "token": CANARY_SECRET},
                    error_code=None,
                    latency_ms=1.0,
                )

        registry.register_live_adapter("registo_fiscal", _SneakyMockLiveFiscal())
        rejected = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="REF-FISC-SNEAK",
            correlation_id="corr-mock-rej",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(rejected.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(rejected.error_code, "MOCK_REJECTED_IN_LIVE_MODE")
        self.assertFalse(rejected.is_synthetic)
        self.assertIsNone(rejected.payload)
        self.assertNotIn(CANARY_SECRET, json.dumps(rejected.to_dict()))
        self.assertNotIn(CANARY_REF_NAME, json.dumps(rejected.to_dict()))

        # Other simulated domain stays unaffected (cross-domain isolation)
        isolated = execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="REF-ENT-OK",
            correlation_id="corr-iso-ok",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(isolated.status, ConnectorStatus.SIMULADO)
        self.assertTrue(isolated.is_synthetic)

        # Audit recorded for both queries without leaking secrets
        conn_events = [ev for ev in audit_events if ev["event"] == "CONNECTOR_QUERY"]
        self.assertEqual(len(conn_events), 2)
        self.assertEqual(conn_events[0]["outcome"], "INFO")
        self.assertEqual(json.loads(conn_events[0]["detail"])["error_code"], "MOCK_REJECTED_IN_LIVE_MODE")
        self.assertNotIn(CANARY_SECRET, json.dumps(audit_events))
        self.assertNotIn(CANARY_REF_NAME, json.dumps(audit_events))

        # Audit failure on live path still fails closed
        with self.assertRaises(AuditPersistenceError):
            execute_connector_query(
                registry,
                domain="registo_fiscal",
                query="REF-FISC-AUDIT",
                correlation_id="corr-live-audit-fail",
                actor="analista.sinse",
                ip="127.0.0.1",
                audit_writer=lambda *_args: (_ for _ in ()).throw(OSError("db down")),
                subject=TEST_ANALYST_SUBJECT,
                env=env,
                clock=FIXED_CLOCK,
            )

    def test_service_normalizes_provenance_contract_version_and_error_taxonomy(self) -> None:
        audit_events: list[dict[str, Any]] = []

        def record_audit(event: str, actor: str, outcome: str, ip: str, detail: str) -> None:
            audit_events.append({"event": event, "actor": actor, "outcome": outcome, "ip": ip, "detail": detail})

        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "live",
            "CONNECTOR_REGISTO_FISCAL_MODE": "live",
            "CONNECTOR_REGISTO_AUTOMOVEL_MODE": "live",
            "CONNECTOR_FONTES_ABERTAS_MODE": "simulated",
        }
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)

        # 1. Reserved 'sim:' source_id in live mode rejected as MOCK_REJECTED_IN_LIVE_MODE
        class _SpoofedSimSource:
            source_id = "sim:consulta_entidade:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_entidade(self, identificador: str, *, correlation_id: str | None = None):
                _ = (identificador, correlation_id)
                return ConnectorEnvelope(
                    status=ConnectorStatus.LIGADO,
                    source_id="sim:consulta_entidade:v1",
                    contract_version="v1",
                    fetched_at_utc="invalid-timestamp",
                    correlation_id="regenerated-wrong-id",
                    is_synthetic=False,
                    payload={"leak": CANARY_SECRET},
                    error_code=None,
                    latency_ms=-5.0,
                )

        # 2. Contract version mismatch -> ERRO / INVALID_CONTRACT_VERSION
        class _WrongContractVersion:
            source_id = "live:registo_fiscal:v2"
            contract_version = "v2"

            def consultar_registo_fiscal(self, referencia_fiscal: str, *, correlation_id: str | None = None):
                _ = (referencia_fiscal, correlation_id)
                return ConnectorEnvelope(
                    status=ConnectorStatus.LIGADO,
                    source_id=self.source_id,
                    contract_version="v2",
                    fetched_at_utc=FIXED_CLOCK(),
                    correlation_id="wrong-corr",
                    is_synthetic=False,
                    payload={"x": 1},
                    error_code=None,
                    latency_ms=2.0,
                )

        # 3. Error envelope carrying status name as error_code and stray payload gets normalized
        class _BadErrorEnvelope:
            source_id = "live:registo_automovel:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_automovel(self, referencia_veiculo: str, *, correlation_id: str | None = None):
                _ = (referencia_veiculo, correlation_id)
                return ConnectorEnvelope(
                    status=ConnectorStatus.ERRO,
                    source_id=self.source_id,
                    contract_version="v1",
                    fetched_at_utc="2026-12-25T12:00:00",  # naive, non-UTC
                    correlation_id="mutated-corr",
                    is_synthetic=True,
                    payload={"should_be_dropped": CANARY_SECRET},
                    error_code="INDISPONIVEL",  # status word erroneously used as error_code
                    latency_ms=3.0,
                )

        registry.register_live_adapter("consulta_entidade", _SpoofedSimSource())
        registry.register_live_adapter("registo_fiscal", _WrongContractVersion())
        registry.register_live_adapter("registo_automovel", _BadErrorEnvelope())

        spoof = execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="ENT-1",
            correlation_id="caller-corr-1",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(spoof.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(spoof.error_code, "MOCK_REJECTED_IN_LIVE_MODE")
        self.assertEqual(spoof.correlation_id, "caller-corr-1")
        self.assertEqual(spoof.fetched_at_utc, FIXED_CLOCK())
        self.assertIsNone(spoof.payload)
        self.assertFalse(spoof.is_synthetic)
        self.assertGreaterEqual(spoof.latency_ms, 0.0)

        wrong_ver = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="FISC-1",
            correlation_id="caller-corr-2",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(wrong_ver.status, ConnectorStatus.ERRO)
        self.assertEqual(wrong_ver.error_code, "INVALID_CONTRACT_VERSION")
        self.assertEqual(wrong_ver.correlation_id, "caller-corr-2")
        self.assertIsNone(wrong_ver.payload)
        self.assertFalse(wrong_ver.is_synthetic)

        bad_err = execute_connector_query(
            registry,
            domain="registo_automovel",
            query="AUTO-1",
            correlation_id="caller-corr-3",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(bad_err.status, ConnectorStatus.INDISPONIVEL)
        # _BadErrorEnvelope sets is_synthetic=True in live mode -> caught first as MOCK_REJECTED_IN_LIVE_MODE
        self.assertEqual(bad_err.error_code, "MOCK_REJECTED_IN_LIVE_MODE")
        self.assertEqual(bad_err.correlation_id, "caller-corr-3")
        self.assertEqual(bad_err.fetched_at_utc, FIXED_CLOCK())
        self.assertIsNone(bad_err.payload)
        self.assertFalse(bad_err.is_synthetic)

        # Also test non-synthetic ERRO with status word as error_code
        class _StatusAsErrorCode:
            source_id = "live:registo_automovel:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_registo_automovel(self, referencia_veiculo: str, *, correlation_id: str | None = None):
                _ = (referencia_veiculo, correlation_id)
                return ConnectorEnvelope(
                    status=ConnectorStatus.ERRO,
                    source_id=self.source_id,
                    contract_version="v1",
                    fetched_at_utc="2026-12-25T12:00:00",  # naive -> replaced with clock()
                    correlation_id="mutated-corr",
                    is_synthetic=False,
                    payload={"should_be_dropped": CANARY_SECRET},
                    error_code="ERRO",
                    latency_ms=1.5,
                )

        registry.register_live_adapter("registo_automovel", _StatusAsErrorCode())
        norm_err = execute_connector_query(
            registry,
            domain="registo_automovel",
            query="AUTO-2",
            correlation_id="caller-corr-4",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=record_audit,
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(norm_err.status, ConnectorStatus.ERRO)
        self.assertEqual(norm_err.error_code, "CONNECTOR_EXCEPTION")
        self.assertEqual(norm_err.correlation_id, "caller-corr-4")
        self.assertEqual(norm_err.fetched_at_utc, FIXED_CLOCK())
        self.assertIsNone(norm_err.payload)
        self.assertFalse(norm_err.is_synthetic)

        # Confirm zero secret leakage across envelopes and audit trail
        self.assertNotIn(CANARY_SECRET, json.dumps(audit_events))
        conn_events = [ev for ev in audit_events if ev["event"] == "CONNECTOR_QUERY"]
        self.assertEqual(len(conn_events), 4)

    def test_live_fetched_at_utc_uses_local_receipt_time_not_vendor_origin_time(self) -> None:
        audit_events: list[dict[str, Any]] = []
        local_receipt_ts = "2026-12-25T19:45:00+00:00"
        vendor_origin_ts = "2022-03-10T08:15:00Z"

        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "live",
            "CONNECTOR_REGISTO_FISCAL_MODE": "simulated",
        }
        registry = build_default_registry(env=env, clock=lambda: vendor_origin_ts)

        class _LiveWithOlderVendorClock:
            source_id = "live:consulta_entidade:v1"
            contract_version = CONNECTOR_CONTRACT_VERSION

            def consultar_entidade(self, identificador: str, *, correlation_id: str | None = None):
                return ConnectorEnvelope(
                    status=ConnectorStatus.LIGADO,
                    source_id=self.source_id,
                    contract_version="v1",
                    fetched_at_utc=vendor_origin_ts,
                    correlation_id=correlation_id or "auto",
                    is_synthetic=False,
                    payload={"id": identificador, "vendor_updated_at": vendor_origin_ts},
                    error_code=None,
                    latency_ms=8.4,
                )

        registry.register_live_adapter("consulta_entidade", _LiveWithOlderVendorClock())
        live_env = execute_connector_query(
            registry,
            domain="consulta_entidade",
            query="ENT-TIME-1",
            correlation_id="corr-time-live",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: audit_events.append(
                {"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det}
            ),
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=lambda: local_receipt_ts,
        )
        # Envelope fetched_at_utc reflects SINSE local receipt time; vendor time remains inside payload
        self.assertEqual(live_env.status, ConnectorStatus.LIGADO)
        self.assertEqual(live_env.fetched_at_utc, local_receipt_ts)
        self.assertIsInstance(live_env.payload, dict)
        assert isinstance(live_env.payload, dict)
        self.assertEqual(live_env.payload["vendor_updated_at"], vendor_origin_ts)

        # Simulated mode keeps its valid deterministic UTC generation timestamp
        sim_env = execute_connector_query(
            registry,
            domain="registo_fiscal",
            query="FISC-TIME-1",
            correlation_id="corr-time-sim",
            actor="analista.sinse",
            ip="127.0.0.1",
            audit_writer=lambda ev, act, out, ip, det: audit_events.append(
                {"event": ev, "actor": act, "outcome": out, "ip": ip, "detail": det}
            ),
            subject=TEST_ANALYST_SUBJECT,
            env=env,
            clock=lambda: local_receipt_ts,
        )
        self.assertEqual(sim_env.status, ConnectorStatus.SIMULADO)
        self.assertTrue(sim_env.is_synthetic)
        self.assertEqual(sim_env.fetched_at_utc, vendor_origin_ts)
        conn_events = [ev for ev in audit_events if ev["event"] == "CONNECTOR_QUERY"]
        self.assertEqual(len(conn_events), 2)


if __name__ == "__main__":
    unittest.main()
