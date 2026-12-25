from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.connectors import (
    ConnectorConfig,
    ConnectorHttpError,
    ConnectorMode,
    ConnectorStatus,
    ConnectorTimeoutError,
    ConsultaEntidadePort,
    FontesAbertasPort,
    HttpConsultaEntidadeAdapter,
    HttpFontesAbertasAdapter,
    HttpRegistoAutomovelAdapter,
    HttpRegistoFiscalAdapter,
    RegistoAutomovelPort,
    RegistoFiscalPort,
    build_default_registry,
    get_connectors_status,
    validate_endpoint_url,
)

FIXED_CLOCK = lambda: "2026-12-25T12:00:00+00:00"
CANARY_REF = "LIVE_VENDOR_TOKEN_REF"
CANARY_SECRET = "SUPER_SECRET_HTTP_TOKEN_42"


class HttpConnectorAdapterTests(unittest.TestCase):
    def test_endpoint_url_validation_enforces_https_and_blocks_private_hosts(self) -> None:
        self.assertFalse(validate_endpoint_url(None).valid)
        self.assertEqual(validate_endpoint_url(None).error_code, "ENDPOINT_NOT_CONFIGURED")
        self.assertFalse(validate_endpoint_url("http://api.example.invalid").valid)
        self.assertFalse(validate_endpoint_url("https://user:pass@api.example.invalid").valid)
        self.assertFalse(validate_endpoint_url("https://localhost/v1").valid)
        self.assertFalse(validate_endpoint_url("https://127.0.0.1/v1").valid)
        self.assertFalse(validate_endpoint_url("https://169.254.169.254/latest/meta-data").valid)
        self.assertFalse(validate_endpoint_url("https://10.0.0.5/v1").valid)
        self.assertFalse(validate_endpoint_url("https://host.localdomain/v1").valid)
        self.assertFalse(validate_endpoint_url("https://api.vendor.invalid/v1?token=secret").valid)
        self.assertFalse(validate_endpoint_url("https://api.vendor.invalid/v1#section").valid)

        ok = validate_endpoint_url("https://api.vendor.invalid/base/")
        self.assertTrue(ok.valid)
        self.assertEqual(ok.normalized_url, "https://api.vendor.invalid/base")

    def test_adapters_satisfy_all_four_ports(self) -> None:
        for domain, cls, proto in (
            ("consulta_entidade", HttpConsultaEntidadeAdapter, ConsultaEntidadePort),
            ("registo_fiscal", HttpRegistoFiscalAdapter, RegistoFiscalPort),
            ("registo_automovel", HttpRegistoAutomovelAdapter, RegistoAutomovelPort),
            ("fontes_abertas", HttpFontesAbertasAdapter, FontesAbertasPort),
        ):
            cfg = ConnectorConfig(domain=domain, mode=ConnectorMode.LIVE)
            adapter = cls(cfg, clock=FIXED_CLOCK)
            self.assertIsInstance(adapter, proto)

    def test_returns_indisponivel_when_endpoint_secret_or_connectivity_missing(self) -> None:
        # 1. Missing endpoint
        no_url = HttpConsultaEntidadeAdapter(
            ConnectorConfig(domain="consulta_entidade", mode=ConnectorMode.LIVE, api_key_ref=CANARY_REF),
            env={CANARY_REF: CANARY_SECRET},
            clock=FIXED_CLOCK,
        )
        res_no_url = no_url.consultar_entidade("ENT-1", correlation_id="h-1")
        self.assertEqual(res_no_url.status, ConnectorStatus.INDISPONIVEL)
        self.assertFalse(res_no_url.is_synthetic)
        self.assertEqual(res_no_url.error_code, "ENDPOINT_NOT_CONFIGURED")

        # 2. Missing secret ref
        no_secret_ref = HttpRegistoFiscalAdapter(
            ConnectorConfig(domain="registo_fiscal", mode=ConnectorMode.LIVE, base_url="https://api.vendor.invalid"),
            env={},
            clock=FIXED_CLOCK,
        )
        res_no_ref = no_secret_ref.consultar_registo_fiscal("FISC-1", correlation_id="h-2")
        self.assertEqual(res_no_ref.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_no_ref.error_code, "SECRET_NOT_CONFIGURED")

        # 3. Unresolved secret ref
        unresolved = HttpRegistoAutomovelAdapter(
            ConnectorConfig(
                domain="registo_automovel",
                mode=ConnectorMode.LIVE,
                base_url="https://api.vendor.invalid",
                api_key_ref=CANARY_REF,
            ),
            env={},
            clock=FIXED_CLOCK,
        )
        res_unres = unresolved.consultar_registo_automovel("AUTO-1", correlation_id="h-3")
        self.assertEqual(res_unres.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_unres.error_code, "SECRET_NOT_RESOLVED")

        # 4. Endpoint + secret valid, but connectivity not verified yet -> still INDISPONIVEL
        unprobed = HttpFontesAbertasAdapter(
            ConnectorConfig(
                domain="fontes_abertas",
                mode=ConnectorMode.LIVE,
                base_url="https://api.vendor.invalid",
                api_key_ref=CANARY_REF,
            ),
            env={CANARY_REF: CANARY_SECRET},
            transport=lambda *_args: (200, {"ok": True}),
            clock=FIXED_CLOCK,
        )
        self.assertEqual(unprobed.readiness_check(), (False, "CONNECTIVITY_NOT_VERIFIED"))
        res_unprobed = unprobed.pesquisar_fontes_abertas("energia", correlation_id="h-4")
        self.assertEqual(res_unprobed.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_unprobed.error_code, "CONNECTIVITY_NOT_VERIFIED")

        # Registry status also reports INDISPONIVEL instead of falsely claiming LIGADO
        registry = build_default_registry(
            env={
                "CONNECTOR_FONTES_ABERTAS_MODE": "live",
                "CONNECTOR_FONTES_ABERTAS_BASE_URL": "https://api.vendor.invalid",
                "CONNECTOR_FONTES_ABERTAS_API_KEY_REF": CANARY_REF,
                CANARY_REF: CANARY_SECRET,
            },
            clock=FIXED_CLOCK,
        )
        registry.register_live_adapter("fontes_abertas", unprobed)
        items = {item["domain"]: item for item in get_connectors_status(registry)}
        self.assertEqual(items["fontes_abertas"]["status"], "INDISPONIVEL")
        self.assertEqual(items["fontes_abertas"]["error_code"], "CONNECTIVITY_NOT_VERIFIED")

    def test_probe_unlocks_ligado_retries_transient_errors_and_redacts_secret(self) -> None:
        seen_headers: list[dict[str, str]] = []
        calls = {"count": 0}

        def fake_transport(url: str, headers: dict[str, str], _timeout: float):
            seen_headers.append(dict(headers))
            if url.endswith("/health"):
                return 200, {"status": "ok"}
            calls["count"] += 1
            if calls["count"] == 1:
                raise ConnectorHttpError(503, "temporary overload")
            return 200, {"referencia": "ENT-OK", "estado": "ATIVO"}

        cfg = ConnectorConfig(
            domain="consulta_entidade",
            mode=ConnectorMode.LIVE,
            base_url="https://api.vendor.invalid",
            api_key_ref=CANARY_REF,
            max_retries=2,
        )
        adapter = HttpConsultaEntidadeAdapter(
            cfg,
            transport=fake_transport,
            env={CANARY_REF: CANARY_SECRET},
            clock=FIXED_CLOCK,
        )

        probe = adapter.probe_connectivity(correlation_id="probe-1")
        self.assertEqual(probe.status, ConnectorStatus.LIGADO)
        self.assertFalse(probe.is_synthetic)
        self.assertEqual(adapter.readiness_check(), (True, None))

        result = adapter.consultar_entidade("ENT-OK", correlation_id="query-1")
        self.assertEqual(result.status, ConnectorStatus.LIGADO)
        self.assertFalse(result.is_synthetic)
        self.assertEqual(result.payload, {"referencia": "ENT-OK", "estado": "ATIVO"})
        self.assertEqual(calls["count"], 2)

        # Auth header sent strictly inside transport; never leaked into envelope JSON
        self.assertEqual(seen_headers[-1]["Authorization"], f"Bearer {CANARY_SECRET}")
        self.assertEqual(seen_headers[-1]["X-Correlation-ID"], "query-1")
        self.assertNotIn(CANARY_SECRET, json.dumps(result.to_dict()))
        self.assertNotIn(CANARY_REF, json.dumps(result.to_dict()))

    def test_probe_expiration_and_reprobe_restores_ligado(self) -> None:
        now = {"t": 100.0}
        cfg = ConnectorConfig(
            domain="consulta_entidade",
            mode=ConnectorMode.LIVE,
            base_url="https://api.vendor.invalid",
            api_key_ref=CANARY_REF,
            max_retries=0,
        )
        adapter = HttpConsultaEntidadeAdapter(
            cfg,
            env={CANARY_REF: CANARY_SECRET},
            transport=lambda url, *_args: (200, {"ok": True} if url.endswith("/health") else {"id": "ENT-1"}),
            probe_ttl_seconds=30.0,
            monotonic_clock=lambda: now["t"],
            sleep_fn=lambda _s: None,
            clock=FIXED_CLOCK,
        )

        # Invalid TTL values rejected
        with self.assertRaises(ValueError):
            HttpConsultaEntidadeAdapter(cfg, probe_ttl_seconds=0.0, clock=FIXED_CLOCK)
        with self.assertRaises(ValueError):
            HttpConsultaEntidadeAdapter(cfg, probe_ttl_seconds=True, clock=FIXED_CLOCK)

        # Probe succeeds at t=100
        self.assertEqual(adapter.probe_connectivity(correlation_id="p-1").status, ConnectorStatus.LIGADO)
        self.assertEqual(adapter.readiness_check(), (True, None))

        # Still fresh at t=130
        now["t"] = 130.0
        self.assertEqual(adapter.readiness_check(), (True, None))

        # Expired at t=130.1 -> INDISPONIVEL (CONNECTIVITY_PROBE_EXPIRED)
        now["t"] = 130.1
        self.assertEqual(adapter.readiness_check(), (False, "CONNECTIVITY_PROBE_EXPIRED"))
        expired = adapter.consultar_entidade("ENT-1", correlation_id="q-exp")
        self.assertEqual(expired.status, ConnectorStatus.INDISPONIVEL)
        self.assertFalse(expired.is_synthetic)
        self.assertEqual(expired.error_code, "CONNECTIVITY_PROBE_EXPIRED")
        self.assertNotIn(CANARY_SECRET, json.dumps(expired.to_dict()))
        self.assertNotIn(CANARY_REF, json.dumps(expired.to_dict()))

        # Registry status reflects expired probe
        registry = build_default_registry(
            env={
                "CONNECTOR_CONSULTA_ENTIDADE_MODE": "live",
                "CONNECTOR_CONSULTA_ENTIDADE_BASE_URL": "https://api.vendor.invalid",
                "CONNECTOR_CONSULTA_ENTIDADE_API_KEY_REF": CANARY_REF,
                CANARY_REF: CANARY_SECRET,
            },
            clock=FIXED_CLOCK,
        )
        registry.register_live_adapter("consulta_entidade", adapter)
        statuses = {item["domain"]: item for item in get_connectors_status(registry)}
        self.assertEqual(statuses["consulta_entidade"]["status"], "INDISPONIVEL")
        self.assertEqual(statuses["consulta_entidade"]["error_code"], "CONNECTIVITY_PROBE_EXPIRED")
        # Other simulated domains remain isolated and unaffected
        self.assertEqual(statuses["registo_fiscal"]["status"], "SIMULADO")

        # Re-probe restores LIGADO
        self.assertEqual(adapter.probe_connectivity(correlation_id="p-2").status, ConnectorStatus.LIGADO)
        self.assertEqual(adapter.readiness_check(), (True, None))
        recovered = adapter.consultar_entidade("ENT-1", correlation_id="q-rec")
        self.assertEqual(recovered.status, ConnectorStatus.LIGADO)
        self.assertEqual(recovered.payload, {"id": "ENT-1"})

    def test_exhausted_connectivity_failures_invalidate_probe_and_redact_secrets(self) -> None:
        scenarios = [
            ("timeout", ConnectorTimeoutError(message=f"timeout {CANARY_SECRET}"), "TIMEOUT"),
            ("conn", ConnectionError(f"refused {CANARY_SECRET}"), "CONNECTION_ERROR"),
            ("503", ConnectorHttpError(503, f"down {CANARY_SECRET}"), "HTTP_503"),
        ]
        for label, exc, expected_code in scenarios:
            with self.subTest(scenario=label):
                calls = {"probe": True}

                def transport(url: str, *_args, _exc=exc, _calls=calls):
                    if url.endswith("/health"):
                        return (200, {"ok": True}) if _calls["probe"] else (503, None)
                    raise _exc

                cfg = ConnectorConfig(
                    domain="registo_fiscal",
                    mode=ConnectorMode.LIVE,
                    base_url="https://api.vendor.invalid",
                    api_key_ref=CANARY_REF,
                    max_retries=1,
                )
                adapter = HttpRegistoFiscalAdapter(
                    cfg,
                    env={CANARY_REF: CANARY_SECRET},
                    transport=transport,
                    sleep_fn=lambda _s: None,
                    clock=FIXED_CLOCK,
                )
                self.assertEqual(adapter.probe_connectivity().status, ConnectorStatus.LIGADO)
                env = adapter.consultar_registo_fiscal("FISC-9", correlation_id=f"q-{label}")
                self.assertEqual(env.status, ConnectorStatus.INDISPONIVEL)
                self.assertEqual(env.error_code, expected_code)
                self.assertFalse(env.is_synthetic)
                self.assertNotIn(CANARY_SECRET, json.dumps(env.to_dict()))
                self.assertNotIn(CANARY_REF, json.dumps(env.to_dict()))
                # Probe must be invalidated after exhausted outage
                self.assertEqual(adapter.readiness_check(), (False, "CONNECTIVITY_NOT_VERIFIED"))

    def test_invalid_upstream_payloads_and_non_retryable_http_errors(self) -> None:
        bad_bodies: list[object] = [["primitive", 123], "raw-string", 42]
        for idx, body in enumerate(bad_bodies):
            with self.subTest(body=body):
                cfg = ConnectorConfig(
                    domain="fontes_abertas",
                    mode=ConnectorMode.LIVE,
                    base_url="https://api.vendor.invalid",
                    api_key_ref=CANARY_REF,
                    max_retries=2,
                )
                attempts = {"count": 0}

                def transport(url: str, *_args, _body=body, _attempts=attempts):
                    if url.endswith("/health"):
                        return 200, {"ok": True}
                    _attempts["count"] += 1
                    return 200, _body  # type: ignore[return-value]

                adapter = HttpFontesAbertasAdapter(
                    cfg,
                    env={CANARY_REF: CANARY_SECRET},
                    transport=transport,
                    sleep_fn=lambda _s: None,
                    clock=FIXED_CLOCK,
                )
                self.assertEqual(adapter.probe_connectivity().status, ConnectorStatus.LIGADO)
                env = adapter.pesquisar_fontes_abertas("agua", correlation_id=f"bad-{idx}")
                self.assertEqual(env.status, ConnectorStatus.ERRO)
                self.assertEqual(env.error_code, "INVALID_UPSTREAM_PAYLOAD")
                self.assertEqual(attempts["count"], 1)

        # Failed probe invalidates prior LIGADO state
        state = {"healthy": True}

        def flapping_transport(url: str, *_args):
            if url.endswith("/health"):
                if state["healthy"]:
                    return 200, {"ok": True}
                raise ConnectorHttpError(502, "bad gateway")
            raise ConnectorHttpError(404, f"not found {CANARY_SECRET}")

        cfg = ConnectorConfig(
            domain="registo_automovel",
            mode=ConnectorMode.LIVE,
            base_url="https://api.vendor.invalid",
            api_key_ref=CANARY_REF,
            max_retries=2,
        )
        attempts_404 = {"count": 0}

        def counting_404_transport(url: str, *_args):
            if url.endswith("/health"):
                return flapping_transport(url)
            attempts_404["count"] += 1
            return flapping_transport(url)

        adapter = HttpRegistoAutomovelAdapter(
            cfg,
            env={CANARY_REF: CANARY_SECRET},
            transport=counting_404_transport,
            sleep_fn=lambda _s: None,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(adapter.probe_connectivity().status, ConnectorStatus.LIGADO)
        err_404 = adapter.consultar_registo_automovel("AUTO-404", correlation_id="q-404")
        self.assertEqual(err_404.status, ConnectorStatus.ERRO)
        self.assertEqual(err_404.error_code, "HTTP_404")
        self.assertEqual(attempts_404["count"], 1)
        self.assertNotIn(CANARY_SECRET, json.dumps(err_404.to_dict()))

        state["healthy"] = False
        reprobe = adapter.probe_connectivity(correlation_id="p-fail")
        self.assertEqual(reprobe.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(reprobe.error_code, "HTTP_502")
        self.assertEqual(adapter.readiness_check(), (False, "CONNECTIVITY_NOT_VERIFIED"))

        # Live adapter refuses reserved sim:/disabled: source_id prefixes
        with self.assertRaises(ValueError):
            HttpConsultaEntidadeAdapter(
                ConnectorConfig(domain="consulta_entidade", mode=ConnectorMode.LIVE),
                source_id="sim:consulta_entidade:v1",
                clock=FIXED_CLOCK,
            )
        with self.assertRaises(ValueError):
            HttpConsultaEntidadeAdapter(
                ConnectorConfig(domain="consulta_entidade", mode=ConnectorMode.LIVE),
                source_id="disabled:consulta_entidade:v1",
                clock=FIXED_CLOCK,
            )


if __name__ == "__main__":
    unittest.main()
