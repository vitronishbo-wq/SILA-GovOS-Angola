from __future__ import annotations

import random
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.connectors import (
    CANONICAL_ENVELOPE_FIELDS,
    CONNECTOR_CONTRACT_VERSION,
    CONNECTOR_DOMAINS,
    CONNECTOR_STATUS_VALUES,
    KNOWN_ERROR_CODES,
    BulkheadGuard,
    ConnectorEnvelope,
    ConnectorHttpError,
    ConnectorMode,
    ConnectorStatus,
    ConnectorTimeoutError,
    ConsultaEntidadePort,
    FontesAbertasPort,
    RegistoAutomovelPort,
    RegistoFiscalPort,
    build_default_registry,
    compute_backoff_seconds,
    execute_with_resilience,
    is_valid_utc_iso,
    load_all_connector_configs,
    load_connector_config,
    normalize_correlation_id,
    normalize_error_code,
)

FIXED_CLOCK = lambda: "2026-12-25T12:00:00+00:00"
EXPECTED_ENVELOPE_KEYS = {
    "status",
    "source_id",
    "contract_version",
    "fetched_at_utc",
    "correlation_id",
    "is_synthetic",
    "payload",
    "error_code",
    "latency_ms",
}


class ConnectorsTests(unittest.TestCase):
    def test_default_config_is_safe_simulated_and_reads_env(self) -> None:
        configs = load_all_connector_configs(env={})
        self.assertEqual(set(configs.keys()), set(CONNECTOR_DOMAINS))
        for domain, cfg in configs.items():
            self.assertEqual(cfg.domain, domain)
            self.assertEqual(cfg.mode, ConnectorMode.SIMULATED)
            self.assertIsNone(cfg.base_url)
            self.assertIsNone(cfg.api_key_ref)
            self.assertEqual(cfg.timeout_ms, 5000)
            self.assertEqual(cfg.max_retries, 2)

        custom = load_connector_config(
            "registo_fiscal",
            env={
                "CONNECTOR_REGISTO_FISCAL_MODE": "live",
                "CONNECTOR_REGISTO_FISCAL_BASE_URL": "https://api.example.invalid/v1",
                "CONNECTOR_REGISTO_FISCAL_TIMEOUT_MS": "3500",
                "CONNECTOR_REGISTO_FISCAL_MAX_RETRIES": "3",
                "CONNECTOR_REGISTO_FISCAL_API_KEY_REF": "VAULT_REF_FISCAL_TOKEN",
            },
        )
        self.assertEqual(custom.mode, ConnectorMode.LIVE)
        self.assertEqual(custom.base_url, "https://api.example.invalid/v1")
        self.assertEqual(custom.timeout_ms, 3500)
        self.assertEqual(custom.max_retries, 3)
        self.assertEqual(custom.api_key_ref, "VAULT_REF_FISCAL_TOKEN")
        summary = custom.redacted_summary()
        self.assertTrue(summary["base_url_configured"])
        self.assertNotIn("base_url", summary)
        self.assertEqual(summary["api_key_ref"], "VAULT_REF_FISCAL_TOKEN")

        with self.assertRaises(ValueError):
            load_connector_config("consulta_entidade", env={"CONNECTOR_CONSULTA_ENTIDADE_MODE": "magic"})
        with self.assertRaises(ValueError):
            load_connector_config("consulta_entidade", env={"CONNECTOR_CONSULTA_ENTIDADE_MAX_RETRIES": "9"})

    def test_four_ports_contract_and_simulated_determinism(self) -> None:
        registry = build_default_registry(env={}, clock=FIXED_CLOCK)

        entidade = registry.consulta_entidade()
        fiscal = registry.registo_fiscal()
        automovel = registry.registo_automovel()
        abertas = registry.fontes_abertas()

        self.assertIsInstance(entidade, ConsultaEntidadePort)
        self.assertIsInstance(fiscal, RegistoFiscalPort)
        self.assertIsInstance(automovel, RegistoAutomovelPort)
        self.assertIsInstance(abertas, FontesAbertasPort)

        calls = [
            (
                entidade.consultar_entidade("REF-ENT-001", correlation_id="corr-1"),
                entidade.consultar_entidade("REF-ENT-001", correlation_id="corr-1"),
            ),
            (
                fiscal.consultar_registo_fiscal("REF-FISC-001", correlation_id="corr-2"),
                fiscal.consultar_registo_fiscal("REF-FISC-001", correlation_id="corr-2"),
            ),
            (
                automovel.consultar_registo_automovel("REF-AUTO-001", correlation_id="corr-3"),
                automovel.consultar_registo_automovel("REF-AUTO-001", correlation_id="corr-3"),
            ),
            (
                abertas.pesquisar_fontes_abertas("energia infra", limite=3, correlation_id="corr-4"),
                abertas.pesquisar_fontes_abertas("energia infra", limite=3, correlation_id="corr-4"),
            ),
        ]

        for first, second in calls:
            self.assertIsInstance(first, ConnectorEnvelope)
            self.assertEqual(set(first.to_dict().keys()), EXPECTED_ENVELOPE_KEYS)
            self.assertEqual(first.status, ConnectorStatus.SIMULADO)
            self.assertEqual(first.contract_version, CONNECTOR_CONTRACT_VERSION)
            self.assertTrue(first.is_synthetic)
            self.assertIsNone(first.error_code)
            self.assertIsNotNone(first.payload)
            self.assertEqual(first.to_dict(), second.to_dict())

    def test_disabled_and_unconfigured_live_return_indisponivel(self) -> None:
        env = {
            "CONNECTOR_CONSULTA_ENTIDADE_MODE": "disabled",
            "CONNECTOR_REGISTO_FISCAL_MODE": "live",
            "CONNECTOR_REGISTO_AUTOMOVEL_MODE": "disabled",
            "CONNECTOR_FONTES_ABERTAS_MODE": "live",
        }
        registry = build_default_registry(env=env, clock=FIXED_CLOCK)

        disabled_env = registry.consulta_entidade().consultar_entidade("REF-1", correlation_id="d-1")
        self.assertEqual(disabled_env.status, ConnectorStatus.INDISPONIVEL)
        self.assertFalse(disabled_env.is_synthetic)
        self.assertIsNone(disabled_env.payload)
        self.assertEqual(disabled_env.error_code, "CONNECTOR_DISABLED")

        live_unconfigured = registry.registo_fiscal().consultar_registo_fiscal("REF-2", correlation_id="l-1")
        self.assertEqual(live_unconfigured.status, ConnectorStatus.INDISPONIVEL)
        self.assertFalse(live_unconfigured.is_synthetic)
        self.assertIsNone(live_unconfigured.payload)
        self.assertEqual(live_unconfigured.error_code, "ADAPTER_NOT_CONFIGURED")

        auto_disabled = registry.registo_automovel().consultar_registo_automovel("REF-3", correlation_id="d-2")
        self.assertEqual(auto_disabled.error_code, "CONNECTOR_DISABLED")

        osint_unconfigured = registry.fontes_abertas().pesquisar_fontes_abertas("termo", correlation_id="l-2")
        self.assertEqual(osint_unconfigured.error_code, "ADAPTER_NOT_CONFIGURED")

        # Registering a real live adapter allows live resolution without mocking
        class _DummyLiveFiscal:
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
                    payload={"ok": True, "ref": referencia_fiscal},
                    error_code=None,
                    latency_ms=12.5,
                )

        registry.register_live_adapter("registo_fiscal", _DummyLiveFiscal())
        live_ok = registry.registo_fiscal().consultar_registo_fiscal("REF-2", correlation_id="l-3")
        self.assertEqual(live_ok.status, ConnectorStatus.LIGADO)
        self.assertFalse(live_ok.is_synthetic)
        self.assertEqual(live_ok.payload, {"ok": True, "ref": "REF-2"})

    def test_idempotent_retry_backoff_and_jitter(self) -> None:
        delays: list[float] = []
        attempts = {"count": 0}
        sequence = [
            ConnectorHttpError(429, "rate limit"),
            ConnectorHttpError(503, "unavailable"),
            ConnectorTimeoutError(),
        ]

        def flaky_read():
            idx = attempts["count"]
            attempts["count"] += 1
            if idx < len(sequence):
                raise sequence[idx]
            return {"resultado": "ok"}

        env = execute_with_resilience(
            flaky_read,
            source_id="test:read:v1",
            idempotent=True,
            max_retries=3,
            correlation_id="retry-ok",
            base_delay_seconds=0.05,
            max_delay_seconds=1.0,
            sleep_fn=delays.append,
            rng=random.Random(42),
            clock=FIXED_CLOCK,
        )
        self.assertEqual(env.status, ConnectorStatus.LIGADO)
        self.assertEqual(env.payload, {"resultado": "ok"})
        self.assertEqual(attempts["count"], 4)
        self.assertEqual(len(delays), 3)
        self.assertGreater(delays[1], delays[0])
        self.assertGreater(delays[2], delays[1])

        # Also validate non-zero retry on 502 and 504 eventually returns INDISPONIVEL
        for status_code in (429, 502, 503, 504):
            res = execute_with_resilience(
                lambda sc=status_code: (_ for _ in ()).throw(ConnectorHttpError(sc)),
                source_id="test:read:v1",
                idempotent=True,
                max_retries=1,
                sleep_fn=lambda _d: None,
                clock=FIXED_CLOCK,
            )
            self.assertEqual(res.status, ConnectorStatus.INDISPONIVEL)
            self.assertEqual(res.error_code, f"HTTP_{status_code}")

        # Non-retryable 400 stops immediately with ERRO
        bad_attempts = {"count": 0}

        def bad_request():
            bad_attempts["count"] += 1
            raise ConnectorHttpError(400)

        res_400 = execute_with_resilience(
            bad_request,
            source_id="test:read:v1",
            idempotent=True,
            max_retries=3,
            sleep_fn=lambda _d: None,
            clock=FIXED_CLOCK,
        )
        self.assertEqual(res_400.status, ConnectorStatus.ERRO)
        self.assertEqual(res_400.error_code, "HTTP_400")
        self.assertEqual(bad_attempts["count"], 1)

        # Backoff calculation is strictly exponential + bounded jitter
        b0 = compute_backoff_seconds(0, base_delay_seconds=0.1, max_delay_seconds=1.0, rng=random.Random(1))
        b1 = compute_backoff_seconds(1, base_delay_seconds=0.1, max_delay_seconds=1.0, rng=random.Random(1))
        self.assertTrue(0.1 <= b0 <= 0.125)
        self.assertTrue(0.2 <= b1 <= 0.25)

    def test_mutation_blocks_blind_retry(self) -> None:
        calls = {"count": 0}

        def mutation():
            calls["count"] += 1
            raise ConnectorHttpError(503)

        blocked = execute_with_resilience(
            mutation,
            source_id="test:mut:v1",
            idempotent=False,
            max_retries=2,
            correlation_id="mut-blocked",
            clock=FIXED_CLOCK,
        )
        self.assertEqual(blocked.status, ConnectorStatus.ERRO)
        self.assertEqual(blocked.error_code, "RETRY_BLOCKED_NON_IDEMPOTENT")
        self.assertEqual(calls["count"], 0)

        single_shot = execute_with_resilience(
            mutation,
            source_id="test:mut:v1",
            idempotent=False,
            max_retries=0,
            correlation_id="mut-single",
            clock=FIXED_CLOCK,
        )
        self.assertEqual(single_shot.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(single_shot.error_code, "HTTP_503")
        self.assertEqual(calls["count"], 1)

    def test_bulkhead_isolates_exceptions_and_saturation(self) -> None:
        boom_env = execute_with_resilience(
            lambda: (_ for _ in ()).throw(RuntimeError("boom interno")),
            source_id="test:boom:v1",
            idempotent=True,
            max_retries=2,
            correlation_id="boom-1",
            clock=FIXED_CLOCK,
        )
        self.assertEqual(boom_env.status, ConnectorStatus.ERRO)
        self.assertEqual(boom_env.error_code, "CONNECTOR_EXCEPTION")
        self.assertIsNone(boom_env.payload)

        timeout_env = execute_with_resilience(
            lambda: (_ for _ in ()).throw(TimeoutError("slow upstream")),
            source_id="test:timeout:v1",
            idempotent=True,
            max_retries=1,
            sleep_fn=lambda _d: None,
            correlation_id="to-1",
            clock=FIXED_CLOCK,
        )
        self.assertEqual(timeout_env.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(timeout_env.error_code, "TIMEOUT")

        guard = BulkheadGuard(max_concurrency=1)
        self.assertTrue(guard.try_acquire())
        try:
            sat_env = execute_with_resilience(
                lambda: {"ok": True},
                source_id="test:sat:v1",
                idempotent=True,
                max_retries=0,
                bulkhead=guard,
                correlation_id="sat-1",
                clock=FIXED_CLOCK,
            )
            self.assertEqual(sat_env.status, ConnectorStatus.INDISPONIVEL)
            self.assertEqual(sat_env.error_code, "BULKHEAD_SATURATED")
        finally:
            guard.release()

        # After release, guard accepts requests again
        recovered = execute_with_resilience(
            lambda: {"ok": True},
            source_id="test:sat:v1",
            idempotent=True,
            max_retries=0,
            bulkhead=guard,
            correlation_id="sat-2",
            clock=FIXED_CLOCK,
        )
        self.assertEqual(recovered.status, ConnectorStatus.LIGADO)
        self.assertEqual(recovered.payload, {"ok": True})

    def test_provenance_helpers_utc_and_error_taxonomy_separation(self) -> None:
        self.assertEqual(len(CANONICAL_ENVELOPE_FIELDS), 9)
        self.assertEqual(set(CANONICAL_ENVELOPE_FIELDS), EXPECTED_ENVELOPE_KEYS)
        # Error codes and status literals must remain strictly disjoint
        self.assertTrue(KNOWN_ERROR_CODES.isdisjoint(CONNECTOR_STATUS_VALUES))

        for status_literal in CONNECTOR_STATUS_VALUES:
            self.assertEqual(normalize_error_code(status_literal), "CONNECTOR_EXCEPTION")
        self.assertIsNone(normalize_error_code(None))
        self.assertIsNone(normalize_error_code("   "))
        self.assertEqual(normalize_error_code("secret_not_resolved"), "SECRET_NOT_RESOLVED")

        # UTC validation
        self.assertTrue(is_valid_utc_iso("2026-12-25T12:00:00+00:00"))
        self.assertTrue(is_valid_utc_iso("2026-12-25T12:00:00Z"))
        self.assertFalse(is_valid_utc_iso("2026-12-25T12:00:00"))
        self.assertFalse(is_valid_utc_iso("2026-12-25T12:00:00+01:00"))
        self.assertFalse(is_valid_utc_iso("not-a-date"))

        # Correlation ID preserves non-blank caller IDs and replaces whitespace
        self.assertEqual(normalize_correlation_id("  corr-keep-1  "), "corr-keep-1")
        generated = normalize_correlation_id("   ")
        self.assertTrue(len(generated) >= 8)

        # Simulated adapters preserve correlation_id and emit valid UTC across all 4 domains
        registry = build_default_registry(env={}, clock=FIXED_CLOCK)
        for domain, env_obj in (
            ("consulta_entidade", registry.consulta_entidade().consultar_entidade("E1", correlation_id="  c-e  ")),
            ("registo_fiscal", registry.registo_fiscal().consultar_registo_fiscal("F1", correlation_id="  c-f  ")),
            ("registo_automovel", registry.registo_automovel().consultar_registo_automovel("A1", correlation_id="  c-a  ")),
            ("fontes_abertas", registry.fontes_abertas().pesquisar_fontes_abertas("O1", correlation_id="  c-o  ")),
        ):
            self.assertEqual(env_obj.source_id, f"sim:{domain}:v1")
            self.assertEqual(env_obj.contract_version, CONNECTOR_CONTRACT_VERSION)
            self.assertTrue(is_valid_utc_iso(env_obj.fetched_at_utc))
            self.assertTrue(env_obj.is_synthetic)
            self.assertEqual(env_obj.status, ConnectorStatus.SIMULADO)
            self.assertEqual(set(env_obj.to_dict().keys()), EXPECTED_ENVELOPE_KEYS)
            self.assertEqual(env_obj.correlation_id, env_obj.correlation_id.strip())


if __name__ == "__main__":
    unittest.main()
