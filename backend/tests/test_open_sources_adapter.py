from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.connectors import (
    CANONICAL_ENVELOPE_FIELDS,
    ConnectorConfig,
    ConnectorHttpError,
    ConnectorMode,
    ConnectorStatus,
    ConnectorTimeoutError,
    FontesAbertasPort,
    build_default_registry,
    get_connectors_status,
)
from app.connectors.open_sources_adapter import OpenSourcesHttpAdapter

FIXED_CLOCK = lambda: "2026-12-25T20:00:00+00:00"
CANARY_REF = "OSINT_LIVE_TOKEN_REF"
CANARY_SECRET = "SUPER_SECRET_OSINT_TOKEN_99"


def _make_adapter(transport, *, max_retries: int = 1, probe_ttl_seconds: float = 300.0, monotonic_clock=None):
    cfg = ConnectorConfig(
        domain="fontes_abertas",
        mode=ConnectorMode.LIVE,
        base_url="https://osint.vendor.invalid",
        api_key_ref=CANARY_REF,
        max_retries=max_retries,
    )
    kwargs = {
        "env": {CANARY_REF: CANARY_SECRET},
        "transport": transport,
        "probe_ttl_seconds": probe_ttl_seconds,
        "sleep_fn": lambda _s: None,
        "clock": FIXED_CLOCK,
    }
    if monotonic_clock is not None:
        kwargs["monotonic_clock"] = monotonic_clock
    return OpenSourcesHttpAdapter(cfg, **kwargs)


class OpenSourcesHttpAdapterTests(unittest.TestCase):
    def test_satisfies_fontes_abertas_port_and_maps_valid_payloads(self) -> None:
        raw_query = "infraestrutura energia luanda"

        def dict_transport(url: str, headers: dict[str, str], _timeout: float):
            if url.endswith("/health"):
                return 200, {"ok": True}
            self.assertEqual(headers["Authorization"], f"Bearer {CANARY_SECRET}")
            return 200, {
                "results": [
                    {
                        "id": "PUB-001",
                        "title": "  Relatório   público de energia  ",
                        "category": "publicacao_oficial",
                        "score": 0.8754,
                        "published_at": "2026-12-20T10:00:00Z",
                    },
                    {
                        "id": "PUB-002",
                        "summary": "Nota pública de referência.",
                    },
                    {
                        "id": "PUB-003",
                        "summary": "Excedente que deve ser cortado pelo limite.",
                    },
                ]
            }

        adapter = _make_adapter(dict_transport)
        self.assertIsInstance(adapter, FontesAbertasPort)
        self.assertEqual(adapter.probe_connectivity(correlation_id="p-osint").status, ConnectorStatus.LIGADO)

        env = adapter.pesquisar_fontes_abertas(raw_query, limite=2, correlation_id="q-osint-1")
        self.assertEqual(set(env.to_dict().keys()), set(CANONICAL_ENVELOPE_FIELDS))
        self.assertEqual(env.status, ConnectorStatus.LIGADO)
        self.assertFalse(env.is_synthetic)
        self.assertEqual(env.correlation_id, "q-osint-1")
        self.assertEqual(env.fetched_at_utc, FIXED_CLOCK())
        self.assertIsNone(env.error_code)

        assert isinstance(env.payload, dict)
        self.assertEqual(env.payload["total"], 2)
        self.assertEqual(len(env.payload["itens"]), 2)
        self.assertEqual(env.payload["itens"][0]["item_id"], "PUB-001")
        self.assertEqual(env.payload["itens"][0]["categoria"], "PUBLICACAO_OFICIAL")
        self.assertEqual(env.payload["itens"][0]["resumo"], "Relatório público de energia")
        self.assertEqual(env.payload["itens"][0]["relevancia"], 0.875)
        self.assertEqual(env.payload["itens"][0]["publicado_em"], "2026-12-20T10:00:00Z")
        self.assertEqual(env.payload["itens"][1]["categoria"], "REGISTO_PUBLICO")

        # Raw query and secrets must never appear in serialized envelope
        serialized = json.dumps(env.to_dict())
        self.assertNotIn(raw_query, serialized)
        self.assertNotIn(CANARY_SECRET, serialized)
        self.assertNotIn(CANARY_REF, serialized)

        # Also accepts top-level list[dict] shape
        list_adapter = _make_adapter(
            lambda url, *_args: (200, {"ok": True}) if url.endswith("/health") else (200, [{"item_id": "OS-9", "resumo": "Item em lista."}])
        )
        list_adapter.probe_connectivity()
        list_env = list_adapter.pesquisar_fontes_abertas("agua", limite=5, correlation_id="q-list")
        self.assertEqual(list_env.status, ConnectorStatus.LIGADO)
        assert isinstance(list_env.payload, dict)
        self.assertEqual(list_env.payload["total"], 1)
        self.assertEqual(list_env.payload["itens"][0]["item_id"], "OS-9")

    def test_invalid_payloads_return_erro_without_partial_data(self) -> None:
        bad_payloads = [
            None,
            {"unexpected": []},
            {"items": [{"id": "NO-SUMMARY"}]},
            {"itens": [{"summary": "NO-ID"}]},
            {"itens": [{"id": "BAD-SCORE", "summary": "Score > 1", "score": 1.5}]},
            {"itens": [{"id": "BAD-DATE", "summary": "Naive date", "published_at": "2026-12-20T10:00:00"}]},
            ["not-a-dict"],
        ]
        for idx, body in enumerate(bad_payloads):
            with self.subTest(idx=idx, body=body):
                adapter = _make_adapter(
                    lambda url, *_args, _body=body: (200, {"ok": True}) if url.endswith("/health") else (200, _body)
                )
                self.assertEqual(adapter.probe_connectivity().status, ConnectorStatus.LIGADO)
                env = adapter.pesquisar_fontes_abertas("energia", correlation_id=f"q-bad-{idx}")
                self.assertEqual(env.status, ConnectorStatus.ERRO)
                self.assertEqual(env.error_code, "INVALID_UPSTREAM_PAYLOAD")
                self.assertFalse(env.is_synthetic)
                self.assertIsNone(env.payload)
                self.assertNotIn(CANARY_SECRET, json.dumps(env.to_dict()))

    def test_timeout_http_failures_unprobed_state_and_domain_isolation(self) -> None:
        # Unprobed stays INDISPONIVEL
        unprobed = _make_adapter(lambda url, *_args: (200, {"ok": True}))
        res_unprobed = unprobed.pesquisar_fontes_abertas("energia", correlation_id="q-unprobed")
        self.assertEqual(res_unprobed.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_unprobed.error_code, "CONNECTIVITY_NOT_VERIFIED")
        self.assertFalse(res_unprobed.is_synthetic)

        # Timeout invalidates probe freshness and redacts secret
        def timeout_transport(url: str, *_args):
            if url.endswith("/health"):
                return 200, {"ok": True}
            raise ConnectorTimeoutError(message=f"timeout {CANARY_SECRET}")

        timed_out = _make_adapter(timeout_transport, max_retries=1)
        self.assertEqual(timed_out.probe_connectivity().status, ConnectorStatus.LIGADO)
        res_to = timed_out.pesquisar_fontes_abertas("energia", correlation_id="q-to")
        self.assertEqual(res_to.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_to.error_code, "TIMEOUT")
        self.assertIsNone(res_to.payload)
        self.assertNotIn(CANARY_SECRET, json.dumps(res_to.to_dict()))
        self.assertEqual(timed_out.readiness_check(), (False, "CONNECTIVITY_NOT_VERIFIED"))

        # HTTP 404 returns ERRO with zero retries
        calls = {"count": 0}

        def http_404_transport(url: str, *_args):
            if url.endswith("/health"):
                return 200, {"ok": True}
            calls["count"] += 1
            raise ConnectorHttpError(404, f"missing {CANARY_SECRET}")

        not_found = _make_adapter(http_404_transport, max_retries=3)
        self.assertEqual(not_found.probe_connectivity().status, ConnectorStatus.LIGADO)
        res_404 = not_found.pesquisar_fontes_abertas("energia", correlation_id="q-404")
        self.assertEqual(res_404.status, ConnectorStatus.ERRO)
        self.assertEqual(res_404.error_code, "HTTP_404")
        self.assertEqual(calls["count"], 1)
        self.assertNotIn(CANARY_SECRET, json.dumps(res_404.to_dict()))

        # Other domains in registry stay isolated and unaffected (SIMULADO default)
        registry = build_default_registry(
            env={
                "CONNECTOR_FONTES_ABERTAS_MODE": "live",
                "CONNECTOR_FONTES_ABERTAS_BASE_URL": "https://osint.vendor.invalid",
                "CONNECTOR_FONTES_ABERTAS_API_KEY_REF": CANARY_REF,
                CANARY_REF: CANARY_SECRET,
            },
            clock=FIXED_CLOCK,
        )
        registry.register_live_adapter("fontes_abertas", timed_out)
        statuses = {item["domain"]: item for item in get_connectors_status(registry)}
        self.assertEqual(statuses["fontes_abertas"]["status"], "INDISPONIVEL")
        self.assertEqual(statuses["consulta_entidade"]["status"], "SIMULADO")
        self.assertEqual(statuses["registo_fiscal"]["status"], "SIMULADO")
        self.assertEqual(statuses["registo_automovel"]["status"], "SIMULADO")

        # Empty query rejected locally without network call
        blank_env = unprobed.pesquisar_fontes_abertas("   ", correlation_id="q-blank")
        self.assertEqual(blank_env.status, ConnectorStatus.ERRO)
        self.assertEqual(blank_env.error_code, "INVALID_QUERY")


if __name__ == "__main__":
    unittest.main()
