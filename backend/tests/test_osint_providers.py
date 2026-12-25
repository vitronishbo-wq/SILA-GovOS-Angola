from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.connectors import CANONICAL_ENVELOPE_FIELDS, ConnectorStatus
from app.connectors.osint_providers import (
    GdeltEventsProvider,
    GleifEntitiesProvider,
    OsmNominatimProvider,
    OsintSettings,
    RdapNetworkProvider,
    load_osint_settings,
    reset_global_nominatim_limiter,
    strip_pii_fields,
)

LOCAL_CLOCK_ISO = "2026-12-25T21:00:00+00:00"
USER_AGENT = "SINSE-GovOS-Test/1.0 (+https://example.invalid/contact)"


def _enabled_settings(**overrides) -> OsintSettings:
    defaults = {
        "live_enabled": True,
        "timeout_ms": 3000,
        "cache_ttl_seconds": 900.0,
        "cache_max_entries": 2,
        "user_agent": USER_AGENT,
        "cb_failure_threshold": 2,
        "cb_recovery_seconds": 30.0,
        "nominatim_min_interval_seconds": 1.0,
    }
    defaults.update(overrides)
    return OsintSettings(**defaults)


class OsintProvidersTests(unittest.TestCase):
    def setUp(self) -> None:
        reset_global_nominatim_limiter()

    def test_defaults_fail_closed_and_disabled_never_calls_transport(self) -> None:
        settings = load_osint_settings(env={})
        self.assertFalse(settings.live_enabled)
        self.assertEqual(settings.timeout_ms, 3000)
        self.assertEqual(settings.cache_ttl_seconds, 900.0)
        self.assertEqual(settings.user_agent, "")

        called = {"n": 0}

        def boom_transport(*_args):
            called["n"] += 1
            raise AssertionError("Transport must not be invoked when OSINT_LIVE_ENABLED=false")

        for cls, q in (
            (OsmNominatimProvider, "Luanda"),
            (RdapNetworkProvider, "example.org"),
            (GdeltEventsProvider, "energia"),
            (GleifEntitiesProvider, "5493001KJTIIGC8Y1R12"),
        ):
            env = cls(settings=settings, transport=boom_transport, clock=lambda: LOCAL_CLOCK_ISO).query(q)
            self.assertEqual(env.status, ConnectorStatus.INDISPONIVEL)
            self.assertEqual(env.error_code, "OSINT_LIVE_DISABLED")
            self.assertFalse(env.is_synthetic)
            self.assertIsNone(env.payload)
            self.assertEqual(set(env.to_dict().keys()), set(CANONICAL_ENVELOPE_FIELDS))
        self.assertEqual(called["n"], 0)

    def test_osm_nominatim_requires_user_agent_and_enforces_global_rate_limit(self) -> None:
        # Missing User-Agent fails closed
        no_ua = OsmNominatimProvider(
            settings=_enabled_settings(user_agent=""),
            transport=lambda *_args: (200, []),
            clock=lambda: LOCAL_CLOCK_ISO,
        )
        res_no_ua = no_ua.query("Luanda", correlation_id="ua-1")
        self.assertEqual(res_no_ua.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(res_no_ua.error_code, "USER_AGENT_NOT_CONFIGURED")
        self.assertIsNone(res_no_ua.payload)

        now = {"t": 100.0}
        seen_headers: list[dict[str, str]] = []

        def geo_transport(_url: str, headers: dict[str, str], timeout: float):
            self.assertEqual(timeout, 3.0)
            seen_headers.append(dict(headers))
            return 200, [
                {
                    "place_id": 101,
                    "osm_type": "relation",
                    "display_name": "Luanda, Angola contato@example.invalid +244 923 000 111",
                    "lat": "-8.838333",
                    "lon": "13.234444",
                    "category": "boundary",
                    "type": "administrative",
                    "email": "should-drop@example.invalid",
                }
            ]

        p1 = OsmNominatimProvider(
            settings=_enabled_settings(),
            transport=geo_transport,
            monotonic_clock=lambda: now["t"],
            clock=lambda: LOCAL_CLOCK_ISO,
        )
        p2 = OsmNominatimProvider(
            settings=_enabled_settings(),
            transport=geo_transport,
            monotonic_clock=lambda: now["t"],
            clock=lambda: LOCAL_CLOCK_ISO,
        )

        # First call from instance 1 succeeds
        r1 = p1.query("Luanda", correlation_id="osm-1")
        self.assertEqual(r1.status, ConnectorStatus.LIGADO)
        self.assertEqual(seen_headers[0]["User-Agent"], USER_AGENT)
        assert isinstance(r1.payload, dict)
        self.assertEqual(r1.payload["source_provider"], "osm_nominatim")
        self.assertEqual(r1.payload["classification_level"], "PUBLICO")
        self.assertIsNone(r1.payload["fetched_at_source"])
        self.assertFalse(r1.payload["cache_hit"])
        # Anti-PII redacted inline email/phone and dropped email key
        serialized = json.dumps(r1.payload)
        self.assertNotIn("contato@example.invalid", serialized)
        self.assertNotIn("923 000 111", serialized)
        self.assertNotIn("should-drop@example.invalid", serialized)

        # Second distinct query from DIFFERENT instance at +0.5s MUST hit global rate limit
        now["t"] = 100.5
        r2 = p2.query("Benguela", correlation_id="osm-2")
        self.assertEqual(r2.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(r2.error_code, "RATE_LIMIT_EXCEEDED")
        self.assertIsNone(r2.payload)
        self.assertFalse(r2.is_synthetic)

        # At +1.0s global limiter allows next call
        now["t"] = 101.0
        r3 = p2.query("Benguela", correlation_id="osm-3")
        self.assertEqual(r3.status, ConnectorStatus.LIGADO)
        self.assertEqual(len(seen_headers), 2)

    def test_rdap_gdelt_and_gleif_mapping_and_source_vs_local_timestamp(self) -> None:
        # RDAP strips contacts/entities/vcardArray and blocks private IPs
        def rdap_transport(_url: str, _h: dict[str, str], _t: float):
            return 200, {
                "objectClassName": "domain",
                "handle": "DOM-1",
                "ldhName": "example.org",
                "status": ["active"],
                "entities": [{"vcardArray": ["vcard", [["email", {}, "text", "admin@example.org"]]]}],
                "events": [{"eventAction": "last changed", "eventDate": "2026-01-15T10:00:00Z"}],
            }

        rdap = RdapNetworkProvider(settings=_enabled_settings(), transport=rdap_transport, clock=lambda: LOCAL_CLOCK_ISO)
        r_rdap = rdap.query("example.org", correlation_id="rdap-1")
        self.assertEqual(r_rdap.status, ConnectorStatus.LIGADO)
        self.assertEqual(r_rdap.fetched_at_utc, LOCAL_CLOCK_ISO)
        assert isinstance(r_rdap.payload, dict)
        self.assertEqual(r_rdap.payload["fetched_at_source"], "2026-01-15T10:00:00Z")
        self.assertEqual(r_rdap.payload["classification_level"], "PUBLICO")
        self.assertNotIn("admin@example.org", json.dumps(r_rdap.payload))
        self.assertNotIn("vcard", json.dumps(r_rdap.payload).lower())

        # Private IP blocked locally
        r_priv = rdap.query("10.0.0.1", correlation_id="rdap-priv")
        self.assertEqual(r_priv.status, ConnectorStatus.ERRO)
        self.assertEqual(r_priv.error_code, "INVALID_QUERY")

        # GDELT maps public news and converts seendate to UTC ISO-8601 distinct from local clock
        def gdelt_transport(_url: str, _h: dict[str, str], _t: float):
            return 200, {
                "articles": [
                    {
                        "title": "Conferência de energia em Luanda",
                        "url": "https://news.example.invalid/energia",
                        "domain": "news.example.invalid",
                        "language": "Portuguese",
                        "sourcecountry": "Angola",
                        "seendate": "20261220T083000Z",
                    }
                ]
            }

        gdelt = GdeltEventsProvider(settings=_enabled_settings(), transport=gdelt_transport, clock=lambda: LOCAL_CLOCK_ISO)
        r_gdelt = gdelt.query("energia", correlation_id="gdelt-1")
        self.assertEqual(r_gdelt.status, ConnectorStatus.LIGADO)
        self.assertEqual(r_gdelt.fetched_at_utc, LOCAL_CLOCK_ISO)
        assert isinstance(r_gdelt.payload, dict)
        self.assertEqual(r_gdelt.payload["fetched_at_source"], "2026-12-20T08:30:00+00:00")
        self.assertEqual(r_gdelt.payload["source_provider"], "gdelt_events")

        # GLEIF maps public LEI entity without personal records
        def gleif_transport(_url: str, _h: dict[str, str], _t: float):
            return 200, {
                "data": {
                    "id": "5493001KJTIIGC8Y1R12",
                    "attributes": {
                        "lei": "5493001KJTIIGC8Y1R12",
                        "entity": {
                            "legalName": {"name": "Exemplo Institucional SA"},
                            "jurisdiction": "AO",
                            "status": "ACTIVE",
                            "headquartersAddress": {"country": "AO", "city": "Luanda"},
                        },
                        "registration": {
                            "status": "ISSUED",
                            "lastUpdateDate": "2026-11-01T12:00:00Z",
                        },
                    },
                }
            }

        gleif = GleifEntitiesProvider(settings=_enabled_settings(), transport=gleif_transport, clock=lambda: LOCAL_CLOCK_ISO)
        r_gleif = gleif.query("5493001KJTIIGC8Y1R12", correlation_id="gleif-1")
        self.assertEqual(r_gleif.status, ConnectorStatus.LIGADO)
        self.assertEqual(r_gleif.fetched_at_utc, LOCAL_CLOCK_ISO)
        assert isinstance(r_gleif.payload, dict)
        self.assertEqual(r_gleif.payload["fetched_at_source"], "2026-11-01T12:00:00Z")
        self.assertEqual(r_gleif.payload["items"][0]["lei"], "5493001KJTIIGC8Y1R12")
        self.assertEqual(r_gleif.payload["source_provider"], "gleif_entities")

    def test_lru_cache_hit_ttl_expiry_and_capacity_eviction(self) -> None:
        now = {"t": 10.0}
        calls = {"n": 0}

        def transport(_url: str, _h: dict[str, str], _t: float):
            calls["n"] += 1
            return 200, {"articles": [{"title": f"Artigo {calls['n']}", "url": "https://news.example.invalid/a"}]}

        provider = GdeltEventsProvider(
            settings=_enabled_settings(cache_ttl_seconds=20.0, cache_max_entries=2),
            transport=transport,
            monotonic_clock=lambda: now["t"],
            clock=lambda: LOCAL_CLOCK_ISO,
        )

        # Miss -> populate key A
        r1 = provider.query("alpha", correlation_id="c1")
        self.assertEqual(calls["n"], 1)
        assert isinstance(r1.payload, dict)
        self.assertFalse(r1.payload["cache_hit"])

        # Hit -> no network call
        now["t"] = 15.0
        r2 = provider.query("alpha", correlation_id="c2")
        self.assertEqual(calls["n"], 1)
        assert isinstance(r2.payload, dict)
        self.assertTrue(r2.payload["cache_hit"])
        self.assertEqual(r2.correlation_id, "c2")

        # Populate B and C (capacity=2 -> evicts A)
        provider.query("beta")
        provider.query("gamma")
        self.assertEqual(len(provider.cache), 2)
        provider.query("alpha")
        self.assertEqual(calls["n"], 4)

        # TTL expiration triggers fresh fetch
        now["t"] = 50.0
        r_exp = provider.query("alpha")
        self.assertEqual(calls["n"], 5)
        assert isinstance(r_exp.payload, dict)
        self.assertFalse(r_exp.payload["cache_hit"])

    def test_circuit_breaker_opens_recovers_and_never_falls_back_to_simulated(self) -> None:
        now = {"t": 100.0}
        state = {"fail": True, "calls": 0}

        def flaky_transport(_url: str, _h: dict[str, str], _t: float):
            state["calls"] += 1
            if state["fail"]:
                raise TimeoutError("upstream timeout")
            return 200, {"articles": [{"title": "Recuperado", "url": "https://news.example.invalid/ok"}]}

        provider = GdeltEventsProvider(
            settings=_enabled_settings(cb_failure_threshold=2, cb_recovery_seconds=30.0),
            transport=flaky_transport,
            monotonic_clock=lambda: now["t"],
            clock=lambda: LOCAL_CLOCK_ISO,
        )

        # Two consecutive timeouts open the breaker
        f1 = provider.query("tema1")
        f2 = provider.query("tema2")
        self.assertEqual(f1.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(f1.error_code, "TIMEOUT")
        self.assertEqual(f2.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(f2.error_code, "TIMEOUT")
        self.assertEqual(provider.circuit_breaker.state, "OPEN")
        self.assertEqual(state["calls"], 2)

        # While OPEN, transport is NOT called and no synthetic fallback occurs
        now["t"] = 110.0
        blocked = provider.query("tema3")
        self.assertEqual(blocked.status, ConnectorStatus.INDISPONIVEL)
        self.assertEqual(blocked.error_code, "CIRCUIT_OPEN")
        self.assertFalse(blocked.is_synthetic)
        self.assertIsNone(blocked.payload)
        self.assertEqual(state["calls"], 2)

        # After recovery window, HALF_OPEN allows probe and closes on success
        now["t"] = 131.0
        state["fail"] = False
        recovered = provider.query("tema3")
        self.assertEqual(recovered.status, ConnectorStatus.LIGADO)
        self.assertEqual(provider.circuit_breaker.state, "CLOSED")
        self.assertEqual(state["calls"], 3)

    def test_invalid_payloads_and_anti_pii_strip_helper(self) -> None:
        bad_gleif = GleifEntitiesProvider(
            settings=_enabled_settings(),
            transport=lambda *_args: (200, {"data": [{"attributes": {"lei": "SHORT"}}]}),
            clock=lambda: LOCAL_CLOCK_ISO,
        )
        env = bad_gleif.query("banco")
        self.assertEqual(env.status, ConnectorStatus.ERRO)
        self.assertEqual(env.error_code, "INVALID_UPSTREAM_PAYLOAD")
        self.assertIsNone(env.payload)
        self.assertFalse(env.is_synthetic)

        cleaned = strip_pii_fields(
            {
                "title": "Nota pública com email@exemplo.ao e +244 912 345 678",
                "email": "drop@exemplo.ao",
                "phone": "999999999",
                "vcardArray": ["vcard"],
                "nested": {"nif": "000123456", "safe": "ok"},
            }
        )
        self.assertNotIn("email", cleaned)
        self.assertNotIn("phone", cleaned)
        self.assertNotIn("vcardArray", cleaned)
        self.assertNotIn("nif", cleaned["nested"])
        self.assertEqual(cleaned["nested"]["safe"], "ok")
        self.assertNotIn("email@exemplo.ao", cleaned["title"])
        self.assertNotIn("912 345 678", cleaned["title"])


if __name__ == "__main__":
    unittest.main()
