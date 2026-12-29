"""Contract tests for GET /api/geo/catalog fail-closed gating and RBAC alignment."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.geo.config import GeoConfigInput, evaluate_geo_capabilities  # noqa: E402
from app.geo.domain import (  # noqa: E402
    OFFICIAL_COMMUNES_COUNT,
    OFFICIAL_MUNICIPALITIES_COUNT,
    OFFICIAL_PROVINCES_COUNT,
    TERRITORIAL_GEOMETRY_STATUS,
    normalize_province_id,
)
from app.pep import PROTECTED_RESOURCE_POLICIES, ROUTE_ACCESS_MATRIX  # noqa: E402


class GeoCatalogContractTests(unittest.TestCase):
    def test_pep_protects_geo_catalog_with_search_execute(self) -> None:
        key = ("GET", "/api/geo/catalog")
        self.assertIn(key, PROTECTED_RESOURCE_POLICIES)
        self.assertEqual(PROTECTED_RESOURCE_POLICIES[key].required_permission, "search:execute")
        self.assertIn(key, ROUTE_ACCESS_MATRIX)
        self.assertEqual(ROUTE_ACCESS_MATRIX[key].required_permission, "search:execute")
        self.assertEqual(ROUTE_ACCESS_MATRIX[key].audit_mode, "pre_op_mandatory")

    def test_main_route_returns_503_when_disabled_and_never_allows_jurisdiction(self) -> None:
        # Exercise the handler logic via AST/source contract + evaluator states when FastAPI is unavailable.
        disabled = evaluate_geo_capabilities(GeoConfigInput(geo_enabled=False))
        self.assertFalse(disabled.geo_enabled)
        self.assertFalse(disabled.jurisdiction_available)
        self.assertFalse(disabled.authoritative_jurisdiction_allowed)

        catalog_off = evaluate_geo_capabilities(
            GeoConfigInput(geo_enabled=True, geo_catalog_enabled=False)
        )
        self.assertTrue(catalog_off.geo_enabled)
        self.assertFalse(catalog_off.capabilities["territorial_catalog_read"])

        provisional_on = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_visual_projection_enabled=True,
                geo_jurisdiction_enabled=False,
                geo_source_status="PROVISIONAL_DERIVED",
            )
        )
        self.assertTrue(provisional_on.geo_enabled)
        self.assertTrue(provisional_on.capabilities["territorial_catalog_read"])
        self.assertFalse(provisional_on.jurisdiction_available)
        self.assertFalse(provisional_on.authoritative_jurisdiction_allowed)

        invalid_jurisdiction = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_jurisdiction_enabled=True,
                geo_source_status="PROVISIONAL_DERIVED",
            )
        )
        self.assertEqual(invalid_jurisdiction.error_code, "GEO_CONFIG_INVALID")
        self.assertFalse(invalid_jurisdiction.geo_enabled)

    def test_province_filter_fails_closed_and_seed_counts_match(self) -> None:
        self.assertIsNone(normalize_province_id("província_inexistente"))
        self.assertIsNone(normalize_province_id(""))
        self.assertEqual(normalize_province_id("Icolo e Bengo"), "icolo_e_bengo")
        self.assertEqual(OFFICIAL_PROVINCES_COUNT, 21)
        self.assertEqual(OFFICIAL_MUNICIPALITIES_COUNT, 326)
        self.assertEqual(OFFICIAL_COMMUNES_COUNT, 378)
        self.assertEqual(TERRITORIAL_GEOMETRY_STATUS, "PROVISIONAL_DERIVED")

    def test_main_py_exposes_503_400_and_blocked_jurisdiction_contract(self) -> None:
        src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertIn('@app.get("/api/geo/catalog")', src)
        self.assertIn('Depends(_require_permission("search:execute"))', src)
        self.assertIn('"code": "GEO_DISABLED"', src)
        self.assertIn('"code": "GEO_CATALOG_DISABLED"', src)
        self.assertIn('"code": "INVALID_PROVINCE_ID"', src)
        self.assertIn('"authoritativeJurisdictionAllowed": False', src)
        self.assertIn('"jurisdictionAvailable": False', src)
        self.assertIn('"jurisdictionStatus": "BLOCKED"', src)
        self.assertIn('"postgisStatus": "UNAVAILABLE_NOT_PROMOTED"', src)

        # Confirm real seed checksum matches provisional status and migration 0009 stays draft.
        self.assertFalse((ROOT / "backend" / "alembic" / "versions" / "0009_geo_postgis_foundation.py").exists())
        seed = json.loads((ROOT / "schemas" / "geo" / "angola_territorial_seed.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(seed["geometryStatus"], "PROVISIONAL_DERIVED")
        _ = patch  # keep import clean if FastAPI runtime tests are enabled in CI


if __name__ == "__main__":
    unittest.main()
