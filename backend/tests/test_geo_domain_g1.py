from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

from backend.app.geo.domain import (
    ANGOLA_PROJECTED_PROVINCES,
    ANGOLA_VIEWBOX_HEIGHT,
    ANGOLA_VIEWBOX_WIDTH,
    OFFICIAL_COMMUNES_COUNT,
    OFFICIAL_COMMUNES_SEED,
    OFFICIAL_MUNICIPALITIES_COUNT,
    OFFICIAL_MUNICIPALITIES_SEED,
    OFFICIAL_PROVINCE_IDS,
    OFFICIAL_PROVINCES_COUNT,
    OFFICIAL_PROVINCES_SEED,
    TERRITORIAL_GEOMETRY_STATUS,
    GeoAuthzRef,
    GeoCoordinateSample,
    GeoProvenance,
    SpatialObservation,
    assert_no_coordinate_leak_in_audit,
    assert_official_province_id,
    get_deterministic_province_marker_slots,
    is_point_in_polygon,
    is_within_angola_bbox_coarse,
    normalize_province_id,
    strict_parse_svg_absolute_polygon_path,
    validate_coordinate_sample,
    validate_official_catalog_seed,
    validate_spatial_observation,
    validate_temporal_validity,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestGeoDomainG1(unittest.TestCase):
    def test_catalog_seed_audit_passes(self) -> None:
        audit = validate_official_catalog_seed()
        self.assertTrue(audit["valid"], msg=str(audit["errors"]))
        self.assertEqual(
            audit["stats"],
            {
                "provinces": OFFICIAL_PROVINCES_COUNT,
                "municipalities": OFFICIAL_MUNICIPALITIES_COUNT,
                "communes": OFFICIAL_COMMUNES_COUNT,
            },
        )
        self.assertEqual(TERRITORIAL_GEOMETRY_STATUS, "PROVISIONAL_DERIVED")
        self.assertEqual(len(OFFICIAL_PROVINCES_SEED), 21)
        self.assertEqual(len(OFFICIAL_MUNICIPALITIES_SEED), 326)
        self.assertEqual(len(OFFICIAL_COMMUNES_SEED), 378)

    def test_normalize_province_id_fail_closed(self) -> None:
        self.assertEqual(normalize_province_id("Uíge"), "uige")
        self.assertEqual(normalize_province_id("ICB"), "icolo_e_bengo")
        self.assertEqual(normalize_province_id("Moxico Leste"), "moxico_leste")
        self.assertIsNone(normalize_province_id("UNKNOWN"))
        self.assertIsNone(normalize_province_id(""))
        self.assertIsNone(normalize_province_id(None))
        self.assertIsNone(normalize_province_id("   "))
        with self.assertRaises(ValueError):
            assert_official_province_id("prov_inexistente")

    def test_all_21_polygons_bounds_and_centers(self) -> None:
        self.assertEqual(len(ANGOLA_PROJECTED_PROVINCES), 21)
        self.assertEqual(
            tuple(p.province_id for p in ANGOLA_PROJECTED_PROVINCES),
            OFFICIAL_PROVINCE_IDS,
        )
        for prov in ANGOLA_PROJECTED_PROVINCES:
            self.assertEqual(prov.geometry_status, "PROVISIONAL_DERIVED")
            pts = strict_parse_svg_absolute_polygon_path(prov.path_d)
            self.assertGreaterEqual(len(pts), 3)
            for x, y in pts:
                self.assertGreaterEqual(x, 0.0)
                self.assertLessEqual(x, ANGOLA_VIEWBOX_WIDTH)
                self.assertGreaterEqual(y, 0.0)
                self.assertLessEqual(y, ANGOLA_VIEWBOX_HEIGHT)
            self.assertTrue(
                is_point_in_polygon(prov.center[0], prov.center[1], pts),
                msg=f"Center outside polygon for {prov.province_id}",
            )

    def test_strict_svg_parser_rejects_unsupported_syntax(self) -> None:
        invalid_paths = [
            "m10 10 L20 20 L10 30 Z",
            "M10 10 l10 10 L10 30 Z",
            "M10 10 C20 20 30 30 40 40 Z",
            "M10 10 Q20 20 30 30 Z",
            "M10 10 H20 V30 Z",
            "M10 10 A5 5 0 0 1 20 20 Z",
            "M10 10 L20 20 L30 10",
            "M10 10 20 20 L30 10 Z",
            "M10 10 L20 20 L30 10 Z M40 40 L50 50 L60 40 Z",
            "M10 10 L20 20 Z",
            "",
        ]
        for bad in invalid_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    strict_parse_svg_absolute_polygon_path(bad)

    def test_deterministic_marker_aggregation_inside_polygons(self) -> None:
        for prov in ANGOLA_PROJECTED_PROVINCES:
            pts = strict_parse_svg_absolute_polygon_path(prov.path_d)
            slots = get_deterministic_province_marker_slots(prov.province_id, 10)
            self.assertEqual(sum(s["weight"] for s in slots), 10)
            clusters = [s for s in slots if s["is_cluster"]]
            self.assertEqual(len(clusters), 1)
            self.assertEqual(clusters[0]["weight"], 5)
            for s in slots:
                self.assertTrue(
                    is_point_in_polygon(s["x"], s["y"], pts),
                    msg=f"Slot outside {prov.province_id}: {s}",
                )
            self.assertEqual(slots, get_deterministic_province_marker_slots(prov.province_id, 10))

    def test_observation_validation_and_redaction(self) -> None:
        sample = GeoCoordinateSample(
            latitude=-8.8383,
            longitude=13.2344,
            srid="EPSG:4326",
            accuracy_meters=12.5,
            captured_at_utc="2026-12-28T10:00:00Z",
            source="SYNTHETIC_DEMO",
            verification_state="PROVISIONAL",
            authorization_ref="AUTH-G1-TEST-001",
        )
        obs = SpatialObservation(
            observation_id="obs-001",
            province_id="luanda",
            resolved_unit_code=None,
            coordinate_sample=sample,
            authz=GeoAuthzRef(
                tenant_id=None,
                classification_rank=1,
                compartment_id=None,
                authorization_ref="AUTH-G1-TEST-001",
            ),
            provenance=GeoProvenance(
                origin="SYNTHETIC_DEMO",
                source_id="g1-unit-test",
                dataset_version="angola-rdpa-2024.14.2-provisional.v1",
                srid="EPSG:4326",
                is_synthetic=True,
            ),
            is_synthetic=True,
        )
        self.assertEqual(validate_spatial_observation(obs), [])
        self.assertNotIn("-8.8383", repr(sample))
        self.assertNotIn("13.2344", repr(sample))
        self.assertNotIn("-8.8383", repr(obs))
        summary = obs.to_audit_summary()
        self.assertNotIn("-8.8383", json.dumps(summary))
        self.assertNotIn("13.2344", json.dumps(summary))
        assert_no_coordinate_leak_in_audit(summary)
        with self.assertRaises(ValueError):
            assert_no_coordinate_leak_in_audit({"latitude": -8.8383})
        self.assertTrue(is_within_angola_bbox_coarse(-8.8383, 13.2344))
        self.assertFalse(is_within_angola_bbox_coarse(38.7223, -9.1393))
        self.assertTrue(
            validate_coordinate_sample(
                GeoCoordinateSample(
                    latitude=-8.8,
                    longitude=13.2,
                    srid="EPSG:4326",
                    accuracy_meters=-5.0,
                    captured_at_utc="2026-12-28T10:00:00Z",
                    source="GPS_AUTHORIZED",
                    verification_state="PROVISIONAL",
                    authorization_ref="",
                )
            )
        )
        self.assertTrue(validate_temporal_validity("2026-05-01", "2026-04-01"))

    def test_ts_python_exact_parity(self) -> None:
        script = (
            "import { OFFICIAL_PROVINCES_SEED, OFFICIAL_MUNICIPALITIES_SEED, OFFICIAL_COMMUNES_SEED } "
            "from './src/geo/domain/angolaGeography.ts'; "
            "import { ANGOLA_PROJECTED_PROVINCES } from './src/geo/domain/angolaVectorMapData.ts'; "
            "import { getDeterministicProvinceMarkerSlots } from './src/geo/domain/provinceGeometry.ts'; "
            "console.log(JSON.stringify({"
            "provinces: OFFICIAL_PROVINCES_SEED.map(p => [p.id, p.code, p.name, p.capital, p.region]),"
            "municipalities: OFFICIAL_MUNICIPALITIES_SEED.map(m => [m.id, m.provinceId, m.name, m.isProvincialSeat]),"
            "communes: OFFICIAL_COMMUNES_SEED.map(c => [c.id, c.municipalityId, c.provinceId, c.name]),"
            "centers: ANGOLA_PROJECTED_PROVINCES.map(p => [p.provinceId, p.center[0], p.center[1]]),"
            "luandaSlots10: getDeterministicProvinceMarkerSlots('luanda', 10).map(s => [s.x, s.y, s.weight, s.isCluster])"
            "}));"
        )
        res = subprocess.run(
            ["npx", "tsx", "-e", script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        ts_data = json.loads(res.stdout)
        self.assertEqual(
            ts_data["provinces"],
            [[p.id, p.code, p.name, p.capital, p.region] for p in OFFICIAL_PROVINCES_SEED],
        )
        self.assertEqual(
            ts_data["municipalities"],
            [[m.id, m.province_id, m.name, m.is_provincial_seat] for m in OFFICIAL_MUNICIPALITIES_SEED],
        )
        self.assertEqual(
            ts_data["communes"],
            [[c.id, c.municipality_id, c.province_id, c.name] for c in OFFICIAL_COMMUNES_SEED],
        )
        self.assertEqual(
            ts_data["centers"],
            [[p.province_id, p.center[0], p.center[1]] for p in ANGOLA_PROJECTED_PROVINCES],
        )
        py_slots = get_deterministic_province_marker_slots("luanda", 10)
        self.assertEqual(
            ts_data["luandaSlots10"],
            [[s["x"], s["y"], s["weight"], s["is_cluster"]] for s in py_slots],
        )

    def test_python_geo_domain_has_no_tech_imports(self) -> None:
        forbidden = ["sqlalchemy", "geoalchemy2", "fastapi", "psycopg", "httpx", "firebase"]
        for rel in ("backend/app/geo/domain.py", "backend/app/geo/ports.py"):
            src = (REPO_ROOT / rel).read_text(encoding="utf-8").lower()
            for tok in forbidden:
                self.assertNotIn(f"import {tok}", src, msg=f"Forbidden import {tok} in {rel}")
                self.assertNotIn(f"from {tok}", src, msg=f"Forbidden import {tok} in {rel}")


if __name__ == "__main__":
    unittest.main()
