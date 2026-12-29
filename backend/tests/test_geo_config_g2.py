"""SINSE 2.0 — Phase G2 geospatial capability contract & Settings validation tests."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from backend.app.geo.config import (
    GEO_CAPABILITY_KEYS,
    GEO_CONTRACT_ID,
    GEO_CONTRACT_META,
    GEO_CONTRACT_VERSION,
    GEO_OFFICIAL_JURISDICTION_ORIGINS,
    GEO_PROHIBITED_JURISDICTION_ORIGINS,
    GeoConfigInput,
    assert_origin_allowed_for_jurisdiction,
    evaluate_geo_capabilities,
    is_origin_allowed_for_jurisdiction,
    resolve_visual_geo_fallback_state,
    safe_resolve_geo_runtime_state,
    validate_geo_config,
)
from backend.app.geo.domain import (
    TERRITORIAL_DATASET_VERSION,
    TERRITORIAL_GEOMETRY_STATUS,
    TERRITORIAL_SRID,
    assert_no_coordinate_leak_in_audit,
)

_HAS_PYDANTIC_SETTINGS = bool(
    importlib.util.find_spec("pydantic") and importlib.util.find_spec("pydantic_settings")
)
if _HAS_PYDANTIC_SETTINGS:
    from pydantic import ValidationError
    from backend.app.config import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
VALID_SHA256 = "a" * 64
OFFICIAL_DATASET_VERSION = "igca-rdpa-2026.1-official"


def _clean_settings(**overrides: object) -> object:
    env_keys = [k for k in os.environ if k.startswith("GEO_")]
    patched = {k: "" for k in env_keys}
    with mock.patch.dict(os.environ, patched, clear=False):
        for k in env_keys:
            os.environ.pop(k, None)
        return Settings(_env_file=None, **overrides)  # type: ignore[arg-type]


class GeoConfigG2Tests(unittest.TestCase):
    def test_contract_is_declarative_and_aligned_with_g1(self) -> None:
        self.assertEqual(GEO_CONTRACT_ID, "sinse.geo.capabilities.v1")
        self.assertEqual(GEO_CONTRACT_VERSION, "1.0.0")
        self.assertEqual(GEO_CONTRACT_META["masterConfigOwner"], "backend/app/config.py")
        seed_ref = GEO_CONTRACT_META["seedReference"]
        self.assertEqual(seed_ref["datasetVersion"], TERRITORIAL_DATASET_VERSION)
        self.assertEqual(seed_ref["geometryStatus"], TERRITORIAL_GEOMETRY_STATUS)
        self.assertEqual(seed_ref["srid"], TERRITORIAL_SRID)
        self.assertTrue(GEO_CONTRACT_META["provenance"]["noImplicitPromotion"])
        self.assertTrue(GEO_CONTRACT_META["privacyInvariants"]["failClosedOnConfigError"])
        self.assertTrue(GEO_CONTRACT_META["privacyInvariants"]["noPartialActivation"])
        for cap_key, cap_def in GEO_CONTRACT_META["capabilities"].items():
            self.assertNotIn("default", cap_def, cap_key)
            self.assertNotIn("defaultValue", cap_def, cap_key)
            self.assertNotIn("enabled", cap_def, cap_key)
            self.assertIsInstance(cap_def.get("envFlag"), str)
        self.assertEqual(GEO_OFFICIAL_JURISDICTION_ORIGINS, frozenset({"OFFICIAL_IGCA"}))
        self.assertIn("PROVISIONAL_DERIVED", GEO_PROHIBITED_JURISDICTION_ORIGINS)

    def test_default_geo_config_input_fails_closed_and_disabled(self) -> None:
        cfg = GeoConfigInput()
        self.assertFalse(cfg.geo_enabled)
        self.assertFalse(cfg.geo_catalog_enabled)
        self.assertFalse(cfg.geo_visual_projection_enabled)
        self.assertFalse(cfg.geo_jurisdiction_enabled)
        self.assertFalse(cfg.geo_external_tiles_enabled)
        self.assertFalse(cfg.geo_gps_capture_enabled)
        self.assertEqual(cfg.geo_source_status, "PROVISIONAL_DERIVED")
        self.assertEqual(cfg.geo_gps_max_accuracy_meters, 0.0)

        state = evaluate_geo_capabilities(cfg)
        self.assertFalse(state.geo_enabled)
        self.assertIsNone(state.dataset_version)
        self.assertIsNone(state.error_code)
        self.assertFalse(state.jurisdiction_available)
        self.assertFalse(state.authoritative_jurisdiction_allowed)
        self.assertTrue(all(not state.capabilities[k] for k in GEO_CAPABILITY_KEYS))
        assert_no_coordinate_leak_in_audit(state.to_audit_summary())

    def test_valid_capability_activations_respect_scope_and_separation(self) -> None:
        empty_on = evaluate_geo_capabilities(GeoConfigInput(geo_enabled=True))
        self.assertTrue(empty_on.geo_enabled)
        self.assertTrue(all(not empty_on.capabilities[k] for k in GEO_CAPABILITY_KEYS))
        self.assertFalse(empty_on.jurisdiction_available)

        visual = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_visual_projection_enabled=True,
            )
        )
        self.assertTrue(visual.geo_enabled)
        self.assertEqual(visual.dataset_version, TERRITORIAL_DATASET_VERSION)
        self.assertTrue(visual.capabilities["territorial_catalog_read"])
        self.assertTrue(visual.capabilities["svg_visual_projection"])
        self.assertFalse(visual.capabilities["jurisdictional_resolution"])
        self.assertFalse(visual.capabilities["external_tiles"])
        self.assertFalse(visual.capabilities["gps_capture"])
        self.assertFalse(visual.jurisdiction_available)
        self.assertFalse(visual.authoritative_jurisdiction_allowed)

        aux = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_external_tiles_enabled=True,
                geo_tiles_provider_id="licensed-provider-ao",
                geo_tiles_license_ref="LIC-2026-001",
                geo_gps_capture_enabled=True,
                geo_gps_max_accuracy_meters=50.0,
            )
        )
        self.assertTrue(aux.capabilities["external_tiles"])
        self.assertTrue(aux.capabilities["gps_capture"])
        self.assertFalse(aux.capabilities["territorial_catalog_read"])
        self.assertFalse(aux.jurisdiction_available)

        official = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_jurisdiction_enabled=True,
                geo_source_status="OFFICIAL_IGCA",
                geo_dataset_version=OFFICIAL_DATASET_VERSION,
                geo_dataset_checksum_sha256=VALID_SHA256,
            )
        )
        self.assertTrue(official.geo_enabled)
        self.assertEqual(official.source_status, "OFFICIAL_IGCA")
        self.assertEqual(official.dataset_version, OFFICIAL_DATASET_VERSION)
        self.assertTrue(official.capabilities["territorial_catalog_read"])
        self.assertFalse(official.capabilities["svg_visual_projection"])
        self.assertTrue(official.capabilities["jurisdictional_resolution"])
        self.assertTrue(official.jurisdiction_available)
        self.assertTrue(official.authoritative_jurisdiction_allowed)

    def test_invalid_configs_rejected_atomically_without_partial_activation(self) -> None:
        invalid_kwargs_list: list[tuple[str, dict[str, object]]] = [
            ("orphan subflag", {"geo_enabled": False, "geo_catalog_enabled": True}),
            ("visual without catalog", {"geo_enabled": True, "geo_visual_projection_enabled": True}),
            (
                "jurisdiction on PROVISIONAL_DERIVED",
                {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_source_status": "PROVISIONAL_DERIVED",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": VALID_SHA256,
                },
            ),
            (
                "implicit promotion of provisional dataset",
                {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_source_status": "OFFICIAL_IGCA",
                    "geo_dataset_version": TERRITORIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": VALID_SHA256,
                },
            ),
            (
                "OFFICIAL_IGCA missing checksum",
                {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_source_status": "OFFICIAL_IGCA",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": "",
                },
            ),
            (
                "OFFICIAL_IGCA invalid checksum",
                {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_source_status": "OFFICIAL_IGCA",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": "deadbeef",
                },
            ),
            (
                "tiles missing license",
                {
                    "geo_enabled": True,
                    "geo_external_tiles_enabled": True,
                    "geo_tiles_provider_id": "licensed-provider-ao",
                },
            ),
            (
                "tiles missing provider",
                {
                    "geo_enabled": True,
                    "geo_external_tiles_enabled": True,
                    "geo_tiles_license_ref": "LIC-2026-001",
                },
            ),
            (
                "gps zero accuracy",
                {
                    "geo_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": 0.0,
                },
            ),
            (
                "gps negative accuracy",
                {
                    "geo_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": -10.0,
                },
            ),
            (
                "gps NaN accuracy",
                {
                    "geo_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": float("nan"),
                },
            ),
            (
                "gps above 5000m limit",
                {
                    "geo_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": 5000.1,
                },
            ),
            (
                "unknown source status",
                {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_source_status": "GOOGLE_MAPS_FREE",
                },
            ),
            (
                "non-boolean flag",
                {
                    "geo_enabled": "true",
                    "geo_catalog_enabled": True,
                },
            ),
            (
                "boolean accuracy",
                {
                    "geo_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": True,
                },
            ),
        ]
        for label, kwargs in invalid_kwargs_list:
            cfg = GeoConfigInput(**kwargs)  # type: ignore[arg-type]
            self.assertTrue(validate_geo_config(cfg), msg=label)
            state = evaluate_geo_capabilities(cfg)
            self.assertFalse(state.geo_enabled, msg=label)
            self.assertEqual(state.error_code, "GEO_CONFIG_INVALID", msg=label)
            self.assertTrue(all(not state.capabilities[k] for k in GEO_CAPABILITY_KEYS), msg=label)
            self.assertFalse(state.jurisdiction_available, msg=label)

    def test_backend_config_py_ast_defines_all_fail_closed_geo_flags_and_validators(self) -> None:
        config_path = REPO_ROOT / "backend" / "app" / "config.py"
        tree = ast.parse(config_path.read_text(encoding="utf-8"))

        expected_defaults: dict[str, object] = {
            "geo_enabled": False,
            "geo_catalog_enabled": False,
            "geo_visual_projection_enabled": False,
            "geo_jurisdiction_enabled": False,
            "geo_external_tiles_enabled": False,
            "geo_gps_capture_enabled": False,
            "geo_source_status": "PROVISIONAL_DERIVED",
            "geo_dataset_version": "",
            "geo_dataset_checksum_sha256": "",
            "geo_tiles_provider_id": "",
            "geo_tiles_license_ref": "",
            "geo_gps_max_accuracy_meters": 0.0,
        }

        settings_cls = next(
            node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "Settings"
        )
        found_defaults: dict[str, object] = {}
        method_names: set[str] = set()
        for item in settings_cls.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                if item.target.id in expected_defaults:
                    found_defaults[item.target.id] = ast.literal_eval(item.value)
            elif isinstance(item, ast.FunctionDef):
                method_names.add(item.name)

        self.assertEqual(found_defaults, expected_defaults)
        for required_method in (
            "validate_geo_enabled",
            "validate_geo_catalog_enabled",
            "validate_geo_visual_projection_enabled",
            "validate_geo_jurisdiction_enabled",
            "validate_geo_external_tiles_enabled",
            "validate_geo_gps_capture_enabled",
            "validate_geo_gps_max_accuracy_meters",
            "to_geo_config_input",
            "geo_runtime_state",
            "validate_geo_settings",
        ):
            self.assertIn(required_method, method_names)

        src = config_path.read_text(encoding="utf-8")
        self.assertIn("def _parse_strict_geo_bool", src)
        self.assertIn("validate_geo_config(self.to_geo_config_input())", src)
        self.assertIn("evaluate_geo_capabilities(self.to_geo_config_input())", src)

    @unittest.skipUnless(_HAS_PYDANTIC_SETTINGS, "pydantic/pydantic_settings not installed in offline interpreter")
    def test_settings_runtime_validation_with_pydantic(self) -> None:
        settings = _clean_settings()
        state = settings.geo_runtime_state()  # type: ignore[attr-defined]
        self.assertFalse(state.geo_enabled)
        self.assertIsNone(state.error_code)

        for bad_value in ("yes", "1", "on"):
            with self.assertRaises(ValidationError):
                _clean_settings(geo_enabled=bad_value)

        with self.assertRaises(ValidationError):
            _clean_settings(geo_enabled=False, geo_catalog_enabled=True)

        with self.assertRaises(ValidationError):
            _clean_settings(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_jurisdiction_enabled=True,
                geo_source_status="PROVISIONAL_DERIVED",
                geo_dataset_version=OFFICIAL_DATASET_VERSION,
                geo_dataset_checksum_sha256=VALID_SHA256,
            )

        official = _clean_settings(
            geo_enabled=True,
            geo_catalog_enabled=True,
            geo_jurisdiction_enabled=True,
            geo_source_status="OFFICIAL_IGCA",
            geo_dataset_version=OFFICIAL_DATASET_VERSION,
            geo_dataset_checksum_sha256=VALID_SHA256,
        ).geo_runtime_state()  # type: ignore[attr-defined]
        self.assertTrue(official.jurisdiction_available)

    def test_safe_wrapper_fails_closed_on_loader_exception(self) -> None:
        def _boom() -> GeoConfigInput:
            raise RuntimeError("broken config source")

        state = safe_resolve_geo_runtime_state(_boom)
        self.assertFalse(state.geo_enabled)
        self.assertEqual(state.source_status, "UNAVAILABLE")
        self.assertEqual(state.error_code, "GEO_CONFIG_LOAD_FAILED")
        self.assertTrue(all(not state.capabilities[k] for k in GEO_CAPABILITY_KEYS))
        self.assertFalse(state.jurisdiction_available)

    def test_provisional_origin_blocked_for_jurisdiction(self) -> None:
        self.assertTrue(is_origin_allowed_for_jurisdiction("OFFICIAL_IGCA"))
        assert_origin_allowed_for_jurisdiction("OFFICIAL_IGCA")
        for blocked in (
            "PROVISIONAL_DERIVED",
            "LICENSED_VENDOR",
            "USER_AUTHORIZED_GPS",
            "MANUAL_DECLARED",
            "SYNTHETIC_DEMO",
            "UNAVAILABLE",
            "",
        ):
            self.assertFalse(is_origin_allowed_for_jurisdiction(blocked), blocked)
            with self.assertRaises(ValueError):
                assert_origin_allowed_for_jurisdiction(blocked)

    def test_env_example_contains_all_geo_flags_fail_closed(self) -> None:
        env_text = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        expected_lines = (
            "GEO_ENABLED=false",
            "GEO_CATALOG_ENABLED=false",
            "GEO_VISUAL_PROJECTION_ENABLED=false",
            "GEO_JURISDICTION_ENABLED=false",
            "GEO_EXTERNAL_TILES_ENABLED=false",
            "GEO_GPS_CAPTURE_ENABLED=false",
            "GEO_SOURCE_STATUS=PROVISIONAL_DERIVED",
            "GEO_DATASET_VERSION=",
            "GEO_DATASET_CHECKSUM_SHA256=",
            "GEO_TILES_PROVIDER_ID=",
            "GEO_TILES_LICENSE_REF=",
            "GEO_GPS_MAX_ACCURACY_METERS=0",
        )
        lines = {line.strip() for line in env_text.splitlines()}
        for expected in expected_lines:
            self.assertIn(expected, lines)

    def test_geo_config_module_has_no_forbidden_tech_imports(self) -> None:
        path = REPO_ROOT / "backend" / "app" / "geo" / "config.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        forbidden = ("sqlalchemy", "geoalchemy2", "fastapi", "pydantic", "psycopg", "httpx", "firebase")
        imported: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name.lower() for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module.lower())
        for mod in imported:
            for bad in forbidden:
                self.assertFalse(mod == bad or mod.startswith(f"{bad}."), f"Forbidden import: {mod}")

    def test_audit_summary_has_no_coordinate_keys(self) -> None:
        state = evaluate_geo_capabilities(
            GeoConfigInput(
                geo_enabled=True,
                geo_catalog_enabled=True,
                geo_visual_projection_enabled=True,
                geo_gps_capture_enabled=True,
                geo_gps_max_accuracy_meters=25.0,
            )
        )
        summary = state.to_audit_summary()
        assert_no_coordinate_leak_in_audit(summary)
        serialized = json.dumps(summary).lower()
        for forbidden in ("latitude", "longitude", "coordinates", "coordenadas", '"lat"', '"lon"', '"lng"', '"gps"'):
            self.assertNotIn(forbidden, serialized)

    def test_ts_python_parity_for_capability_evaluation(self) -> None:
        cases = [
            {
                "name": "default",
                "py": {},
                "ts": {
                    "geoEnabled": False,
                    "geoCatalogEnabled": False,
                    "geoVisualProjectionEnabled": False,
                    "geoJurisdictionEnabled": False,
                    "geoExternalTilesEnabled": False,
                    "geoGpsCaptureEnabled": False,
                    "geoSourceStatus": "PROVISIONAL_DERIVED",
                    "geoDatasetVersion": "",
                    "geoDatasetChecksumSha256": "",
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
            {
                "name": "provisional_visual",
                "py": {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_visual_projection_enabled": True,
                    "geo_source_status": "PROVISIONAL_DERIVED",
                },
                "ts": {
                    "geoEnabled": True,
                    "geoCatalogEnabled": True,
                    "geoVisualProjectionEnabled": True,
                    "geoJurisdictionEnabled": False,
                    "geoExternalTilesEnabled": False,
                    "geoGpsCaptureEnabled": False,
                    "geoSourceStatus": "PROVISIONAL_DERIVED",
                    "geoDatasetVersion": "",
                    "geoDatasetChecksumSha256": "",
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
            {
                "name": "invalid_provisional_jurisdiction",
                "py": {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_source_status": "PROVISIONAL_DERIVED",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": VALID_SHA256,
                },
                "ts": {
                    "geoEnabled": True,
                    "geoCatalogEnabled": True,
                    "geoVisualProjectionEnabled": False,
                    "geoJurisdictionEnabled": True,
                    "geoExternalTilesEnabled": False,
                    "geoGpsCaptureEnabled": False,
                    "geoSourceStatus": "PROVISIONAL_DERIVED",
                    "geoDatasetVersion": OFFICIAL_DATASET_VERSION,
                    "geoDatasetChecksumSha256": VALID_SHA256,
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
            {
                "name": "official_igca",
                "py": {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_source_status": "OFFICIAL_IGCA",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": VALID_SHA256,
                },
                "ts": {
                    "geoEnabled": True,
                    "geoCatalogEnabled": True,
                    "geoVisualProjectionEnabled": False,
                    "geoJurisdictionEnabled": True,
                    "geoExternalTilesEnabled": False,
                    "geoGpsCaptureEnabled": False,
                    "geoSourceStatus": "OFFICIAL_IGCA",
                    "geoDatasetVersion": OFFICIAL_DATASET_VERSION,
                    "geoDatasetChecksumSha256": VALID_SHA256,
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
        ]
        ts_payload = json.dumps([c["ts"] for c in cases])
        script = (
            "import { evaluateGeoCapabilities } from './src/geo/config.ts';\n"
            f"const inputs = {ts_payload};\n"
            "console.log(JSON.stringify(inputs.map((c) => evaluateGeoCapabilities(c))));\n"
        )
        proc = subprocess.run(
            ["npx", "tsx", "-e", script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        ts_results = json.loads(proc.stdout)
        self.assertEqual(len(ts_results), len(cases))

        for case, ts_state in zip(cases, ts_results):
            py_state = evaluate_geo_capabilities(GeoConfigInput(**case["py"]))  # type: ignore[arg-type]
            self.assertEqual(py_state.contract_version, ts_state["contractVersion"], case["name"])
            self.assertEqual(py_state.geo_enabled, ts_state["geoEnabled"], case["name"])
            self.assertEqual(py_state.source_status, ts_state["sourceStatus"], case["name"])
            self.assertEqual(py_state.dataset_version, ts_state["datasetVersion"], case["name"])
            self.assertEqual(dict(py_state.capabilities), ts_state["capabilities"], case["name"])
            self.assertEqual(py_state.jurisdiction_available, ts_state["jurisdictionAvailable"], case["name"])
            self.assertEqual(
                py_state.authoritative_jurisdiction_allowed,
                ts_state["authoritativeJurisdictionAllowed"],
                case["name"],
            )
            self.assertEqual(py_state.error_code, ts_state["errorCode"], case["name"])

    def test_visual_fallback_isolation_and_ts_python_parity(self) -> None:
        cases = [
            {
                "name": "provisional_checksum_tile_gps_invalid",
                "py": {
                    "geo_enabled": True,
                    "geo_catalog_enabled": False,
                    "geo_visual_projection_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_external_tiles_enabled": True,
                    "geo_gps_capture_enabled": True,
                    "geo_source_status": "PROVISIONAL_DERIVED",
                    "geo_dataset_checksum_sha256": "bad-checksum",
                    "geo_gps_max_accuracy_meters": 0.0,
                },
                "ts": {
                    "geoEnabled": True,
                    "geoCatalogEnabled": False,
                    "geoVisualProjectionEnabled": True,
                    "geoJurisdictionEnabled": True,
                    "geoExternalTilesEnabled": True,
                    "geoGpsCaptureEnabled": True,
                    "geoSourceStatus": "PROVISIONAL_DERIVED",
                    "geoDatasetVersion": "",
                    "geoDatasetChecksumSha256": "bad-checksum",
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
            {
                "name": "official_missing_checksum_demotes_to_provisional_visual",
                "py": {
                    "geo_enabled": True,
                    "geo_catalog_enabled": True,
                    "geo_visual_projection_enabled": True,
                    "geo_jurisdiction_enabled": True,
                    "geo_external_tiles_enabled": True,
                    "geo_tiles_provider_id": "licensed-provider-ao",
                    "geo_tiles_license_ref": "LIC-2026-001",
                    "geo_gps_capture_enabled": True,
                    "geo_gps_max_accuracy_meters": 50.0,
                    "geo_source_status": "OFFICIAL_IGCA",
                    "geo_dataset_version": OFFICIAL_DATASET_VERSION,
                    "geo_dataset_checksum_sha256": "",
                },
                "ts": {
                    "geoEnabled": True,
                    "geoCatalogEnabled": True,
                    "geoVisualProjectionEnabled": True,
                    "geoJurisdictionEnabled": True,
                    "geoExternalTilesEnabled": True,
                    "geoGpsCaptureEnabled": True,
                    "geoSourceStatus": "OFFICIAL_IGCA",
                    "geoDatasetVersion": OFFICIAL_DATASET_VERSION,
                    "geoDatasetChecksumSha256": "",
                    "geoTilesProviderId": "licensed-provider-ao",
                    "geoTilesLicenseRef": "LIC-2026-001",
                    "geoGpsMaxAccuracyMeters": 50,
                },
            },
            {
                "name": "disabled_master_stays_closed",
                "py": {
                    "geo_enabled": False,
                    "geo_visual_projection_enabled": True,
                },
                "ts": {
                    "geoEnabled": False,
                    "geoCatalogEnabled": False,
                    "geoVisualProjectionEnabled": True,
                    "geoJurisdictionEnabled": False,
                    "geoExternalTilesEnabled": False,
                    "geoGpsCaptureEnabled": False,
                    "geoSourceStatus": "PROVISIONAL_DERIVED",
                    "geoDatasetVersion": "",
                    "geoDatasetChecksumSha256": "",
                    "geoTilesProviderId": "",
                    "geoTilesLicenseRef": "",
                    "geoGpsMaxAccuracyMeters": 0,
                },
            },
        ]
        ts_payload = json.dumps([c["ts"] for c in cases])
        script = (
            "import { resolveVisualGeoFallbackState } from './src/geo/config.ts';\n"
            f"const inputs = {ts_payload};\n"
            "console.log(JSON.stringify(inputs.map((c) => resolveVisualGeoFallbackState(c))));\n"
        )
        proc = subprocess.run(
            ["npx", "tsx", "-e", script],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        ts_results = json.loads(proc.stdout)
        for case, ts_state in zip(cases, ts_results):
            py_fb = resolve_visual_geo_fallback_state(GeoConfigInput(**case["py"]))  # type: ignore[arg-type]
            py_rt = py_fb.runtime
            self.assertEqual(py_fb.visual_fallback_active, ts_state["visualFallbackActive"], case["name"])
            self.assertEqual(py_fb.fallback_mode, ts_state["fallbackMode"], case["name"])
            self.assertEqual(py_fb.tile_layer_mode, ts_state["tileLayerMode"], case["name"])
            self.assertEqual(py_rt.geo_enabled, ts_state["geoEnabled"], case["name"])
            self.assertEqual(py_rt.source_status, ts_state["sourceStatus"], case["name"])
            self.assertEqual(py_rt.dataset_version, ts_state["datasetVersion"], case["name"])
            self.assertEqual(dict(py_rt.capabilities), ts_state["capabilities"], case["name"])
            self.assertEqual(py_rt.jurisdiction_available, ts_state["jurisdictionAvailable"], case["name"])
            self.assertEqual(
                py_rt.authoritative_jurisdiction_allowed,
                ts_state["authoritativeJurisdictionAllowed"],
                case["name"],
            )
            self.assertEqual(py_rt.error_code, ts_state["errorCode"], case["name"])
            # Invariant: fallback visual nunca habilita jurisdição autoritativa
            self.assertFalse(py_rt.capabilities["jurisdictional_resolution"], case["name"])
            self.assertFalse(py_rt.jurisdiction_available, case["name"])
            self.assertFalse(py_rt.authoritative_jurisdiction_allowed, case["name"])


if __name__ == "__main__":
    unittest.main()
