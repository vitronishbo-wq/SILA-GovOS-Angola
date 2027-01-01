"""SINSE 2.0 — Phase G3 unit & failure-isolation tests (PostGIS foundation).

NOTE: All tests below using `_RecordingSqlExecutor` are strictly local unit tests
validating contracts, parameterization, schema isolation, provenance enforcement,
and failure handling. They DO NOT simulate real PostgreSQL/PostGIS execution.
A dedicated `@unittest.skipUnless(_HAS_REAL_POSTGIS, ...)` test is included and
remains skipped unless both `psycopg` and `TEST_POSTGIS_DATABASE_URL` exist.
"""

from __future__ import annotations

import ast
import importlib.util
import os
from pathlib import Path
import sys
import unittest
from typing import Any, Mapping

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.app.geo.config import GeoConfigInput
from backend.app.geo.domain import (
    GeoAuthzRef,
    GeoCoordinateSample,
    GeoProvenance,
    SpatialObservation,
)
from backend.app.geo.infrastructure.adapters.postgis_repository import (
    PostGisJurisdictionalResolver,
    PostGisSpatialObservationRepository,
    PostGisTerritorialCatalogRepository,
)
from backend.app.geo.ingestion import (
    GeoJurisdictionUnavailableError,
    GeoPersistenceUnavailableError,
    GeoValidationError,
    validate_bbox,
    validate_bitemporal_window,
    validate_igca_package_manifest,
    validate_pagination_bounds,
    validate_provenance_for_ingestion,
    validate_sha256_checksum,
    validate_srid,
    validate_wgs84_point,
)
from backend.app.geo.service import JurisdictionalResolutionService

VALID_SHA256 = "a" * 64
_HAS_REAL_POSTGIS = (
    importlib.util.find_spec("psycopg") is not None
    and bool(os.environ.get("TEST_POSTGIS_DATABASE_URL", "").strip())
)

_FORBIDDEN_IMPORTS: frozenset[str] = frozenset(
    {
        "sqlalchemy",
        "geoalchemy2",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "fastapi",
        "pydantic",
        "pydantic_settings",
        "httpx",
        "firebase",
        "firebase_admin",
    }
)


class _FakeMappings:
    def __init__(self, rows: list[Mapping[str, Any]]) -> None:
        self._rows = rows

    def all(self) -> list[Mapping[str, Any]]:
        return list(self._rows)


class _FakeResult:
    def __init__(
        self,
        *,
        rows: list[Mapping[str, Any]] | None = None,
        scalar: Any = 0,
    ) -> None:
        self._rows = rows or []
        self._scalar = scalar

    def mappings(self) -> _FakeMappings:
        return _FakeMappings(self._rows)

    def scalar_one(self) -> Any:
        return self._scalar


class _RecordingSqlExecutor:
    """In-memory SQL call recorder for unit testing parameterization and schema isolation."""

    def __init__(
        self,
        *,
        rows: list[Mapping[str, Any]] | None = None,
        scalar: Any = 0,
        raise_on_execute: Exception | None = None,
        raise_on_commit: Exception | None = None,
    ) -> None:
        self.rows = rows or []
        self.scalar = scalar
        self.raise_on_execute = raise_on_execute
        self.raise_on_commit = raise_on_commit
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.committed = 0
        self.rolled_back = 0

    def execute(
        self,
        statement: Any,
        params: Mapping[str, Any] | None = None,
    ) -> _FakeResult:
        sql = str(statement)
        bound = dict(params or {})
        self.calls.append((sql, bound))
        if self.raise_on_execute is not None:
            raise self.raise_on_execute
        if sql.strip().upper().startswith("SELECT COUNT("):
            return _FakeResult(scalar=self.scalar)
        return _FakeResult(rows=self.rows, scalar=self.scalar)

    def commit(self) -> None:
        if self.raise_on_commit is not None:
            raise self.raise_on_commit
        self.committed += 1

    def rollback(self) -> None:
        self.rolled_back += 1


def _official_config() -> GeoConfigInput:
    return GeoConfigInput(
        geo_enabled=True,
        geo_catalog_enabled=True,
        geo_visual_projection_enabled=True,
        geo_jurisdiction_enabled=True,
        geo_external_tiles_enabled=False,
        geo_gps_capture_enabled=False,
        geo_source_status="OFFICIAL_IGCA",
        geo_dataset_version="igca-angola-2026.1",
        geo_dataset_checksum_sha256=VALID_SHA256,
        geo_tiles_provider_id="",
        geo_tiles_license_ref="",
        geo_gps_max_accuracy_meters=0.0,
    )


def _provisional_enabled_config() -> GeoConfigInput:
    return GeoConfigInput(
        geo_enabled=True,
        geo_catalog_enabled=True,
        geo_visual_projection_enabled=True,
        geo_jurisdiction_enabled=True,
        geo_external_tiles_enabled=False,
        geo_gps_capture_enabled=False,
        geo_source_status="PROVISIONAL_DERIVED",
        geo_dataset_version="angola-rdpa-provisional-v1",
        geo_dataset_checksum_sha256="",
        geo_tiles_provider_id="",
        geo_tiles_license_ref="",
        geo_gps_max_accuracy_meters=0.0,
    )


def _disabled_config() -> GeoConfigInput:
    return GeoConfigInput(
        geo_enabled=False,
        geo_catalog_enabled=False,
        geo_visual_projection_enabled=False,
        geo_jurisdiction_enabled=False,
        geo_external_tiles_enabled=False,
        geo_gps_capture_enabled=False,
        geo_source_status="PROVISIONAL_DERIVED",
        geo_dataset_version="",
        geo_dataset_checksum_sha256="",
        geo_tiles_provider_id="",
        geo_tiles_license_ref="",
        geo_gps_max_accuracy_meters=0.0,
    )


def _official_boundary_row(**overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "admin_level": "province",
        "unit_id": "luanda",
        "province_id": "luanda",
        "official_code": "EXT-OFFICIAL-REF",
        "unit_name": "Luanda",
        "origin": "OFFICIAL_IGCA",
        "source_id": "igca-package-test",
        "dataset_version": "igca-angola-2026.1",
        "srid": "EPSG:4326",
        "diploma_ref": "Lei n.º 14/24",
        "checksum_sha256": VALID_SHA256,
        "attribution": "IGCA",
        "is_synthetic": False,
        "valid_from": "2025-01-01",
        "valid_to": None,
    }
    row.update(overrides)
    return row


def _sample_observation(*, with_coords: bool = True, is_synthetic: bool = False) -> SpatialObservation:
    sample = (
        GeoCoordinateSample(
            latitude=-8.8383,
            longitude=13.2344,
            srid="EPSG:4326",
            accuracy_meters=12.5,
            captured_at_utc="2026-12-01T10:00:00Z",
            source="SYNTHETIC_DEMO" if is_synthetic else "MANUAL_DECLARED",
            verification_state="DECLARED",
            authorization_ref="authz-ref-001",
        )
        if with_coords
        else None
    )
    return SpatialObservation(
        observation_id="obs-g3-001",
        province_id="luanda",
        resolved_unit_code=None,
        coordinate_sample=sample,
        authz=GeoAuthzRef(
            tenant_id="tenant-alpha",
            classification_rank=2,
            compartment_id="comp-1",
            authorization_ref="authz-ref-001",
        ),
        provenance=GeoProvenance(
            origin="SYNTHETIC_DEMO" if is_synthetic else "MANUAL_DECLARED",
            source_id="unit-test-source",
            dataset_version="obs-v1",
            srid="EPSG:4326",
            diploma_ref=None,
            checksum_sha256=None,
            attribution=None,
            fetched_at_utc="2026-12-01T10:00:00Z",
            is_synthetic=is_synthetic,
        ),
        is_synthetic=is_synthetic,
    )


class TestG3IngestionValidators(unittest.TestCase):
    def test_srid_accepts_only_epsg_4326(self) -> None:
        self.assertEqual(validate_srid("epsg:4326"), "EPSG:4326")
        for invalid in ("", "EPSG:3857", "EPSG:4269", "IGCA:9999", None):
            with self.assertRaises(GeoValidationError):
                validate_srid(invalid)  # type: ignore[arg-type]

    def test_wgs84_point_rejects_bool_nan_inf_and_out_of_range(self) -> None:
        self.assertEqual(validate_wgs84_point(-8.8, 13.2), (-8.8, 13.2))
        for lat, lon in (
            (True, 13.2),
            (-8.8, False),
            (float("nan"), 13.2),
            (-8.8, float("inf")),
            (-91.0, 13.2),
            (-8.8, 181.0),
            ("-8.8", 13.2),
        ):
            with self.assertRaises(GeoValidationError):
                validate_wgs84_point(lat, lon)

    def test_bbox_validation(self) -> None:
        self.assertEqual(validate_bbox(-18.0, -4.0, 11.0, 24.0), (-18.0, -4.0, 11.0, 24.0))
        with self.assertRaises(GeoValidationError):
            validate_bbox(-4.0, -18.0, 11.0, 24.0)
        with self.assertRaises(GeoValidationError):
            validate_bbox(-18.0, -4.0, 24.0, 11.0)

    def test_sha256_and_bitemporal_validation(self) -> None:
        self.assertEqual(validate_sha256_checksum(VALID_SHA256.upper(), required=True), VALID_SHA256)
        self.assertIsNone(validate_sha256_checksum(None, required=False))
        with self.assertRaises(GeoValidationError):
            validate_sha256_checksum("", required=True)
        with self.assertRaises(GeoValidationError):
            validate_sha256_checksum("deadbeef", required=False)

        self.assertEqual(validate_bitemporal_window("2025-01-01", "2026-01-01", as_of_date="2025-06-01"), [])
        self.assertTrue(validate_bitemporal_window("2026-01-01", "2025-01-01"))
        self.assertTrue(validate_bitemporal_window("2025-01-01", None, as_of_date="invalid"))

    def test_pagination_bounds(self) -> None:
        self.assertEqual(validate_pagination_bounds(25, 0), (25, 0))
        for bad_limit, bad_offset in ((0, 0), (101, 0), (True, 0), (10, -1), (10, False)):
            with self.assertRaises(GeoValidationError):
                validate_pagination_bounds(bad_limit, bad_offset)  # type: ignore[arg-type]

    def test_provenance_blocks_provisional_promotion(self) -> None:
        provisional = GeoProvenance(
            origin="PROVISIONAL_DERIVED",
            source_id="seed",
            dataset_version="angola-rdpa-provisional-v1",
            srid="EPSG:4326",
            diploma_ref="Lei n.º 14/24",
            checksum_sha256=VALID_SHA256,
        )
        self.assertTrue(validate_provenance_for_ingestion(provisional, require_official_for_jurisdiction=True))

        spoofed = GeoProvenance(
            origin="OFFICIAL_IGCA",
            source_id="seed",
            dataset_version="angola-rdpa-provisional-v1",
            srid="EPSG:4326",
            diploma_ref="Lei n.º 14/24",
            checksum_sha256=VALID_SHA256,
        )
        self.assertTrue(validate_provenance_for_ingestion(spoofed, require_official_for_jurisdiction=True))

    def test_igca_manifest_validator_rejects_missing_official_codes_and_accepts_valid(self) -> None:
        invalid_manifest = {
            "origin": "OFFICIAL_IGCA",
            "source_id": "igca-drop",
            "dataset_version": "igca-2026.1",
            "diploma_ref": "",
            "srid": "EPSG:3857",
            "checksum_sha256": "1234",
            "valid_from": "2026-01-01",
            "bbox": {"min_lat": -18.0, "max_lat": -4.0, "min_lon": 11.0, "max_lon": 24.0},
            "units": [{"province_id": "luanda", "code": "LDA", "official_code": None}],
        }
        res_bad = validate_igca_package_manifest(invalid_manifest)
        self.assertFalse(res_bad.valid)
        self.assertFalse(res_bad.official_ready)
        self.assertGreaterEqual(len(res_bad.errors), 4)

        valid_manifest = {
            "origin": "OFFICIAL_IGCA",
            "source_id": "igca-drop",
            "dataset_version": "igca-2026.1",
            "diploma_ref": "Lei n.º 14/24",
            "srid": "EPSG:4326",
            "checksum_sha256": VALID_SHA256,
            "valid_from": "2025-01-01",
            "valid_to": None,
            "is_synthetic": False,
            "bbox": {"min_lat": -18.0, "max_lat": -4.0, "min_lon": 11.0, "max_lon": 24.0},
            "units": [{"province_id": "luanda", "code": "LDA", "official_code": "PROVIDED_BY_IGCA"}],
        }
        res_ok = validate_igca_package_manifest(valid_manifest)
        self.assertTrue(res_ok.valid, msg=str(res_ok.errors))
        self.assertTrue(res_ok.official_ready)


class TestG3PostGisRepositoriesAndService(unittest.TestCase):
    def test_catalog_repository_is_read_only_and_parameterized(self) -> None:
        executor = _RecordingSqlExecutor(rows=[], scalar=0)
        repo = PostGisTerritorialCatalogRepository(executor)
        items, total, prov = repo.list_municipalities(
            province_id="luanda",
            as_of_date="2026-06-01",
            dataset_version="igca-angola-2026.1",
            limit=10,
            offset=5,
        )
        self.assertEqual(items, ())
        self.assertEqual(total, 0)
        self.assertEqual(prov.origin, "UNAVAILABLE")
        self.assertEqual(len(executor.calls), 2)
        for sql, params in executor.calls:
            self.assertIn("FROM geo_ref.municipalities", sql)
            self.assertNotIn("INSERT", sql.upper())
            self.assertNotIn("UPDATE", sql.upper())
            self.assertNotIn("DELETE", sql.upper())
            self.assertEqual(params["province_id"], "luanda")
            self.assertEqual(params["as_of_date"], "2026-06-01")

        # SQL injection attempt rejected by domain province validator
        with self.assertRaises(GeoValidationError):
            repo.list_municipalities(province_id="luanda'; DROP TABLE geo_ref.provinces;--")

    def test_jurisdictional_resolver_uses_parameterized_st_covers_lon_lat_order(self) -> None:
        executor = _RecordingSqlExecutor(rows=[_official_boundary_row()])
        resolver = PostGisJurisdictionalResolver(executor)
        matches, prov = resolver.resolve_coordinate(
            latitude=-8.8383,
            longitude=13.2344,
            srid="EPSG:4326",
            as_of_date="2026-06-01",
        )
        self.assertEqual(len(matches), 1)
        self.assertEqual(prov.origin, "OFFICIAL_IGCA")
        self.assertEqual(len(executor.calls), 1)
        sql, params = executor.calls[0]
        self.assertIn("FROM geo_ref.territorial_boundaries", sql)
        self.assertIn("b.origin = 'OFFICIAL_IGCA'", sql)
        self.assertIn("b.is_synthetic = FALSE", sql)
        self.assertIn("b.is_authoritative_jurisdiction = TRUE", sql)
        self.assertIn("ST_Covers(b.geom, ST_SetSRID(ST_MakePoint(:longitude, :latitude), 4326))", sql)
        self.assertEqual(params["longitude"], 13.2344)
        self.assertEqual(params["latitude"], -8.8383)
        self.assertEqual(params["as_of_date"], "2026-06-01")
        self.assertNotIn("-8.8383", sql)
        self.assertNotIn("13.2344", sql)

    def test_jurisdictional_resolver_rejects_empty_and_unverified_rows(self) -> None:
        empty_resolver = PostGisJurisdictionalResolver(_RecordingSqlExecutor(rows=[]))
        with self.assertRaises(GeoJurisdictionUnavailableError) as ctx:
            empty_resolver.resolve_coordinate(latitude=-8.8, longitude=13.2)
        self.assertEqual(ctx.exception.code, "GEO_JURISDICTION_NO_OFFICIAL_MATCH")

        bad_row = _official_boundary_row(origin="PROVISIONAL_DERIVED", checksum_sha256=None)
        spoof_resolver = PostGisJurisdictionalResolver(_RecordingSqlExecutor(rows=[bad_row]))
        with self.assertRaises(GeoJurisdictionUnavailableError) as ctx2:
            spoof_resolver.resolve_coordinate(latitude=-8.8, longitude=13.2)
        self.assertEqual(ctx2.exception.code, "GEO_PROVENANCE_NOT_OFFICIAL")

    def test_service_blocks_disabled_and_provisional_and_audits_without_coords(self) -> None:
        audit_events: list[dict[str, Any]] = []

        svc_disabled = JurisdictionalResolutionService(
            config_loader=_disabled_config,
            resolver=PostGisJurisdictionalResolver(_RecordingSqlExecutor(rows=[_official_boundary_row()])),
            audit_sink=audit_events.append,
        )
        with self.assertRaises(GeoJurisdictionUnavailableError):
            svc_disabled.resolve(latitude=-8.8383, longitude=13.2344)

        svc_prov = JurisdictionalResolutionService(
            config_loader=_provisional_enabled_config,
            resolver=PostGisJurisdictionalResolver(_RecordingSqlExecutor(rows=[_official_boundary_row()])),
            audit_sink=audit_events.append,
        )
        with self.assertRaises(GeoJurisdictionUnavailableError):
            svc_prov.resolve(latitude=-8.8383, longitude=13.2344)

        svc_ok = JurisdictionalResolutionService(
            config_loader=_official_config,
            resolver=PostGisJurisdictionalResolver(_RecordingSqlExecutor(rows=[_official_boundary_row()])),
            audit_sink=audit_events.append,
        )
        result = svc_ok.resolve(latitude=-8.8383, longitude=13.2344, as_of_date="2026-06-01")
        self.assertTrue(result.authoritative)
        self.assertEqual(result.provenance.origin, "OFFICIAL_IGCA")
        self.assertEqual(audit_events[-1]["outcome"], "ALLOWED")
        for evt in audit_events:
            self.assertNotIn("latitude", evt)
            self.assertNotIn("longitude", evt)
            self.assertNotIn("-8.8383", str(evt))

    def test_db_failure_is_isolated_without_leaking_secrets_or_coords(self) -> None:
        secret_exc = RuntimeError("postgres://admin:supersecret@db.internal:5432 failed at -8.8383,13.2344")
        executor = _RecordingSqlExecutor(raise_on_execute=secret_exc)
        audit_events: list[dict[str, Any]] = []
        svc = JurisdictionalResolutionService(
            config_loader=_official_config,
            resolver=PostGisJurisdictionalResolver(executor),
            audit_sink=audit_events.append,
        )
        with self.assertRaises(GeoPersistenceUnavailableError) as ctx:
            svc.resolve(latitude=-8.8383, longitude=13.2344)
        msg = str(ctx.exception)
        self.assertNotIn("supersecret", msg)
        self.assertNotIn("-8.8383", msg)
        self.assertNotIn("13.2344", msg)
        self.assertEqual(audit_events[-1]["reason"], "GEO_PERSISTENCE_UNAVAILABLE")

    def test_spatial_observation_repo_writes_only_geo_ops_with_fail_closed_audit(self) -> None:
        executor = _RecordingSqlExecutor()
        audited: list[dict[str, Any]] = []
        repo = PostGisSpatialObservationRepository(executor, audit_sink=audited.append)
        obs = _sample_observation(with_coords=True)

        repo.save_observation(obs)
        self.assertEqual(executor.committed, 1)
        self.assertEqual(executor.rolled_back, 0)
        self.assertEqual(len(audited), 1)
        self.assertNotIn("latitude", audited[0])
        self.assertNotIn("longitude", audited[0])
        sql, params = executor.calls[0]
        self.assertIn("INSERT INTO geo_ops.spatial_observations", sql)
        self.assertNotIn("geo_ref.", sql)
        self.assertIn("ST_SetSRID(ST_MakePoint(:longitude, :latitude), 4326)", sql)
        self.assertEqual(params["longitude"], 13.2344)
        self.assertEqual(params["latitude"], -8.8383)

        # Audit failure MUST trigger rollback and raise GeoPersistenceUnavailableError.
        fail_executor = _RecordingSqlExecutor()

        def _failing_audit(_payload: dict[str, Any]) -> None:
            raise RuntimeError("audit sink offline")

        fail_repo = PostGisSpatialObservationRepository(fail_executor, audit_sink=_failing_audit)
        with self.assertRaises(GeoPersistenceUnavailableError):
            fail_repo.save_observation(obs)
        self.assertEqual(fail_executor.committed, 0)
        self.assertEqual(fail_executor.rolled_back, 1)

    def test_spatial_observation_list_enforces_authz_and_synthetic_filter(self) -> None:
        executor = _RecordingSqlExecutor(rows=[], scalar=0)
        repo = PostGisSpatialObservationRepository(executor, audit_sink=lambda _: None)
        authz = GeoAuthzRef(
            tenant_id="tenant-alpha",
            classification_rank=2,
            compartment_id="comp-1",
            authorization_ref="authz-ref-001",
        )
        rows, total = repo.list_observations(
            authz=authz,
            province_id="luanda",
            include_synthetic=False,
            limit=20,
            offset=0,
        )
        self.assertEqual(rows, ())
        self.assertEqual(total, 0)
        sql, params = executor.calls[1]
        self.assertIn("FROM geo_ops.spatial_observations", sql)
        self.assertIn("tenant_id = :tenant_id", sql)
        self.assertIn("classification_rank <= :max_rank", sql)
        self.assertIn("is_synthetic = FALSE", sql)
        self.assertEqual(params["tenant_id"], "tenant-alpha")
        self.assertEqual(params["max_rank"], 2)


class TestG3ArchitectureAndSqlDraft(unittest.TestCase):
    def test_geo_modules_have_no_forbidden_tech_imports(self) -> None:
        targets = (
            REPO_ROOT / "backend" / "app" / "geo" / "domain.py",
            REPO_ROOT / "backend" / "app" / "geo" / "ports.py",
            REPO_ROOT / "backend" / "app" / "geo" / "config.py",
            REPO_ROOT / "backend" / "app" / "geo" / "ingestion.py",
            REPO_ROOT / "backend" / "app" / "geo" / "service.py",
            REPO_ROOT / "backend" / "app" / "geo" / "infrastructure" / "adapters" / "postgis_repository.py",
        )
        for path in targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, _FORBIDDEN_IMPORTS, msg=f"{path}: forbidden import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, _FORBIDDEN_IMPORTS, msg=f"{path}: forbidden import {node.module}")

    def test_sql_draft_0009_structure_and_safety_constraints(self) -> None:
        import re

        sql_path = REPO_ROOT / "schemas" / "migrations_draft" / "0009_geo_postgis_foundation.sql"
        text = sql_path.read_text(encoding="utf-8")
        self.assertIn("0009_geo_postgis_foundation.sql", text)
        self.assertIn("revision       = '0010_geo_postgis_foundation'", text)
        self.assertIn("down_revision  = '0009_watchlists_outbox'", text)
        self.assertNotIn("revision       = '0009_geo_postgis_foundation'", text)
        self.assertNotIn("down_revision  = '0008_role_permission_bootstrap'", text)
        self.assertIn("0010_search_fts_pg16.sql", text)
        self.assertIn("RASCUNHO NÃO-APLICADO", text)
        self.assertIn("BEGIN;", text)
        self.assertIn("COMMIT;", text)
        self.assertIn("CREATE EXTENSION IF NOT EXISTS postgis;", text)
        self.assertIn("CREATE SCHEMA IF NOT EXISTS geo_ref;", text)
        self.assertIn("CREATE SCHEMA IF NOT EXISTS geo_ops;", text)
        self.assertIn("geometry(MultiPolygon, 4326)", text)
        self.assertIn("geometry(Point, 4326)", text)
        self.assertIn("USING GIST (geom)", text)
        self.assertIn("ON DELETE RESTRICT", text)
        self.assertNotIn("CASCADE", text.upper())
        self.assertIn("CHECK (origin <> 'SYNTHETIC_DEMO' OR is_synthetic = TRUE)", text)
        self.assertIn("is_authoritative_jurisdiction", text)
        self.assertIn("OFFICIAL_IGCA", text)
        self.assertIn("geo_ref_ro", text)
        self.assertIn("geo_ops_rw", text)

        rev_match = re.search(r"revision\s*=\s*'([^']+)'", text)
        down_match = re.search(r"down_revision\s*=\s*'([^']+)'", text)
        self.assertIsNotNone(rev_match)
        self.assertIsNotNone(down_match)
        rev = rev_match.group(1) if rev_match else ""
        down = down_match.group(1) if down_match else ""
        self.assertNotEqual(rev, "0009_watchlists_outbox")
        self.assertEqual(down, "0009_watchlists_outbox")
        self.assertLessEqual(len(rev), 32)
        self.assertLessEqual(len(down), 32)

    def test_geo_draft_remains_unpromoted_and_flags_fail_closed(self) -> None:
        versions_dir = REPO_ROOT / "backend" / "alembic" / "versions"
        geo_promoted = [p.name for p in versions_dir.glob("*geo_postgis*")]
        self.assertEqual(geo_promoted, [], f"Draft Geo não deve estar em alembic/versions: {geo_promoted}")

        env_example = (REPO_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("GEO_ENABLED=false", env_example)
        self.assertIn("GEO_JURISDICTION_ENABLED=false", env_example)
        self.assertIn("GEO_SOURCE_STATUS=PROVISIONAL_DERIVED", env_example)

        render_yaml = (REPO_ROOT / "render.yaml").read_text(encoding="utf-8")
        self.assertIn("GEO_SOURCE_STATUS", render_yaml)
        self.assertIn("PROVISIONAL_DERIVED", render_yaml)
        self.assertIn("GEO_JURISDICTION_ENABLED", render_yaml)

        # Verify Settings GEO_* defaults via AST (offline sandbox runs without pydantic).
        config_path = REPO_ROOT / "backend" / "app" / "config.py"
        tree = ast.parse(config_path.read_text(encoding="utf-8"), filename=str(config_path))
        settings_defaults: dict[str, object] = {}
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "Settings":
                for item in node.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        if item.target.id.startswith("geo_") and item.value is not None:
                            settings_defaults[item.target.id] = ast.literal_eval(item.value)

        self.assertIs(settings_defaults.get("geo_enabled"), False)
        self.assertIs(settings_defaults.get("geo_catalog_enabled"), False)
        self.assertIs(settings_defaults.get("geo_visual_projection_enabled"), False)
        self.assertIs(settings_defaults.get("geo_jurisdiction_enabled"), False)
        self.assertIs(settings_defaults.get("geo_external_tiles_enabled"), False)
        self.assertIs(settings_defaults.get("geo_gps_capture_enabled"), False)
        self.assertEqual(settings_defaults.get("geo_source_status"), "PROVISIONAL_DERIVED")

        from app.geo.config import GeoConfigInput

        geo_defaults = GeoConfigInput()
        self.assertFalse(geo_defaults.geo_enabled)
        self.assertFalse(geo_defaults.geo_jurisdiction_enabled)
        self.assertEqual(geo_defaults.geo_source_status, "PROVISIONAL_DERIVED")

    @staticmethod
    def _translate_named_params_to_psycopg(sql: str) -> str:
        """Convert SQLAlchemy `:param` binds to psycopg `%(param)s` without touching `::casts`."""
        import re

        # Ignore single-quoted SQL literals while replacing `:name` binds outside quotes.
        out: list[str] = []
        pattern = re.compile(r"('(?:''|[^'])*')|(?<!:):([a-zA-Z_][a-zA-Z0-9_]*)")
        pos = 0
        for match in pattern.finditer(sql):
            out.append(sql[pos : match.start()])
            literal, bind = match.group(1), match.group(2)
            if literal is not None:
                out.append(literal)
            else:
                out.append(f"%({bind})s")
            pos = match.end()
        out.append(sql[pos:])
        return "".join(out)

    def test_psycopg_placeholder_translation_preserves_pg_casts_and_literals(self) -> None:
        raw = (
            "SELECT * FROM geo_ref.territorial_boundaries "
            "WHERE valid_from <= CAST(:as_of_date AS date) "
            "AND created_at::date = :as_of_date "
            "AND label = ':not_a_bind' "
            "AND ST_Covers(geom, ST_SetSRID(ST_MakePoint(:longitude, :latitude), 4326))"
        )
        translated = self._translate_named_params_to_psycopg(raw)
        self.assertIn("CAST(%(as_of_date)s AS date)", translated)
        self.assertIn("created_at::date = %(as_of_date)s", translated)
        self.assertIn("label = ':not_a_bind'", translated)
        self.assertIn("ST_MakePoint(%(longitude)s, %(latitude)s)", translated)

    @unittest.skipUnless(
        _HAS_REAL_POSTGIS,
        "Requer PostgreSQL/PostGIS real acessível (psycopg + TEST_POSTGIS_DATABASE_URL).",
    )
    def test_real_postgis_st_covers_integration(self) -> None:  # pragma: no cover
        """End-to-end real PostGIS validation inside an isolated rollback-only transaction.

        Never applies `schemas/migrations_draft/0009_geo_postgis_foundation.sql` and
        refuses to run against Neon/shared hosts or pre-populated `geo_ref`/`geo_ops` tables.
        """
        from urllib.parse import urlparse
        import psycopg  # type: ignore[import-not-found]

        translate = self._translate_named_params_to_psycopg

        class _PsycopgMappings:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def all(self) -> list[dict[str, Any]]:
                return list(self._rows)

        class _PsycopgResult:
            def __init__(self, rows: list[dict[str, Any]]) -> None:
                self._rows = rows

            def mappings(self) -> _PsycopgMappings:
                return _PsycopgMappings(self._rows)

            def scalar_one(self) -> Any:
                if not self._rows:
                    raise RuntimeError("Esperado exactamente 1 registo escalar.")
                first_row = self._rows[0]
                return next(iter(first_row.values()))

        class _PsycopgSavepointExecutor:
            """Thin psycopg adapter mapping commit/rollback to a savepoint inside an outer tx."""

            def __init__(self, conn: Any, savepoint_name: str = "g3_int_sp") -> None:
                self._conn = conn
                self._sp = savepoint_name
                with self._conn.cursor() as cur:
                    cur.execute(f"SAVEPOINT {self._sp}")

            def execute(
                self,
                statement: Any,
                params: Mapping[str, Any] | None = None,
            ) -> _PsycopgResult:
                pg_sql = translate(str(statement))
                with self._conn.cursor() as cur:
                    cur.execute(pg_sql, dict(params or {}))
                    if cur.description is None:
                        return _PsycopgResult([])
                    cols = [col.name for col in cur.description]
                    fetched = [dict(zip(cols, row)) for row in cur.fetchall()]
                    return _PsycopgResult(fetched)

            def commit(self) -> None:
                with self._conn.cursor() as cur:
                    cur.execute(f"RELEASE SAVEPOINT {self._sp}")
                    cur.execute(f"SAVEPOINT {self._sp}")

            def rollback(self) -> None:
                with self._conn.cursor() as cur:
                    cur.execute(f"ROLLBACK TO SAVEPOINT {self._sp}")

        dsn = os.environ["TEST_POSTGIS_DATABASE_URL"].strip()
        parsed = urlparse(dsn)
        host = (parsed.hostname or "").strip().lower()
        if not host or ".neon.tech" in host or "prod" in host:
            self.fail("TEST_POSTGIS_DATABASE_URL recusado: proibido executar em Neon/produção.")

        with psycopg.connect(dsn, autocommit=False) as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT PostGIS_Version()")
                    version = cur.fetchone()
                    self.assertIsNotNone(version)

                    cur.execute("SELECT to_regclass('geo_ref.territorial_boundaries'), to_regclass('geo_ops.spatial_observations')")
                    existing = cur.fetchone()
                    self.assertEqual(
                        existing,
                        (None, None),
                        msg="Esquemas geo_ref/geo_ops já populados; abortado para evitar colisão.",
                    )

                    # Ephemeral in-transaction fixture matching G3 adapter columns (rolled back in finally).
                    cur.execute("CREATE SCHEMA IF NOT EXISTS geo_ref")
                    cur.execute("CREATE SCHEMA IF NOT EXISTS geo_ops")
                    cur.execute(
                        """
                        CREATE TABLE geo_ref.territorial_boundaries (
                            boundary_id BIGSERIAL PRIMARY KEY,
                            admin_level TEXT NOT NULL,
                            unit_id TEXT NOT NULL,
                            province_id TEXT NOT NULL,
                            official_code TEXT,
                            unit_name TEXT NOT NULL,
                            geom geometry(MultiPolygon, 4326) NOT NULL CHECK (ST_SRID(geom) = 4326 AND ST_IsValid(geom)),
                            valid_from DATE NOT NULL,
                            valid_to DATE,
                            origin TEXT NOT NULL,
                            source_id TEXT NOT NULL,
                            dataset_version TEXT NOT NULL,
                            srid TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
                            diploma_ref TEXT,
                            checksum_sha256 TEXT,
                            attribution TEXT,
                            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
                            is_authoritative_jurisdiction BOOLEAN NOT NULL DEFAULT FALSE
                        )
                        """
                    )
                    cur.execute(
                        """
                        CREATE TABLE geo_ops.spatial_observations (
                            observation_id TEXT PRIMARY KEY,
                            province_id TEXT NOT NULL,
                            resolved_unit_code TEXT,
                            geom geometry(Point, 4326) CHECK (geom IS NULL OR ST_SRID(geom) = 4326),
                            capture_source TEXT,
                            verification_state TEXT,
                            accuracy_meters DOUBLE PRECISION,
                            captured_at_utc TIMESTAMPTZ,
                            sample_authorization_ref TEXT,
                            tenant_id TEXT,
                            classification_rank INTEGER NOT NULL,
                            compartment_id TEXT,
                            authorization_ref TEXT NOT NULL,
                            origin TEXT NOT NULL,
                            source_id TEXT NOT NULL,
                            dataset_version TEXT NOT NULL,
                            srid TEXT NOT NULL CHECK (srid = 'EPSG:4326'),
                            diploma_ref TEXT,
                            checksum_sha256 TEXT,
                            attribution TEXT,
                            fetched_at_utc TIMESTAMPTZ,
                            is_synthetic BOOLEAN NOT NULL DEFAULT FALSE,
                            expires_at_utc TIMESTAMPTZ
                        )
                        """
                    )

                    # Controlled asymmetric WGS84 polygons (lon != lat) so lon/lat swap fails loudly.
                    cur.execute(
                        """
                        INSERT INTO geo_ref.territorial_boundaries (
                            admin_level, unit_id, province_id, official_code, unit_name, geom,
                            valid_from, valid_to, origin, source_id, dataset_version, srid,
                            diploma_ref, checksum_sha256, attribution, is_synthetic, is_authoritative_jurisdiction
                        ) VALUES
                        (
                            'province', 'luanda', 'luanda', 'TEST_ONLY_CODE', 'Luanda Test Fixture',
                            ST_SetSRID(ST_Multi(ST_GeomFromText('POLYGON((12.0 -9.0, 14.0 -9.0, 14.0 -7.0, 12.0 -7.0, 12.0 -9.0))')), 4326),
                            DATE '2025-01-01', NULL, 'OFFICIAL_IGCA', 'test-controlled-postgis', 'test-official-v1', 'EPSG:4326',
                            'TEST-FIXTURE-NOT-OFFICIAL', %s, 'CONTROLLED_TEST_FIXTURE', FALSE, TRUE
                        ),
                        (
                            'province', 'bengo', 'bengo', NULL, 'Provisional Fixture',
                            ST_SetSRID(ST_Multi(ST_GeomFromText('POLYGON((15.0 -9.0, 17.0 -9.0, 17.0 -7.0, 15.0 -7.0, 15.0 -9.0))')), 4326),
                            DATE '2025-01-01', NULL, 'PROVISIONAL_DERIVED', 'test-provisional', 'angola-rdpa-provisional-v1', 'EPSG:4326',
                            'TEST-FIXTURE-PROVISIONAL', %s, 'CONTROLLED_TEST_FIXTURE', FALSE, TRUE
                        ),
                        (
                            'province', 'zaire', 'zaire', 'TEST_SYNTHETIC_CODE', 'Synthetic Fixture',
                            ST_SetSRID(ST_Multi(ST_GeomFromText('POLYGON((18.0 -9.0, 20.0 -9.0, 20.0 -7.0, 18.0 -7.0, 18.0 -9.0))')), 4326),
                            DATE '2025-01-01', NULL, 'OFFICIAL_IGCA', 'test-synthetic', 'test-official-v1', 'EPSG:4326',
                            'TEST-FIXTURE-SYNTHETIC', %s, 'CONTROLLED_TEST_FIXTURE', TRUE, TRUE
                        )
                        """,
                        (VALID_SHA256, VALID_SHA256, VALID_SHA256),
                    )

                executor = _PsycopgSavepointExecutor(conn)
                resolver = PostGisJurisdictionalResolver(executor)

                # 1. ST_Covers: point inside matches (lon=13.0, lat=-8.0).
                matches, prov = resolver.resolve_coordinate(
                    latitude=-8.0,
                    longitude=13.0,
                    srid="EPSG:4326",
                    as_of_date="2026-06-01",
                )
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["unit_id"], "luanda")
                self.assertEqual(prov.origin, "OFFICIAL_IGCA")
                self.assertEqual(prov.srid, "EPSG:4326")

                # 2. ST_Covers includes polygon boundary edge (lat=-7.0, lon=13.0).
                edge_matches, _ = resolver.resolve_coordinate(
                    latitude=-7.0,
                    longitude=13.0,
                    srid="EPSG:4326",
                    as_of_date="2026-06-01",
                )
                self.assertEqual(len(edge_matches), 1)

                # 3. Point outside and swapped (lat/lon) both fail closed.
                for out_lat, out_lon in ((-10.0, 13.0), (13.0, -8.0)):
                    with self.assertRaises(GeoJurisdictionUnavailableError) as out_ctx:
                        resolver.resolve_coordinate(
                            latitude=out_lat,
                            longitude=out_lon,
                            srid="EPSG:4326",
                            as_of_date="2026-06-01",
                        )
                    self.assertEqual(out_ctx.exception.code, "GEO_JURISDICTION_NO_OFFICIAL_MATCH")

                # 4. Non-EPSG:4326 SRID rejected before query.
                with self.assertRaises(GeoValidationError):
                    resolver.resolve_coordinate(latitude=-8.0, longitude=13.0, srid="EPSG:3857")

                # 5. PROVISIONAL_DERIVED and synthetic boundaries never become jurisdiction.
                for blocked_lon in (16.0, 19.0):
                    with self.assertRaises(GeoJurisdictionUnavailableError) as blk_ctx:
                        resolver.resolve_coordinate(
                            latitude=-8.0,
                            longitude=blocked_lon,
                            srid="EPSG:4326",
                            as_of_date="2026-06-01",
                        )
                    self.assertEqual(blk_ctx.exception.code, "GEO_JURISDICTION_NO_OFFICIAL_MATCH")

                # 6. geo_ops isolation filters + SRID 4326 (lon, lat) round-trip + coordinate-free audit.
                audit_events: list[dict[str, Any]] = []
                obs_repo = PostGisSpatialObservationRepository(executor, audit_sink=audit_events.append)

                def _mk_obs(
                    obs_id: str,
                    *,
                    tenant_id: str,
                    rank: int,
                    compartment_id: str | None,
                    is_synthetic: bool,
                    lat: float = -8.25,
                    lon: float = 13.5,
                ) -> SpatialObservation:
                    return SpatialObservation(
                        observation_id=obs_id,
                        province_id="luanda",
                        resolved_unit_code=None,
                        coordinate_sample=GeoCoordinateSample(
                            latitude=lat,
                            longitude=lon,
                            srid="EPSG:4326",
                            accuracy_meters=8.0,
                            captured_at_utc="2026-12-01T10:00:00Z",
                            source="SYNTHETIC_DEMO" if is_synthetic else "MANUAL_DECLARED",
                            verification_state="DECLARED",
                            authorization_ref="authz-int-ref",
                        ),
                        authz=GeoAuthzRef(
                            tenant_id=tenant_id,
                            classification_rank=rank,
                            compartment_id=compartment_id,
                            authorization_ref="authz-int-ref",
                        ),
                        provenance=GeoProvenance(
                            origin="SYNTHETIC_DEMO" if is_synthetic else "MANUAL_DECLARED",
                            source_id="postgis-int-test",
                            dataset_version="obs-int-v1",
                            srid="EPSG:4326",
                            diploma_ref=None,
                            checksum_sha256=None,
                            attribution=None,
                            fetched_at_utc="2026-12-01T10:00:00Z",
                            is_synthetic=is_synthetic,
                        ),
                        is_synthetic=is_synthetic,
                    )

                obs_repo.save_observation(
                    _mk_obs("obs-a-real", tenant_id="tenant-a", rank=1, compartment_id=None, is_synthetic=False)
                )
                obs_repo.save_observation(
                    _mk_obs("obs-a-syn", tenant_id="tenant-a", rank=1, compartment_id=None, is_synthetic=True)
                )
                obs_repo.save_observation(
                    _mk_obs("obs-a-highrank", tenant_id="tenant-a", rank=3, compartment_id=None, is_synthetic=False)
                )
                obs_repo.save_observation(
                    _mk_obs("obs-a-comp", tenant_id="tenant-a", rank=1, compartment_id="comp-x", is_synthetic=False)
                )
                obs_repo.save_observation(
                    _mk_obs("obs-b-same-rank", tenant_id="tenant-b", rank=1, compartment_id=None, is_synthetic=False)
                )

                authz_a = GeoAuthzRef(
                    tenant_id="tenant-a",
                    classification_rank=1,
                    compartment_id=None,
                    authorization_ref="authz-int-ref",
                )
                items_real, total_real = obs_repo.list_observations(authz=authz_a, include_synthetic=False)
                self.assertEqual(total_real, 1)
                self.assertEqual([o.observation_id for o in items_real], ["obs-a-real"])
                assert items_real[0].coordinate_sample is not None
                self.assertAlmostEqual(items_real[0].coordinate_sample.latitude, -8.25, places=6)
                self.assertAlmostEqual(items_real[0].coordinate_sample.longitude, 13.5, places=6)

                items_with_syn, total_with_syn = obs_repo.list_observations(authz=authz_a, include_synthetic=True)
                self.assertEqual(total_with_syn, 2)
                self.assertEqual([o.observation_id for o in items_with_syn], ["obs-a-real", "obs-a-syn"])

                for evt in audit_events:
                    self.assertNotIn("latitude", evt)
                    self.assertNotIn("longitude", evt)

                # 7. Audit failure triggers transactional rollback so row is not persisted.
                def _failing_audit(_payload: dict[str, Any]) -> None:
                    raise RuntimeError("audit sink offline")

                fail_repo = PostGisSpatialObservationRepository(executor, audit_sink=_failing_audit)
                with self.assertRaises(GeoPersistenceUnavailableError):
                    fail_repo.save_observation(
                        _mk_obs("obs-rollback-probe", tenant_id="tenant-a", rank=1, compartment_id=None, is_synthetic=False)
                    )

                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT COUNT(*) FROM geo_ops.spatial_observations WHERE observation_id = %s",
                        ("obs-rollback-probe",),
                    )
                    self.assertEqual(cur.fetchone()[0], 0)
                    cur.execute(
                        "SELECT ST_SRID(geom), ST_X(geom), ST_Y(geom) FROM geo_ops.spatial_observations WHERE observation_id = %s",
                        ("obs-a-real",),
                    )
                    srid_num, geom_x, geom_y = cur.fetchone()
                    self.assertEqual(srid_num, 4326)
                    self.assertAlmostEqual(geom_x, 13.5, places=6)
                    self.assertAlmostEqual(geom_y, -8.25, places=6)
            finally:
                conn.rollback()


if __name__ == "__main__":
    unittest.main()
