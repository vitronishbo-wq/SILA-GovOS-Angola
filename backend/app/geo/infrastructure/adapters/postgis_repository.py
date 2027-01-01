"""SINSE 2.0 — Isolated PostGIS persistence adapters (Phase G3).

Architecture boundary (`AGENTS.md`):
- Concrete persistence adapters live strictly under `infrastructure/adapters/`.
- Zero top-level imports of `sqlalchemy`, `geoalchemy2`, `psycopg`, `fastapi`, or `pydantic`.
  Callers inject a DB executor compatible with SQLAlchemy `Session` (and optionally
  `statement_compiler=sqlalchemy.text`) so domain/port layers remain technology-agnostic.
- Strict schema isolation:
  * `geo_ref`: read-only reference catalog and verified `OFFICIAL_IGCA` boundaries.
  * `geo_ops`: isolated operational observations with fail-closed audit sink.
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, Protocol, Sequence

from ...domain import (
    OFFICIAL_PROVINCE_ID_SET,
    TERRITORIAL_SRID,
    Commune,
    GeoAuthzRef,
    GeoCoordinateSample,
    GeoProvenance,
    Municipality,
    Province,
    SpatialObservation,
    assert_no_coordinate_leak_in_audit,
    validate_spatial_observation,
)
from ...ingestion import (
    GeoJurisdictionUnavailableError,
    GeoPersistenceUnavailableError,
    GeoValidationError,
    validate_bitemporal_window,
    validate_pagination_bounds,
    validate_provenance_for_ingestion,
    validate_srid,
    validate_wgs84_point,
)

AuditSink = Callable[[dict[str, Any]], None]
StatementCompiler = Callable[[str], Any]

GEO_REF_SCHEMA = "geo_ref"
GEO_OPS_SCHEMA = "geo_ops"

_ALLOWED_REF_TABLES: frozenset[str] = frozenset(
    {
        "geo_ref.provinces",
        "geo_ref.municipalities",
        "geo_ref.communes",
        "geo_ref.territorial_boundaries",
    }
)
_ALLOWED_OPS_TABLES: frozenset[str] = frozenset({"geo_ops.spatial_observations"})


class SqlResultProtocol(Protocol):
    """Minimal cursor/result contract compatible with SQLAlchemy `CursorResult`."""

    def mappings(self) -> Any: ...

    def scalar_one(self) -> Any: ...


class SqlExecutorProtocol(Protocol):
    """Minimal DB executor contract compatible with SQLAlchemy `Session`."""

    def execute(
        self,
        statement: Any,
        params: Mapping[str, Any] | None = None,
    ) -> SqlResultProtocol: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...


def _default_statement_compiler(sql: str) -> str:
    return sql


def _extract_rows(result: SqlResultProtocol) -> list[Mapping[str, Any]]:
    mapped = result.mappings()
    rows = mapped.all()
    return [dict(row) for row in rows]


def _extract_scalar_int(result: SqlResultProtocol) -> int:
    value = result.scalar_one()
    return int(value) if value is not None else 0


def _build_provenance_from_row(row: Mapping[str, Any]) -> GeoProvenance:
    return GeoProvenance(
        origin=str(row.get("origin") or "UNAVAILABLE"),
        source_id=str(row.get("source_id") or ""),
        dataset_version=str(row.get("dataset_version") or ""),
        srid=str(row.get("srid") or ""),
        diploma_ref=str(row["diploma_ref"]) if row.get("diploma_ref") else None,
        checksum_sha256=str(row["checksum_sha256"]) if row.get("checksum_sha256") else None,
        attribution=str(row["attribution"]) if row.get("attribution") else None,
        fetched_at_utc=str(row["fetched_at_utc"]) if row.get("fetched_at_utc") else None,
        is_synthetic=bool(row.get("is_synthetic", False)),
    )


def _unavailable_provenance(reason_id: str) -> GeoProvenance:
    return GeoProvenance(
        origin="UNAVAILABLE",
        source_id=reason_id,
        dataset_version="unavailable",
        srid=TERRITORIAL_SRID,
        diploma_ref=None,
        checksum_sha256=None,
        attribution=None,
        fetched_at_utc=None,
        is_synthetic=False,
    )


def _validate_optional_as_of_date(as_of_date: str | None) -> str | None:
    if as_of_date is None:
        return None
    if not isinstance(as_of_date, str) or not as_of_date.strip():
        raise GeoValidationError(
            "as_of_date inválido (exige YYYY-MM-DD ou None).",
            code="GEO_INVALID_AS_OF_DATE",
        )
    normalized = as_of_date.strip()
    errors = validate_bitemporal_window(normalized, None)
    if errors:
        raise GeoValidationError(
            "as_of_date inválido para filtro bitemporal.",
            code="GEO_INVALID_AS_OF_DATE",
            details=errors,
        )
    return normalized


def _validate_optional_text_filter(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise GeoValidationError(f"{field_name} deve ser texto.", code="GEO_INVALID_FILTER")
    trimmed = value.strip()
    return trimmed or None


def _validate_authz(authz: GeoAuthzRef) -> None:
    if not isinstance(authz.authorization_ref, str) or not authz.authorization_ref.strip():
        raise GeoValidationError(
            "authz.authorization_ref obrigatório.",
            code="GEO_INVALID_AUTHZ",
        )
    if isinstance(authz.classification_rank, bool) or not isinstance(authz.classification_rank, int) or authz.classification_rank < 0:
        raise GeoValidationError(
            "authz.classification_rank deve ser inteiro >= 0.",
            code="GEO_INVALID_AUTHZ",
        )


def _safe_rollback(executor: SqlExecutorProtocol) -> None:
    try:
        executor.rollback()
    except Exception:
        # Never mask the original fail-closed persistence/audit error.
        pass


class PostGisTerritorialCatalogRepository:
    """Read-only adapter for `geo_ref` territorial catalog (zero write methods)."""

    def __init__(
        self,
        executor: SqlExecutorProtocol,
        *,
        statement_compiler: StatementCompiler | None = None,
    ) -> None:
        self._executor = executor
        self._compile = statement_compiler or _default_statement_compiler

    def _query_catalog(
        self,
        *,
        table_sql: str,
        select_cols: str,
        filters: Sequence[tuple[str, str, Any]],
        as_of_date: str | None,
        dataset_version: str | None,
        order_by: str,
        limit: int,
        offset: int,
    ) -> tuple[list[Mapping[str, Any]], int]:
        if table_sql not in _ALLOWED_REF_TABLES:
            raise GeoValidationError(
                f"Tabela de referência não autorizada: {table_sql!r}.",
                code="GEO_SCHEMA_ISOLATION_VIOLATION",
            )
        bound_limit, bound_offset = validate_pagination_bounds(limit, offset)
        norm_as_of = _validate_optional_as_of_date(as_of_date)
        norm_version = _validate_optional_text_filter(dataset_version, field_name="dataset_version")

        clauses: list[str] = []
        params: dict[str, Any] = {
            "limit": bound_limit,
            "offset": bound_offset,
        }
        for sql_expr, param_name, param_value in filters:
            if param_value is not None:
                clauses.append(sql_expr)
                params[param_name] = param_value

        if norm_as_of is not None:
            clauses.append(
                "valid_from <= CAST(:as_of_date AS date) "
                "AND (valid_to IS NULL OR valid_to > CAST(:as_of_date AS date))"
            )
            params["as_of_date"] = norm_as_of
        if norm_version is not None:
            clauses.append("dataset_version = :dataset_version")
            params["dataset_version"] = norm_version

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        count_sql = f"SELECT COUNT(*) AS total FROM {table_sql}{where_sql}"
        data_sql = (
            f"SELECT {select_cols} FROM {table_sql}{where_sql} "
            f"ORDER BY {order_by} LIMIT :limit OFFSET :offset"
        )

        try:
            total = _extract_scalar_int(self._executor.execute(self._compile(count_sql), params))
            rows = _extract_rows(self._executor.execute(self._compile(data_sql), params))
        except (GeoValidationError, GeoPersistenceUnavailableError):
            raise
        except Exception as exc:
            raise GeoPersistenceUnavailableError(
                "Catálogo geográfico geo_ref indisponível.",
                code="GEO_PERSISTENCE_UNAVAILABLE",
            ) from exc
        return rows, total

    def list_provinces(
        self,
        *,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Province], int, GeoProvenance]:
        rows, total = self._query_catalog(
            table_sql="geo_ref.provinces",
            select_cols=(
                "id, code, official_code, name, legacy_name, capital, region, "
                "diploma_ref, valid_from, valid_to, supersedes_id, status, "
                "origin, source_id, dataset_version, srid, checksum_sha256, attribution, is_synthetic"
            ),
            filters=(),
            as_of_date=as_of_date,
            dataset_version=dataset_version,
            order_by="id ASC",
            limit=limit,
            offset=offset,
        )
        if not rows:
            return (), total, _unavailable_provenance("geo_ref.provinces")
        provenance = _build_provenance_from_row(rows[0])
        items = tuple(
            Province(
                id=str(r["id"]),
                code=str(r["code"]),
                official_code=str(r["official_code"]) if r.get("official_code") is not None else None,
                name=str(r["name"]),
                legacy_name=str(r["legacy_name"]),
                capital=str(r["capital"]),
                region=str(r["region"]),
                diploma_ref=str(r["diploma_ref"]),
                valid_from=str(r["valid_from"]),
                valid_to=str(r["valid_to"]) if r.get("valid_to") is not None else None,
                supersedes_id=str(r["supersedes_id"]) if r.get("supersedes_id") is not None else None,
                status=str(r["status"]),
                provenance=_build_provenance_from_row(r),
            )
            for r in rows
        )
        return items, total, provenance

    def list_municipalities(
        self,
        *,
        province_id: str | None = None,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Municipality], int, GeoProvenance]:
        norm_prov = _validate_optional_text_filter(province_id, field_name="province_id")
        if norm_prov is not None and norm_prov not in OFFICIAL_PROVINCE_ID_SET:
            raise GeoValidationError(
                f"province_id inválido: {norm_prov!r}.",
                code="GEO_INVALID_PROVINCE",
            )
        rows, total = self._query_catalog(
            table_sql="geo_ref.municipalities",
            select_cols=(
                "id, province_id, official_code, name, is_provincial_seat, "
                "diploma_ref, valid_from, valid_to, supersedes_id, status, "
                "origin, source_id, dataset_version, srid, checksum_sha256, attribution, is_synthetic"
            ),
            filters=(("province_id = :province_id", "province_id", norm_prov),),
            as_of_date=as_of_date,
            dataset_version=dataset_version,
            order_by="province_id ASC, id ASC",
            limit=limit,
            offset=offset,
        )
        if not rows:
            return (), total, _unavailable_provenance("geo_ref.municipalities")
        provenance = _build_provenance_from_row(rows[0])
        items = tuple(
            Municipality(
                id=str(r["id"]),
                province_id=str(r["province_id"]),
                official_code=str(r["official_code"]) if r.get("official_code") is not None else None,
                name=str(r["name"]),
                is_provincial_seat=bool(r["is_provincial_seat"]),
                diploma_ref=str(r["diploma_ref"]),
                valid_from=str(r["valid_from"]),
                valid_to=str(r["valid_to"]) if r.get("valid_to") is not None else None,
                supersedes_id=str(r["supersedes_id"]) if r.get("supersedes_id") is not None else None,
                status=str(r["status"]),
                provenance=_build_provenance_from_row(r),
            )
            for r in rows
        )
        return items, total, provenance

    def list_communes(
        self,
        *,
        province_id: str | None = None,
        municipality_id: str | None = None,
        as_of_date: str | None = None,
        dataset_version: str | None = None,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[Commune], int, GeoProvenance]:
        norm_prov = _validate_optional_text_filter(province_id, field_name="province_id")
        if norm_prov is not None and norm_prov not in OFFICIAL_PROVINCE_ID_SET:
            raise GeoValidationError(
                f"province_id inválido: {norm_prov!r}.",
                code="GEO_INVALID_PROVINCE",
            )
        norm_mun = _validate_optional_text_filter(municipality_id, field_name="municipality_id")
        rows, total = self._query_catalog(
            table_sql="geo_ref.communes",
            select_cols=(
                "id, municipality_id, province_id, official_code, name, "
                "diploma_ref, valid_from, valid_to, supersedes_id, status, "
                "origin, source_id, dataset_version, srid, checksum_sha256, attribution, is_synthetic"
            ),
            filters=(
                ("province_id = :province_id", "province_id", norm_prov),
                ("municipality_id = :municipality_id", "municipality_id", norm_mun),
            ),
            as_of_date=as_of_date,
            dataset_version=dataset_version,
            order_by="province_id ASC, municipality_id ASC, id ASC",
            limit=limit,
            offset=offset,
        )
        if not rows:
            return (), total, _unavailable_provenance("geo_ref.communes")
        provenance = _build_provenance_from_row(rows[0])
        items = tuple(
            Commune(
                id=str(r["id"]),
                municipality_id=str(r["municipality_id"]),
                province_id=str(r["province_id"]),
                official_code=str(r["official_code"]) if r.get("official_code") is not None else None,
                name=str(r["name"]),
                diploma_ref=str(r["diploma_ref"]),
                valid_from=str(r["valid_from"]),
                valid_to=str(r["valid_to"]) if r.get("valid_to") is not None else None,
                supersedes_id=str(r["supersedes_id"]) if r.get("supersedes_id") is not None else None,
                status=str(r["status"]),
                provenance=_build_provenance_from_row(r),
            )
            for r in rows
        )
        return items, total, provenance


class PostGisJurisdictionalResolver:
    """Read-only `ST_Covers` resolver strictly restricted to verified `OFFICIAL_IGCA` boundaries."""

    def __init__(
        self,
        executor: SqlExecutorProtocol,
        *,
        statement_compiler: StatementCompiler | None = None,
    ) -> None:
        self._executor = executor
        self._compile = statement_compiler or _default_statement_compiler

    def resolve_coordinate(
        self,
        *,
        latitude: float,
        longitude: float,
        srid: str = "EPSG:4326",
        as_of_date: str | None = None,
    ) -> tuple[Sequence[dict[str, Any]], GeoProvenance]:
        norm_srid = validate_srid(srid)
        lat, lon = validate_wgs84_point(latitude, longitude)
        norm_as_of = _validate_optional_as_of_date(as_of_date)

        # ST_MakePoint strictly expects (longitude, latitude) in EPSG:4326.
        params: dict[str, Any] = {
            "longitude": lon,
            "latitude": lat,
        }
        temporal_clause = "AND b.valid_to IS NULL"
        if norm_as_of is not None:
            temporal_clause = (
                "AND b.valid_from <= CAST(:as_of_date AS date) "
                "AND (b.valid_to IS NULL OR b.valid_to > CAST(:as_of_date AS date))"
            )
            params["as_of_date"] = norm_as_of

        sql = (
            "SELECT "
            "b.admin_level, b.unit_id, b.province_id, b.official_code, b.unit_name, "
            "b.origin, b.source_id, b.dataset_version, b.srid, b.diploma_ref, "
            "b.checksum_sha256, b.attribution, b.is_synthetic, "
            "b.valid_from, b.valid_to "
            "FROM geo_ref.territorial_boundaries b "
            "WHERE b.origin = 'OFFICIAL_IGCA' "
            "AND b.is_synthetic = FALSE "
            "AND b.is_authoritative_jurisdiction = TRUE "
            "AND b.srid = 'EPSG:4326' "
            "AND b.diploma_ref IS NOT NULL AND btrim(b.diploma_ref) <> '' "
            "AND b.checksum_sha256 ~ '^[0-9a-fA-F]{64}$' "
            f"{temporal_clause} "
            "AND ST_Covers(b.geom, ST_SetSRID(ST_MakePoint(:longitude, :latitude), 4326)) "
            "ORDER BY CASE b.admin_level "
            "WHEN 'commune' THEN 1 WHEN 'municipality' THEN 2 ELSE 3 END, "
            "b.unit_id ASC"
        )

        try:
            rows = _extract_rows(self._executor.execute(self._compile(sql), params))
        except (GeoValidationError, GeoJurisdictionUnavailableError, GeoPersistenceUnavailableError):
            raise
        except Exception as exc:
            # Never leak SQL, credentials, or coordinates in error messages.
            raise GeoPersistenceUnavailableError(
                "Resolver PostGIS jurisdicional indisponível.",
                code="GEO_PERSISTENCE_UNAVAILABLE",
            ) from exc

        if not rows:
            raise GeoJurisdictionUnavailableError(
                "Nenhuma fronteira OFFICIAL_IGCA verificada cobre a coordenada indicada.",
                code="GEO_JURISDICTION_NO_OFFICIAL_MATCH",
            )

        matches: list[dict[str, Any]] = []
        primary_provenance: GeoProvenance | None = None
        for row in rows:
            row_prov = _build_provenance_from_row(row)
            prov_errors = validate_provenance_for_ingestion(
                row_prov,
                require_official_for_jurisdiction=True,
            )
            if prov_errors or row_prov.srid != norm_srid:
                raise GeoJurisdictionUnavailableError(
                    "Registo devolvido por geo_ref falhou verificação de proveniência OFFICIAL_IGCA.",
                    code="GEO_PROVENANCE_NOT_OFFICIAL",
                )
            if primary_provenance is None:
                primary_provenance = row_prov
            matches.append(
                {
                    "admin_level": str(row.get("admin_level") or ""),
                    "unit_id": str(row.get("unit_id") or ""),
                    "province_id": str(row.get("province_id") or ""),
                    "official_code": str(row["official_code"]) if row.get("official_code") else None,
                    "unit_name": str(row.get("unit_name") or ""),
                    "valid_from": str(row.get("valid_from") or ""),
                    "valid_to": str(row["valid_to"]) if row.get("valid_to") is not None else None,
                    "dataset_version": row_prov.dataset_version,
                    "origin": row_prov.origin,
                    "diploma_ref": row_prov.diploma_ref,
                }
            )

        if primary_provenance is None:
            raise GeoJurisdictionUnavailableError(
                "Registo devolvido por geo_ref sem proveniência OFFICIAL_IGCA.",
                code="GEO_PROVENANCE_NOT_OFFICIAL",
            )
        return tuple(matches), primary_provenance


class PostGisSpatialObservationRepository:
    """Audited read/write adapter strictly isolated to `geo_ops.spatial_observations`."""

    def __init__(
        self,
        executor: SqlExecutorProtocol,
        *,
        audit_sink: AuditSink,
        statement_compiler: StatementCompiler | None = None,
    ) -> None:
        self._executor = executor
        self._audit_sink = audit_sink
        self._compile = statement_compiler or _default_statement_compiler

    def save_observation(self, observation: SpatialObservation) -> SpatialObservation:
        if "geo_ops.spatial_observations" not in _ALLOWED_OPS_TABLES:
            raise GeoValidationError(
                "Tabela operacional não autorizada.",
                code="GEO_SCHEMA_ISOLATION_VIOLATION",
            )
        obs_errors = validate_spatial_observation(observation)
        if obs_errors:
            raise GeoValidationError(
                "Observação espacial inválida.",
                code="GEO_INVALID_OBSERVATION",
                details=obs_errors,
            )
        prov_errors = validate_provenance_for_ingestion(
            observation.provenance,
            require_official_for_jurisdiction=False,
        )
        if prov_errors:
            raise GeoValidationError(
                "Proveniência de observação espacial inválida.",
                code="GEO_INVALID_PROVENANCE",
                details=prov_errors,
            )

        sample = observation.coordinate_sample
        geom_sql = "NULL"
        params: dict[str, Any] = {
            "observation_id": observation.observation_id,
            "province_id": observation.province_id,
            "resolved_unit_code": observation.resolved_unit_code,
            "tenant_id": observation.authz.tenant_id,
            "classification_rank": observation.authz.classification_rank,
            "compartment_id": observation.authz.compartment_id,
            "authorization_ref": observation.authz.authorization_ref,
            "origin": observation.provenance.origin,
            "source_id": observation.provenance.source_id,
            "dataset_version": observation.provenance.dataset_version,
            "srid": observation.provenance.srid,
            "diploma_ref": observation.provenance.diploma_ref,
            "checksum_sha256": observation.provenance.checksum_sha256,
            "attribution": observation.provenance.attribution,
            "fetched_at_utc": observation.provenance.fetched_at_utc,
            "is_synthetic": observation.is_synthetic,
            "expires_at_utc": observation.expires_at_utc,
            "capture_source": sample.source if sample is not None else None,
            "verification_state": sample.verification_state if sample is not None else None,
            "accuracy_meters": sample.accuracy_meters if sample is not None else None,
            "captured_at_utc": sample.captured_at_utc if sample is not None else None,
            "sample_authorization_ref": sample.authorization_ref if sample is not None else None,
        }
        if sample is not None:
            validate_srid(sample.srid)
            lat, lon = validate_wgs84_point(sample.latitude, sample.longitude)
            # ST_MakePoint strictly expects (longitude, latitude) in EPSG:4326.
            geom_sql = "ST_SetSRID(ST_MakePoint(:longitude, :latitude), 4326)"
            params["longitude"] = lon
            params["latitude"] = lat

        insert_sql = (
            "INSERT INTO geo_ops.spatial_observations ("
            "observation_id, province_id, resolved_unit_code, geom, "
            "capture_source, verification_state, accuracy_meters, captured_at_utc, sample_authorization_ref, "
            "tenant_id, classification_rank, compartment_id, authorization_ref, "
            "origin, source_id, dataset_version, srid, diploma_ref, checksum_sha256, "
            "attribution, fetched_at_utc, is_synthetic, expires_at_utc"
            ") VALUES ("
            ":observation_id, :province_id, :resolved_unit_code, "
            f"{geom_sql}, "
            ":capture_source, :verification_state, :accuracy_meters, :captured_at_utc, :sample_authorization_ref, "
            ":tenant_id, :classification_rank, :compartment_id, :authorization_ref, "
            ":origin, :source_id, :dataset_version, :srid, :diploma_ref, :checksum_sha256, "
            ":attribution, :fetched_at_utc, :is_synthetic, :expires_at_utc"
            ")"
        )

        # Fail-closed audit summary verified coordinate-free before committing write.
        audit_summary = observation.to_audit_summary()
        assert_no_coordinate_leak_in_audit(audit_summary)

        try:
            self._executor.execute(self._compile(insert_sql), params)
            self._audit_sink(audit_summary)
            self._executor.commit()
        except (GeoValidationError, GeoPersistenceUnavailableError):
            _safe_rollback(self._executor)
            raise
        except Exception as exc:
            _safe_rollback(self._executor)
            raise GeoPersistenceUnavailableError(
                "Falha ao persistir ou auditar observação em geo_ops.",
                code="GEO_PERSISTENCE_UNAVAILABLE",
            ) from exc
        return observation

    def list_observations(
        self,
        *,
        authz: GeoAuthzRef,
        province_id: str | None = None,
        include_synthetic: bool = False,
        limit: int = 25,
        offset: int = 0,
    ) -> tuple[Sequence[SpatialObservation], int]:
        _validate_authz(authz)
        bound_limit, bound_offset = validate_pagination_bounds(limit, offset)
        norm_prov = _validate_optional_text_filter(province_id, field_name="province_id")
        if norm_prov is not None and norm_prov not in OFFICIAL_PROVINCE_ID_SET:
            raise GeoValidationError(
                f"province_id inválido: {norm_prov!r}.",
                code="GEO_INVALID_PROVINCE",
            )

        clauses: list[str] = ["classification_rank <= :max_rank"]
        params: dict[str, Any] = {
            "max_rank": authz.classification_rank,
            "limit": bound_limit,
            "offset": bound_offset,
        }
        if authz.tenant_id is not None:
            clauses.append("tenant_id = :tenant_id")
            params["tenant_id"] = authz.tenant_id
        else:
            clauses.append("tenant_id IS NULL")

        if authz.compartment_id is not None:
            clauses.append("(compartment_id IS NULL OR compartment_id = :compartment_id)")
            params["compartment_id"] = authz.compartment_id
        else:
            clauses.append("compartment_id IS NULL")

        if norm_prov is not None:
            clauses.append("province_id = :province_id")
            params["province_id"] = norm_prov

        if not include_synthetic:
            clauses.append("is_synthetic = FALSE")

        where_sql = f" WHERE {' AND '.join(clauses)}"
        count_sql = f"SELECT COUNT(*) AS total FROM geo_ops.spatial_observations{where_sql}"
        data_sql = (
            "SELECT observation_id, province_id, resolved_unit_code, "
            "ST_Y(geom) AS latitude, ST_X(geom) AS longitude, "
            "capture_source, verification_state, accuracy_meters, captured_at_utc, sample_authorization_ref, "
            "tenant_id, classification_rank, compartment_id, authorization_ref, "
            "origin, source_id, dataset_version, srid, diploma_ref, checksum_sha256, "
            "attribution, fetched_at_utc, is_synthetic, expires_at_utc "
            f"FROM geo_ops.spatial_observations{where_sql} "
            "ORDER BY observation_id ASC LIMIT :limit OFFSET :offset"
        )

        try:
            total = _extract_scalar_int(self._executor.execute(self._compile(count_sql), params))
            rows = _extract_rows(self._executor.execute(self._compile(data_sql), params))
        except (GeoValidationError, GeoPersistenceUnavailableError):
            raise
        except Exception as exc:
            raise GeoPersistenceUnavailableError(
                "Leitura de observações em geo_ops indisponível.",
                code="GEO_PERSISTENCE_UNAVAILABLE",
            ) from exc

        observations: list[SpatialObservation] = []
        for row in rows:
            sample: GeoCoordinateSample | None = None
            if row.get("latitude") is not None and row.get("longitude") is not None:
                sample = GeoCoordinateSample(
                    latitude=float(row["latitude"]),
                    longitude=float(row["longitude"]),
                    srid=str(row.get("srid") or TERRITORIAL_SRID),
                    accuracy_meters=float(row.get("accuracy_meters") or 0.0),
                    captured_at_utc=str(row.get("captured_at_utc") or ""),
                    source=str(row.get("capture_source") or "MANUAL_DECLARED"),
                    verification_state=str(row.get("verification_state") or "UNVERIFIED"),
                    authorization_ref=str(row.get("sample_authorization_ref") or row.get("authorization_ref") or ""),
                )
            observations.append(
                SpatialObservation(
                    observation_id=str(row["observation_id"]),
                    province_id=str(row["province_id"]),
                    resolved_unit_code=(
                        str(row["resolved_unit_code"])
                        if row.get("resolved_unit_code") is not None
                        else None
                    ),
                    coordinate_sample=sample,
                    authz=GeoAuthzRef(
                        tenant_id=str(row["tenant_id"]) if row.get("tenant_id") is not None else None,
                        classification_rank=int(row["classification_rank"]),
                        compartment_id=(
                            str(row["compartment_id"])
                            if row.get("compartment_id") is not None
                            else None
                        ),
                        authorization_ref=str(row["authorization_ref"]),
                    ),
                    provenance=_build_provenance_from_row(row),
                    is_synthetic=bool(row.get("is_synthetic", False)),
                    expires_at_utc=(
                        str(row["expires_at_utc"])
                        if row.get("expires_at_utc") is not None
                        else None
                    ),
                )
            )
        return tuple(observations), total
