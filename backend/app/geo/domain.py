"""SINSE 2.0 — Pure territorial & spatial observation domain (Phase G1).

Technology-agnostic: zero database drivers, zero FastAPI, zero GeoAlchemy2,
zero HTTP clients, zero Firestore, zero vendor SDK imports.
Reads the canonical Single Source of Truth at schemas/geo/angola_territorial_seed.v1.json.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping, Sequence

SEED_PATH = (
    Path(__file__).resolve().parents[3]
    / "schemas"
    / "geo"
    / "angola_territorial_seed.v1.json"
)

GeoTrustOrigin = Literal[
    "OFFICIAL_IGCA",
    "PROVISIONAL_DERIVED",
    "LICENSED_VENDOR",
    "USER_AUTHORIZED_GPS",
    "MANUAL_DECLARED",
    "SYNTHETIC_DEMO",
    "UNAVAILABLE",
]
GeoGeometryStatus = Literal["PROVISIONAL_DERIVED", "OFFICIAL_IGCA"]
GeoRecordStatus = Literal["ACTIVE", "INACTIVE", "HISTORICAL"]
AdminLevel = Literal["province", "municipality", "commune"]
GeoCaptureSource = Literal[
    "GPS_AUTHORIZED",
    "MANUAL_DECLARED",
    "GEOCODER_LICENSED",
    "SYNTHETIC_DEMO",
]

OFFICIAL_PROVINCE_IDS: tuple[str, ...] = (
    "cabinda",
    "zaire",
    "uige",
    "bengo",
    "icolo_e_bengo",
    "luanda",
    "cuanza_norte",
    "cuanza_sul",
    "malanje",
    "lunda_norte",
    "lunda_sul",
    "moxico",
    "moxico_leste",
    "bie",
    "huambo",
    "benguela",
    "namibe",
    "huila",
    "cunene",
    "cubango",
    "cuando",
)
OFFICIAL_PROVINCE_ID_SET: frozenset[str] = frozenset(OFFICIAL_PROVINCE_IDS)

OFFICIAL_PROVINCE_CODES: tuple[str, ...] = (
    "CAB",
    "ZAI",
    "UIG",
    "BGO",
    "ICB",
    "LDA",
    "CNO",
    "CSU",
    "MAL",
    "LNO",
    "LSU",
    "MOX",
    "MLS",
    "BIE",
    "HUA",
    "BEN",
    "NAM",
    "HUI",
    "CNN",
    "CUB",
    "CND",
)
OFFICIAL_PROVINCE_CODE_SET: frozenset[str] = frozenset(OFFICIAL_PROVINCE_CODES)

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_ISO_DATETIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
_SVG_UNSUPPORTED_CHAR_RE = re.compile(r"[^A-Za-z0-9.\s-]")
_SVG_TOKEN_RE = re.compile(r"[A-Za-z]|-?\d+(?:\.\d+)?")
_SVG_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

_FORBIDDEN_AUDIT_COORDINATE_KEYS: frozenset[str] = frozenset(
    {
        "lat",
        "lon",
        "lng",
        "latitude",
        "longitude",
        "coordinates",
        "coordenadas",
        "coords",
        "gps",
        "coordinatesample",
        "coordinate_sample",
        "geom",
        "geometry",
    }
)


def _load_seed() -> dict[str, Any]:
    with SEED_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


_RAW_SEED: dict[str, Any] = _load_seed()

TERRITORIAL_SEED_ORIGIN: str = str(_RAW_SEED["seedOrigin"])
TERRITORIAL_SEED_VERSION: str = str(_RAW_SEED["seedVersion"])
TERRITORIAL_DATASET_VERSION: str = str(_RAW_SEED["datasetVersion"])
TERRITORIAL_GEOMETRY_STATUS: str = str(_RAW_SEED["geometryStatus"])
TERRITORIAL_SRID: str = str(_RAW_SEED["srid"])
ANGOLA_VIEWBOX: str = str(_RAW_SEED["viewBox"])
ANGOLA_VIEWBOX_WIDTH: float = float(_RAW_SEED["viewBoxDimensions"]["width"])
ANGOLA_VIEWBOX_HEIGHT: float = float(_RAW_SEED["viewBoxDimensions"]["height"])
ANGOLA_BBOX: dict[str, float] = {
    "minLat": float(_RAW_SEED["bbox"]["minLat"]),
    "maxLat": float(_RAW_SEED["bbox"]["maxLat"]),
    "minLon": float(_RAW_SEED["bbox"]["minLon"]),
    "maxLon": float(_RAW_SEED["bbox"]["maxLon"]),
}
OFFICIAL_PROVINCES_COUNT: int = int(_RAW_SEED["officialCounts"]["provinces"])
OFFICIAL_MUNICIPALITIES_COUNT: int = int(_RAW_SEED["officialCounts"]["municipalities"])
OFFICIAL_COMMUNES_COUNT: int = int(_RAW_SEED["officialCounts"]["communes"])
TERRITORIAL_KNOWN_LIMITATIONS: tuple[str, ...] = tuple(
    str(item) for item in _RAW_SEED["knownLimitations"]
)


@dataclass(frozen=True)
class GeoProvenance:
    origin: str
    source_id: str
    dataset_version: str
    srid: str
    diploma_ref: str | None = None
    checksum_sha256: str | None = None
    attribution: str | None = None
    fetched_at_utc: str | None = None
    is_synthetic: bool = False


@dataclass(frozen=True)
class GeoAuthzRef:
    tenant_id: str | None
    classification_rank: int
    compartment_id: str | None
    authorization_ref: str


@dataclass(frozen=True)
class Province:
    id: str
    code: str
    official_code: str | None
    name: str
    legacy_name: str
    capital: str
    region: str
    diploma_ref: str
    valid_from: str
    valid_to: str | None
    supersedes_id: str | None
    status: str
    provenance: GeoProvenance


@dataclass(frozen=True)
class Municipality:
    id: str
    province_id: str
    official_code: str | None
    name: str
    is_provincial_seat: bool
    diploma_ref: str
    valid_from: str
    valid_to: str | None
    supersedes_id: str | None
    status: str
    provenance: GeoProvenance


@dataclass(frozen=True)
class Commune:
    id: str
    municipality_id: str
    province_id: str
    official_code: str | None
    name: str
    diploma_ref: str
    valid_from: str
    valid_to: str | None
    supersedes_id: str | None
    status: str
    provenance: GeoProvenance


@dataclass(frozen=True)
class ProjectedProvince:
    province_id: str
    code: str
    name: str
    capital: str
    region: str
    is_capital_province: bool
    geometry_status: str
    dataset_version: str
    center: tuple[float, float]
    path_d: str


@dataclass(frozen=True, repr=False)
class GeoCoordinateSample:
    """Isolated `geo_ops` coordinate sample. Repr intentionally omits raw lat/lon."""

    latitude: float
    longitude: float
    srid: str
    accuracy_meters: float
    captured_at_utc: str
    source: str
    verification_state: str
    authorization_ref: str

    def __repr__(self) -> str:
        return (
            f"GeoCoordinateSample(srid={self.srid!r}, accuracy_meters={self.accuracy_meters!r}, "
            f"source={self.source!r}, verification_state={self.verification_state!r}, "
            f"coordinates=<REDACTED>)"
        )


@dataclass(frozen=True, repr=False)
class SpatialObservation:
    """Isolated `geo_ops` operational observation. Repr and audit summary redact coordinates."""

    observation_id: str
    province_id: str
    resolved_unit_code: str | None
    coordinate_sample: GeoCoordinateSample | None
    authz: GeoAuthzRef
    provenance: GeoProvenance
    is_synthetic: bool
    expires_at_utc: str | None = None

    def __repr__(self) -> str:
        has_coords = self.coordinate_sample is not None
        return (
            f"SpatialObservation(observation_id={self.observation_id!r}, "
            f"province_id={self.province_id!r}, has_coordinates={has_coords}, "
            f"is_synthetic={self.is_synthetic!r})"
        )

    def to_audit_summary(self) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "observation_id": self.observation_id,
            "province_id": self.province_id,
            "resolved_unit_code": self.resolved_unit_code,
            "capture_source": (
                self.coordinate_sample.source
                if self.coordinate_sample is not None
                else "ADMINISTRATIVE_ONLY"
            ),
            "verification_state": (
                self.coordinate_sample.verification_state
                if self.coordinate_sample is not None
                else "NONE"
            ),
            "accuracy_meters": (
                self.coordinate_sample.accuracy_meters
                if self.coordinate_sample is not None
                else None
            ),
            "dataset_version": self.provenance.dataset_version,
            "origin": self.provenance.origin,
            "tenant_id": self.authz.tenant_id,
            "classification_rank": self.authz.classification_rank,
            "compartment_id": self.authz.compartment_id,
            "authorization_ref": self.authz.authorization_ref,
            "is_synthetic": self.is_synthetic,
        }
        assert_no_coordinate_leak_in_audit(summary)
        return summary


def _make_seed_provenance(diploma_ref: str) -> GeoProvenance:
    return GeoProvenance(
        origin=TERRITORIAL_GEOMETRY_STATUS,
        source_id="angola-rdpa-seed-v1",
        dataset_version=TERRITORIAL_DATASET_VERSION,
        srid=TERRITORIAL_SRID,
        diploma_ref=diploma_ref,
        checksum_sha256=None,
        attribution=TERRITORIAL_SEED_ORIGIN,
        fetched_at_utc=None,
        is_synthetic=False,
    )


def _build_catalog() -> tuple[
    tuple[Province, ...],
    tuple[Municipality, ...],
    tuple[Commune, ...],
    tuple[ProjectedProvince, ...],
]:
    provs: list[Province] = []
    projected: list[ProjectedProvince] = []
    for p in _RAW_SEED["provinces"]:
        pid = str(p["id"])
        pcode = str(p["code"])
        if pid not in OFFICIAL_PROVINCE_ID_SET:
            raise ValueError(f"Seed inválido: province.id desconhecido '{pid}'.")
        if pcode not in OFFICIAL_PROVINCE_CODE_SET:
            raise ValueError(f"Seed inválido: province.code desconhecido '{pcode}'.")
        diploma_ref = str(p["diplomaRef"])
        provs.append(
            Province(
                id=pid,
                code=pcode,
                official_code=p["officialCode"],
                name=str(p["name"]),
                legacy_name=str(p["legacyName"]),
                capital=str(p["capital"]),
                region=str(p["region"]),
                diploma_ref=diploma_ref,
                valid_from=str(p["validFrom"]),
                valid_to=p["validTo"],
                supersedes_id=p["supersedesId"],
                status=str(p["status"]),
                provenance=_make_seed_provenance(diploma_ref),
            )
        )
        g = p["geometry"]
        cx, cy = float(g["center"][0]), float(g["center"][1])
        if not math.isfinite(cx) or not math.isfinite(cy):
            raise ValueError(f"Centróide inválido para província '{pid}'.")
        projected.append(
            ProjectedProvince(
                province_id=pid,
                code=pcode,
                name=str(p["name"]),
                capital=str(p["capital"]),
                region=str(p["region"]),
                is_capital_province=bool(g["isCapitalProvince"]),
                geometry_status=TERRITORIAL_GEOMETRY_STATUS,
                dataset_version=TERRITORIAL_DATASET_VERSION,
                center=(cx, cy),
                path_d=str(g["pathD"]),
            )
        )

    muns = [
        Municipality(
            id=str(m["id"]),
            province_id=str(m["provinceId"]),
            official_code=m["officialCode"],
            name=str(m["name"]),
            is_provincial_seat=bool(m["isProvincialSeat"]),
            diploma_ref=str(m["diplomaRef"]),
            valid_from=str(m["validFrom"]),
            valid_to=m["validTo"],
            supersedes_id=m["supersedesId"],
            status=str(m["status"]),
            provenance=_make_seed_provenance(str(m["diplomaRef"])),
        )
        for m in _RAW_SEED["municipalities"]
    ]
    coms = [
        Commune(
            id=str(c["id"]),
            municipality_id=str(c["municipalityId"]),
            province_id=str(c["provinceId"]),
            official_code=c["officialCode"],
            name=str(c["name"]),
            diploma_ref=str(c["diplomaRef"]),
            valid_from=str(c["validFrom"]),
            valid_to=c["validTo"],
            supersedes_id=c["supersedesId"],
            status=str(c["status"]),
            provenance=_make_seed_provenance(str(c["diplomaRef"])),
        )
        for c in _RAW_SEED["communes"]
    ]
    return tuple(provs), tuple(muns), tuple(coms), tuple(projected)


(
    OFFICIAL_PROVINCES_SEED,
    OFFICIAL_MUNICIPALITIES_SEED,
    OFFICIAL_COMMUNES_SEED,
    ANGOLA_PROJECTED_PROVINCES,
) = _build_catalog()

PROVINCE_BY_ID: dict[str, Province] = {p.id: p for p in OFFICIAL_PROVINCES_SEED}
PROVINCE_BY_CODE: dict[str, Province] = {p.code: p for p in OFFICIAL_PROVINCES_SEED}
PROVINCE_GEOMETRY_BY_ID: dict[str, ProjectedProvince] = {
    p.province_id: p for p in ANGOLA_PROJECTED_PROVINCES
}


def slugify_territorial_part(value: str) -> str:
    norm = unicodedata.normalize("NFD", value.lower())
    stripped = "".join(ch for ch in norm if unicodedata.category(ch) != "Mn")
    return re.sub(r"[^a-z0-9]+", "_", stripped).strip("_")


_NORMALIZED_LOOKUP: dict[str, str] = {}
for _p in OFFICIAL_PROVINCES_SEED:
    _NORMALIZED_LOOKUP[_p.id] = _p.id
    _NORMALIZED_LOOKUP[_p.code.lower()] = _p.id
    _NORMALIZED_LOOKUP[slugify_territorial_part(_p.name)] = _p.id
    _NORMALIZED_LOOKUP[slugify_territorial_part(_p.legacy_name)] = _p.id


def normalize_province_id(
    value: str | None,
    dynamic_provinces: Sequence[Province] | None = None,
) -> str | None:
    """Fail-closed normalizer. Returns None for unknown/invalid inputs (never 'luanda')."""
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    if not trimmed:
        return None
    lower = trimmed.lower()
    slug = slugify_territorial_part(trimmed)
    if not slug:
        return None

    if dynamic_provinces:
        for p in dynamic_provinces:
            if (
                p.id == trimmed
                or p.id.lower() == lower
                or p.code.lower() == lower
                or (p.official_code is not None and p.official_code.lower() == lower)
                or slugify_territorial_part(p.name) == slug
                or slugify_territorial_part(p.legacy_name) == slug
            ):
                return p.id
        return None

    return _NORMALIZED_LOOKUP.get(lower) or _NORMALIZED_LOOKUP.get(slug)


def assert_official_province_id(
    value: str | None,
    dynamic_provinces: Sequence[Province] | None = None,
) -> str:
    resolved = normalize_province_id(value, dynamic_provinces)
    if resolved is None:
        raise ValueError(f"Identificador de província inválido ou desconhecido: {value!r}.")
    return resolved


def validate_temporal_validity(valid_from: str, valid_to: str | None) -> list[str]:
    errors: list[str] = []
    if not _ISO_DATE_RE.match(valid_from):
        errors.append(f"validFrom inválido (esperado YYYY-MM-DD): {valid_from!r}.")
    if valid_to is not None:
        if not _ISO_DATE_RE.match(valid_to):
            errors.append(f"validTo inválido (esperado YYYY-MM-DD ou None): {valid_to!r}.")
        elif _ISO_DATE_RE.match(valid_from) and valid_to < valid_from:
            errors.append(f"validTo ({valid_to}) anterior a validFrom ({valid_from}).")
    return errors


def validate_coordinate_sample(sample: GeoCoordinateSample) -> list[str]:
    errors: list[str] = []
    if sample.srid != "EPSG:4326":
        errors.append(f"SRID não suportado em GeoCoordinateSample: {sample.srid!r}.")
    if (
        isinstance(sample.latitude, bool)
        or not math.isfinite(sample.latitude)
        or sample.latitude < -90.0
        or sample.latitude > 90.0
    ):
        errors.append("Latitude fora do intervalo WGS84 [-90, 90].")
    if (
        isinstance(sample.longitude, bool)
        or not math.isfinite(sample.longitude)
        or sample.longitude < -180.0
        or sample.longitude > 180.0
    ):
        errors.append("Longitude fora do intervalo WGS84 [-180, 180].")
    if (
        isinstance(sample.accuracy_meters, bool)
        or not math.isfinite(sample.accuracy_meters)
        or sample.accuracy_meters < 0.0
    ):
        errors.append("accuracy_meters deve ser finito e >= 0.")
    if not _ISO_DATETIME_RE.match(sample.captured_at_utc):
        errors.append("captured_at_utc deve ser timestamp ISO-8601 com fuso horário.")
    if not isinstance(sample.authorization_ref, str) or not sample.authorization_ref.strip():
        errors.append("authorization_ref obrigatório para observação com coordenadas.")
    return errors


def validate_spatial_observation(obs: SpatialObservation) -> list[str]:
    errors: list[str] = []
    if not isinstance(obs.observation_id, str) or not obs.observation_id.strip():
        errors.append("observation_id obrigatório.")
    if obs.province_id not in OFFICIAL_PROVINCE_ID_SET:
        errors.append(f"province_id inválido: {obs.province_id!r}.")
    if not isinstance(obs.authz.authorization_ref, str) or not obs.authz.authorization_ref.strip():
        errors.append("authz.authorization_ref obrigatório.")
    if isinstance(obs.authz.classification_rank, bool) or obs.authz.classification_rank < 0:
        errors.append("authz.classification_rank deve ser inteiro >= 0.")
    if obs.expires_at_utc is not None and not _ISO_DATETIME_RE.match(obs.expires_at_utc):
        errors.append("expires_at_utc deve ser timestamp ISO-8601 com fuso horário ou None.")
    if obs.coordinate_sample is not None:
        errors.extend(validate_coordinate_sample(obs.coordinate_sample))
        if obs.coordinate_sample.source == "SYNTHETIC_DEMO" and not obs.is_synthetic:
            errors.append("Amostra SYNTHETIC_DEMO exige observation.is_synthetic=True.")
    if obs.provenance.is_synthetic != obs.is_synthetic:
        errors.append("Inconsistência: provenance.is_synthetic difere de observation.is_synthetic.")
    return errors


def assert_no_coordinate_leak_in_audit(payload: Any) -> None:
    visited: set[int] = set()

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, (Mapping, list, tuple)):
            obj_id = id(node)
            if obj_id in visited:
                raise ValueError(f"Ciclo detectado em payload de auditoria ({path}).")
            visited.add(obj_id)
        if isinstance(node, Mapping):
            for key, value in node.items():
                if isinstance(key, str) and key.strip().lower() in _FORBIDDEN_AUDIT_COORDINATE_KEYS:
                    raise ValueError(
                        f"Chave geográfica sensível proibida em auditoria/log: '{path}.{key}'."
                    )
                _walk(value, f"{path}.{key}")
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(payload, "audit")


def strict_parse_svg_absolute_polygon_path(path_d: str) -> list[tuple[float, float]]:
    """Strictly parse a single closed SVG polygon path using ONLY absolute M, L, and Z commands."""
    if not isinstance(path_d, str) or not path_d.strip():
        raise ValueError("SVG path vazio ou inválido.")
    sanitized = path_d.replace(",", " ").strip()
    if _SVG_UNSUPPORTED_CHAR_RE.search(sanitized):
        raise ValueError(f"SVG path contém caracteres não suportados: {path_d[:48]!r}.")
    tokens = _SVG_TOKEN_RE.findall(sanitized)
    if not tokens:
        raise ValueError("SVG path sem tokens válidos.")

    points: list[tuple[float, float]] = []
    idx = 0
    started = False
    closed = False

    def _read_num(cmd: str) -> float:
        nonlocal idx
        if idx >= len(tokens):
            raise ValueError(f"Número em falta após comando SVG {cmd!r}.")
        tok = tokens[idx]
        idx += 1
        if not _SVG_NUMERIC_RE.match(tok):
            raise ValueError(f"Número inválido após comando SVG {cmd!r}: {tok!r}.")
        val = float(tok)
        if not math.isfinite(val):
            raise ValueError(f"Coordenada SVG não finita após comando {cmd!r}: {tok!r}.")
        return val

    while idx < len(tokens):
        cmd = tokens[idx]
        idx += 1
        if closed:
            raise ValueError(f"Comando SVG inesperado após fechamento 'Z': {cmd!r}.")
        if cmd == "M":
            if started:
                raise ValueError("Múltiplos subpaths SVG (segundo comando M) não suportados.")
            started = True
            points.append((_read_num("M"), _read_num("M")))
            if idx < len(tokens) and _SVG_NUMERIC_RE.match(tokens[idx]):
                raise ValueError(
                    "Coordenadas implícitas após 'M' não suportadas; utilize 'L' explícito."
                )
        elif cmd == "L":
            if not started:
                raise ValueError("Comando SVG 'L' recebido antes de 'M'.")
            points.append((_read_num("L"), _read_num("L")))
            if idx < len(tokens) and _SVG_NUMERIC_RE.match(tokens[idx]):
                raise ValueError(
                    "Coordenadas implícitas após 'L' não suportadas; utilize 'L' explícito."
                )
        elif cmd == "Z":
            if not started:
                raise ValueError("Comando SVG 'Z' recebido antes de 'M'.")
            closed = True
        else:
            raise ValueError(
                f"Comando SVG não suportado: {cmd!r}. Apenas comandos absolutos M, L e Z são permitidos."
            )

    if not closed:
        raise ValueError("SVG path não fechado (comando final 'Z' obrigatório).")
    if len(points) < 3:
        raise ValueError(f"Polígono SVG inválido: esperado >= 3 vértices, encontrado {len(points)}.")
    return points


def is_point_in_polygon(
    x: float,
    y: float,
    polygon: Sequence[tuple[float, float]],
) -> bool:
    """Visual-only ray-casting helper. NEVER used for authoritative jurisdictional assignment."""
    if not math.isfinite(x) or not math.isfinite(y) or len(polygon) < 3:
        return False
    inside = False
    j = len(polygon) - 1
    for i in range(len(polygon)):
        xi, yi = polygon[i]
        xj, yj = polygon[j]
        denom = (yj - yi) or 1e-12
        if (yi > y) != (yj > y) and x < ((xj - xi) * (y - yi)) / denom + xi:
            inside = not inside
        j = i
    return inside


def is_within_angola_bbox_coarse(
    latitude: float,
    longitude: float,
    tolerance_deg: float = 0.5,
) -> bool:
    """Coarse bounding-box pre-filter only (not jurisdictional containment)."""
    if (
        isinstance(latitude, bool)
        or isinstance(longitude, bool)
        or not math.isfinite(latitude)
        or not math.isfinite(longitude)
        or not math.isfinite(tolerance_deg)
        or tolerance_deg < 0.0
    ):
        return False
    return (
        ANGOLA_BBOX["minLat"] - tolerance_deg <= latitude <= ANGOLA_BBOX["maxLat"] + tolerance_deg
        and ANGOLA_BBOX["minLon"] - tolerance_deg <= longitude <= ANGOLA_BBOX["maxLon"] + tolerance_deg
    )


def validate_official_catalog_seed(
    provinces: Sequence[Province] = OFFICIAL_PROVINCES_SEED,
    municipalities: Sequence[Municipality] = OFFICIAL_MUNICIPALITIES_SEED,
    communes: Sequence[Commune] = OFFICIAL_COMMUNES_SEED,
    *,
    enforce_official_totals: bool = True,
) -> dict[str, Any]:
    errors: list[str] = []
    if len(provinces) != OFFICIAL_PROVINCES_COUNT:
        errors.append(
            f"Número de províncias inválido: esperado {OFFICIAL_PROVINCES_COUNT}, encontrado {len(provinces)}."
        )
    if enforce_official_totals and len(municipalities) != OFFICIAL_MUNICIPALITIES_COUNT:
        errors.append(
            f"Número de municípios inválido: esperado {OFFICIAL_MUNICIPALITIES_COUNT}, encontrado {len(municipalities)}."
        )
    if enforce_official_totals and len(communes) != OFFICIAL_COMMUNES_COUNT:
        errors.append(
            f"Número de comunas inválido: esperado {OFFICIAL_COMMUNES_COUNT}, encontrado {len(communes)}."
        )

    prov_ids: set[str] = set()
    prov_codes: set[str] = set()
    for p in provinces:
        if p.id in prov_ids:
            errors.append(f"Província duplicada: {p.id}.")
        if p.code in prov_codes:
            errors.append(f"Código de província duplicado: {p.code}.")
        prov_ids.add(p.id)
        prov_codes.add(p.code)
        for err in validate_temporal_validity(p.valid_from, p.valid_to):
            errors.append(f"Província {p.id}: {err}")

    for req_id in OFFICIAL_PROVINCE_IDS:
        if req_id not in prov_ids:
            errors.append(f"Província oficial ausente: {req_id}.")

    mun_by_id: dict[str, Municipality] = {}
    mun_keys: set[str] = set()
    seat_counts: dict[str, int] = {}

    for mun in municipalities:
        if mun.province_id not in prov_ids:
            errors.append(f"Município {mun.id} com província inválida: {mun.province_id}.")
        expected_id = f"{mun.province_id}__{slugify_territorial_part(mun.name)}"
        if mun.id != expected_id:
            errors.append(f"ID não determinístico no município {mun.name}: {mun.id} != {expected_id}.")
        if mun.id in mun_by_id:
            errors.append(f"ID de município duplicado: {mun.id}.")
        norm_key = f"{mun.province_id}::{slugify_territorial_part(mun.name)}"
        if norm_key in mun_keys:
            errors.append(f"Município duplicado na província {mun.province_id}: {mun.name}.")
        mun_keys.add(norm_key)
        mun_by_id[mun.id] = mun
        if mun.is_provincial_seat:
            seat_counts[mun.province_id] = seat_counts.get(mun.province_id, 0) + 1
        for err in validate_temporal_validity(mun.valid_from, mun.valid_to):
            errors.append(f"Município {mun.id}: {err}")

    for pid in OFFICIAL_PROVINCE_IDS:
        seats = seat_counts.get(pid, 0)
        if seats != 1:
            errors.append(f"Província {pid} deve ter exactamente 1 sede registada (encontrado: {seats}).")

    com_ids: set[str] = set()
    com_keys: set[str] = set()
    for com in communes:
        if com.province_id not in prov_ids:
            errors.append(f"Comuna {com.id} com província inválida: {com.province_id}.")
        parent = mun_by_id.get(com.municipality_id)
        if parent is None:
            errors.append(f"Comuna {com.id} sem município pai válido: {com.municipality_id}.")
        elif parent.province_id != com.province_id:
            errors.append(
                f"Comuna {com.id} tem province_id ({com.province_id}) diferente do município ({parent.province_id})."
            )
        expected_id = f"{com.municipality_id}__{slugify_territorial_part(com.name)}"
        if com.id != expected_id:
            errors.append(f"ID não determinístico na comuna {com.name}: {com.id} != {expected_id}.")
        if com.id in com_ids:
            errors.append(f"ID de comuna duplicado: {com.id}.")
        norm_key = f"{com.municipality_id}::{slugify_territorial_part(com.name)}"
        if norm_key in com_keys:
            errors.append(f"Comuna duplicada no município {com.municipality_id}: {com.name}.")
        com_ids.add(com.id)
        com_keys.add(norm_key)
        for err in validate_temporal_validity(com.valid_from, com.valid_to):
            errors.append(f"Comuna {com.id}: {err}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "stats": {
            "provinces": len(provinces),
            "municipalities": len(municipalities),
            "communes": len(communes),
        },
    }


def _pull_point_inside_polygon(
    candidate_x: float,
    candidate_y: float,
    center_x: float,
    center_y: float,
    polygon: Sequence[tuple[float, float]],
) -> tuple[float, float]:
    for factor in (1.0, 0.75, 0.5, 0.25, 0.0):
        px = round(center_x + (candidate_x - center_x) * factor, 1)
        py = round(center_y + (candidate_y - center_y) * factor, 1)
        if factor == 0.0 or is_point_in_polygon(px, py, polygon):
            return (px, py)
    return (round(center_x, 1), round(center_y, 1))


def _clamp_svg(x: float, y: float, margin: float = 4.0) -> tuple[float, float]:
    return (
        round(max(margin, min(ANGOLA_VIEWBOX_WIDTH - margin, x)), 1),
        round(max(margin, min(ANGOLA_VIEWBOX_HEIGHT - margin, y)), 1),
    )


def get_deterministic_province_marker_slots(
    province_id: str,
    count: int,
    *,
    max_individual_markers: int = 6,
) -> list[dict[str, Any]]:
    """Deterministic, non-overlapping visual marker slots bounded inside the province SVG polygon."""
    if isinstance(count, bool) or count < 0:
        raise ValueError("count deve ser inteiro >= 0.")
    if count == 0:
        return []
    projected = PROVINCE_GEOMETRY_BY_ID.get(province_id)
    if projected is None:
        raise ValueError(f"Província desconhecida para agregação visual: {province_id!r}.")
    polygon = strict_parse_svg_absolute_polygon_path(projected.path_d)
    xs = [pt[0] for pt in polygon]
    ys = [pt[1] for pt in polygon]
    raw_w = max(12.0, max(xs) - min(xs))
    raw_h = max(12.0, max(ys) - min(ys))
    cx, cy = projected.center
    max_ind = max(1, max_individual_markers)

    if count == 1:
        x, y = _clamp_svg(cx, cy)
        return [{"x": x, "y": y, "weight": 1, "is_cluster": False}]

    spread_x = min(max(raw_w * 0.2, 5.0), 22.0)
    spread_y = min(max(raw_h * 0.18, 5.0), 18.0)
    base_offsets = (
        (0.0, -spread_y * 0.35),
        (-spread_x * 0.75, spread_y * 0.45),
        (spread_x * 0.75, spread_y * 0.45),
        (0.0, spread_y * 0.85),
        (-spread_x * 0.8, -spread_y * 0.6),
        (spread_x * 0.8, -spread_y * 0.6),
    )

    def _make_slot(idx: int, weight: int, is_cluster: bool) -> dict[str, Any]:
        dx, dy = base_offsets[idx % len(base_offsets)]
        in_x, in_y = _pull_point_inside_polygon(cx + dx, cy + dy, cx, cy, polygon)
        x, y = _clamp_svg(in_x, in_y)
        return {"x": x, "y": y, "weight": weight, "is_cluster": is_cluster}

    if count <= max_ind and count <= len(base_offsets):
        return [_make_slot(i, 1, False) for i in range(count)]

    individual_count = min(max_ind - 1, len(base_offsets) - 1)
    cluster_weight = count - individual_count
    slots = [_make_slot(i, 1, False) for i in range(individual_count)]
    slots.append(_make_slot(individual_count, cluster_weight, True))
    return slots
