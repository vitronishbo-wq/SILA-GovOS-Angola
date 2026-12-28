from __future__ import annotations

from functools import lru_cache
from urllib.parse import urlparse
from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .domain import CONTRACT_VERSION
from .geo.config import (
    GeoConfigInput,
    GeoRuntimeState,
    evaluate_geo_capabilities,
    validate_geo_config,
)


def _parse_strict_geo_bool(value: object, env_name: str) -> bool:
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("", "false"):
            return False
        if norm == "true":
            return True
    raise ValueError(f"{env_name} inválido: permitidos 'true', 'false' ou ausente.")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "development"
    api_contract_version: str = CONTRACT_VERSION
    database_url: str = ""
    allowed_origins: str = ""
    session_ttl_seconds: int = 8 * 60 * 60
    session_cookie_name: str = "sinse_session"
    rate_limit_max_attempts: int = 5
    rate_limit_window_seconds: int = 15 * 60

    sinse_admin_identifier: str = ""
    sinse_admin_password: str = ""
    sinse_enable_bootstrap: bool = False
    sinse_bootstrap_token: str = ""
    sinse_allow_memory_repo: bool = False
    dossiers_storage_enabled: bool = False
    allow_synthetic_http_writes: bool = False

    # --- Geospatial layer flags (G2 — fail-closed, single runtime config source) ---
    geo_enabled: bool = False
    geo_catalog_enabled: bool = False
    geo_visual_projection_enabled: bool = False
    geo_jurisdiction_enabled: bool = False
    geo_external_tiles_enabled: bool = False
    geo_gps_capture_enabled: bool = False
    geo_source_status: str = "PROVISIONAL_DERIVED"
    geo_dataset_version: str = ""
    geo_dataset_checksum_sha256: str = ""
    geo_tiles_provider_id: str = ""
    geo_tiles_license_ref: str = ""
    geo_gps_max_accuracy_meters: float = 0.0

    @field_validator("api_contract_version")
    @classmethod
    def validate_contract_version(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned != CONTRACT_VERSION:
            raise ValueError(
                f"API_CONTRACT_VERSION '{cleaned}' diverge do contrato core.v1.json ('{CONTRACT_VERSION}')."
            )
        return cleaned

    @field_validator("dossiers_storage_enabled", mode="before")
    @classmethod
    def validate_dossiers_storage_enabled(cls, value: object) -> bool:
        if value is None:
            return False
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            norm = value.strip().lower()
            if norm in ("", "false"):
                return False
            if norm == "true":
                return True
        raise ValueError(
            "DOSSIERS_STORAGE_ENABLED inválido: permitidos 'true', 'false' ou ausente."
        )

    @field_validator("allow_synthetic_http_writes", mode="before")
    @classmethod
    def validate_allow_synthetic_http_writes(cls, value: object) -> bool:
        if value is None:
            return False
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            norm = value.strip().lower()
            if norm in ("", "false"):
                return False
            if norm == "true":
                return True
        raise ValueError(
            "ALLOW_SYNTHETIC_HTTP_WRITES inválido: permitidos 'true', 'false' ou ausente."
        )

    @field_validator("geo_enabled", mode="before")
    @classmethod
    def validate_geo_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_ENABLED")

    @field_validator("geo_catalog_enabled", mode="before")
    @classmethod
    def validate_geo_catalog_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_CATALOG_ENABLED")

    @field_validator("geo_visual_projection_enabled", mode="before")
    @classmethod
    def validate_geo_visual_projection_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_VISUAL_PROJECTION_ENABLED")

    @field_validator("geo_jurisdiction_enabled", mode="before")
    @classmethod
    def validate_geo_jurisdiction_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_JURISDICTION_ENABLED")

    @field_validator("geo_external_tiles_enabled", mode="before")
    @classmethod
    def validate_geo_external_tiles_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_EXTERNAL_TILES_ENABLED")

    @field_validator("geo_gps_capture_enabled", mode="before")
    @classmethod
    def validate_geo_gps_capture_enabled(cls, value: object) -> bool:
        return _parse_strict_geo_bool(value, "GEO_GPS_CAPTURE_ENABLED")

    @field_validator("geo_gps_max_accuracy_meters", mode="before")
    @classmethod
    def validate_geo_gps_max_accuracy_meters(cls, value: object) -> float:
        if value is None or (isinstance(value, str) and value.strip() == ""):
            return 0.0
        if isinstance(value, bool):
            raise ValueError("GEO_GPS_MAX_ACCURACY_METERS não aceita booleano.")
        try:
            return float(value)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError("GEO_GPS_MAX_ACCURACY_METERS inválido.") from exc

    def to_geo_config_input(self) -> GeoConfigInput:
        return GeoConfigInput(
            geo_enabled=self.geo_enabled,
            geo_catalog_enabled=self.geo_catalog_enabled,
            geo_visual_projection_enabled=self.geo_visual_projection_enabled,
            geo_jurisdiction_enabled=self.geo_jurisdiction_enabled,
            geo_external_tiles_enabled=self.geo_external_tiles_enabled,
            geo_gps_capture_enabled=self.geo_gps_capture_enabled,
            geo_source_status=self.geo_source_status,
            geo_dataset_version=self.geo_dataset_version,
            geo_dataset_checksum_sha256=self.geo_dataset_checksum_sha256,
            geo_tiles_provider_id=self.geo_tiles_provider_id,
            geo_tiles_license_ref=self.geo_tiles_license_ref,
            geo_gps_max_accuracy_meters=self.geo_gps_max_accuracy_meters,
        )

    def geo_runtime_state(self) -> GeoRuntimeState:
        return evaluate_geo_capabilities(self.to_geo_config_input())

    @model_validator(mode="after")
    def validate_geo_settings(self) -> Settings:
        errors = validate_geo_config(self.to_geo_config_input())
        if errors:
            raise ValueError(f"Configuração geoespacial inválida: {' | '.join(errors)}")
        return self

    def parsed_origins(self) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for raw_part in self.allowed_origins.split(","):
            cleaned = raw_part.strip().rstrip("/")
            if not cleaned or cleaned == "*":
                continue
            parsed = urlparse(cleaned)
            scheme = parsed.scheme.lower()
            netloc = parsed.netloc.lower()
            if scheme not in {"http", "https"} or not netloc or parsed.username or parsed.password:
                continue
            canonical = f"{scheme}://{netloc}"
            if canonical not in seen:
                seen.add(canonical)
                result.append(canonical)
        return result


@lru_cache
def get_settings() -> Settings:
    return Settings()
