from __future__ import annotations

from functools import lru_cache
from urllib.parse import urlparse
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from .domain import CONTRACT_VERSION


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
