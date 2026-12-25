from __future__ import annotations

from functools import lru_cache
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

    @field_validator("api_contract_version")
    @classmethod
    def validate_contract_version(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned != CONTRACT_VERSION:
            raise ValueError(
                f"API_CONTRACT_VERSION '{cleaned}' diverge do contrato core.v1.json ('{CONTRACT_VERSION}')."
            )
        return cleaned

    def parsed_origins(self) -> list[str]:
        return [o.strip() for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
