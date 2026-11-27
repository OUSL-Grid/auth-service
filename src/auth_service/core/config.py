from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT = Path(__file__).resolve().parent.parent.parent.parent
CONFIG_PATH = ROOT / "config" / "config.yaml"


# --------------------------------------------------
# Environment secrets (.env)
# --------------------------------------------------

class Secrets(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["local", "staging", "prod"]
    log_level: str = "INFO"

    async_db_url: str | None = None
    sync_db_url: str | None = None




# --------------------------------------------------
# Application configuration (config.yaml)
# --------------------------------------------------

class AppConfig(BaseModel):
    name: str
    version: float


class MagicLinkConfig(BaseModel):
    token_expiry_minutes: int
    rate_limit_max_per_window: int
    rate_limit_window_minutes: int


class AuthConfig(BaseModel):
    allowed_domains: list[str]
    allow_edu_wildcard: bool
    magic_link: MagicLinkConfig


class JWTConfig(BaseModel):
    private_key_path: str
    public_key_path: str
    access_token_expiry_minutes: int
    refresh_token_expiry_days: int
    issuer: str


class GoogleSettings(BaseModel):
    client_id: str
    redirect_uri: str
    hosted_domain_hint: str | None = None
    cookie_secure: bool = False


class Settings(BaseModel):
    secrets: Secrets
    app: AppConfig
    auth: AuthConfig
    jwts: JWTConfig
    google_settings: GoogleSettings


# --------------------------------------------------
# YAML loader
# --------------------------------------------------

def _yaml(path: Path) -> dict:
    resolved_path = path if path.is_absolute() else ROOT / path

    try:
        with resolved_path.open("r", encoding="utf-8") as file:
            data = yaml.safe_load(file)

    except FileNotFoundError:
        raise FileNotFoundError(
            f"Config file not found: {resolved_path}"
        )

    if not isinstance(data, dict):
        raise ValueError(
            f"Invalid YAML configuration in {resolved_path}: "
            "expected a YAML mapping."
        )

    return data


# --------------------------------------------------
# Settings loader
# --------------------------------------------------

@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Load application configuration from config.yaml
    and environment secrets from .env.

    Settings are cached after the first load.
    """

    yaml_config = _yaml(CONFIG_PATH)

    app = AppConfig(
        name=yaml_config["name"],
        version=yaml_config["version"],
    )

    auth = AuthConfig(**yaml_config["auth"])

    jwts = JWTConfig(**yaml_config["jwts"])

    google_settings = GoogleSettings(
        **yaml_config["google_settings"]
    )

    secrets = Secrets()

    return Settings(
        secrets=secrets,
        app=app,
        auth=auth,
        jwts=jwts,
        google_settings=google_settings,
    )