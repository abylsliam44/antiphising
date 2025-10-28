from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, AliasChoices
from typing import List


class Settings(BaseSettings):
    """Application settings loaded from environment variables.

    Uses pydantic-settings to manage configuration with type hints.
    Unknown env vars are ignored to allow flexible .env files.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "Anti-Phishing API"

    # Support both APP_HOST/API_HOST and APP_PORT/API_PORT
    app_host: str = Field(default="0.0.0.0", validation_alias=AliasChoices("APP_HOST", "API_HOST"))
    app_port: int = Field(default=8005, validation_alias=AliasChoices("APP_PORT", "API_PORT"))

    cors_allowed_origins: List[str] = [
        "http://localhost:3000",
        "http://localhost:3001", 
        "http://localhost:3002",
        "http://localhost:3005",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:3001",
        "http://127.0.0.1:3002", 
        "http://127.0.0.1:3005",
        "http://frontend:3000",  # Docker internal
        "http://frontend:3005",  # Docker internal
    ]

    database_url: str = Field(
        default="postgresql+psycopg://postgres:postgres@localhost:5545/phishing",
        validation_alias=AliasChoices("DATABASE_URL",),
    )
    redis_url: str = Field(default="redis://localhost:6385/0", validation_alias=AliasChoices("REDIS_URL",))

    # Support SECRET_KEY and JWT_SECRET
    jwt_secret: str = Field(default="changeme-super-secret", validation_alias=AliasChoices("JWT_SECRET", "SECRET_KEY"))
    jwt_algorithm: str = Field(default="HS256", validation_alias=AliasChoices("JWT_ALGORITHM",))
    jwt_expires_minutes: int = Field(default=60, validation_alias=AliasChoices("JWT_EXPIRES_MINUTES",))

    # Safe Browsing API key
    safe_browsing_key: str | None = Field(default=None, validation_alias=AliasChoices("SAFE_BROWSING_KEY",))

    openai_api_key: str | None = Field(default=None, validation_alias=AliasChoices("OPENAI_API_KEY", "API_KEY"))
    openai_model: str = Field(default="gpt-4o-mini", validation_alias=AliasChoices("OPENAI_MODEL",))

    # Map S3_* names to MinIO settings if provided
    minio_endpoint: str = Field(
        default="localhost:9100",
        validation_alias=AliasChoices("MINIO_ENDPOINT", "S3_ENDPOINT_URL"),
    )
    minio_access_key: str = Field(
        default="minioadmin",
        validation_alias=AliasChoices("MINIO_ACCESS_KEY", "S3_ACCESS_KEY"),
    )
    minio_secret_key: str = Field(
        default="minioadmin",
        validation_alias=AliasChoices("MINIO_SECRET_KEY", "S3_SECRET_KEY"),
    )
    minio_bucket: str = Field(
        default="screenshots",
        validation_alias=AliasChoices("MINIO_BUCKET", "S3_BUCKET"),
    )
    minio_secure: bool = Field(default=False, validation_alias=AliasChoices("MINIO_SECURE",))


settings = Settings()
