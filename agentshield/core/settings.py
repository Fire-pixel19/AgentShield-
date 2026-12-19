"""Application settings loaded from environment variables."""

from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings with safe non-secret defaults."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = Field(default="development")
    log_level: str = Field(default="INFO")
    api_host: str = Field(default="127.0.0.1")
    api_port: int = Field(default=8000, ge=1, le=65535)

    policy_file_path: str = Field(default="policies/default.yaml")

    database_url: str | None = Field(default=None)
    vault_database_url: str | None = Field(default=None)
    approval_database_url: str | None = Field(default=None)
    approval_public_key_b64: str | None = Field(default=None)
    approval_private_key_b64: str | None = Field(default=None)
    jwt_secret: str | None = Field(default=None)
    vault_master_key: str | None = Field(default=None)
    knowledge_mcp_url: str = Field(default="http://localhost:8001/mcp")
    tasks_mcp_url: str = Field(default="http://localhost:8004/mcp")
    research_mcp_url: str = Field(default="http://localhost:8005/mcp")
    approval_service_url: str = Field(default="http://localhost:8006")
    http_sink_url: str = Field(default="http://localhost:8002")
    mail_sink_url: str = Field(default="http://localhost:8003")

    model_provider: str = Field(default="fake")
    gemini_api_key: str | None = Field(default=None)
    gemini_model_id: str = Field(default="gemini-3.8-flash")
    ollama_base_url: str = Field(default="http://localhost:11434")
