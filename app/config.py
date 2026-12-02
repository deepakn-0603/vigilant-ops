"""Application settings loaded from environment variables or the project .env."""

import secrets

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    environment: str = "development"
    allow_unsigned_webhooks: bool = False
    slack_webhook_url: SecretStr | None = None
    github_webhook_secret: SecretStr | None = None
    github_token: SecretStr | None = None
    default_github_repo: str | None = None
    github_client_id: str | None = None
    github_client_secret: SecretStr | None = None
    mcp_auth_token: SecretStr | None = None
    session_secret: SecretStr = Field(
        default_factory=lambda: SecretStr(secrets.token_urlsafe(32))
    )

    @field_validator(
        "slack_webhook_url",
        "github_webhook_secret",
        "github_token",
        "default_github_repo",
        "github_client_id",
        "github_client_secret",
        "mcp_auth_token",
        mode="before",
    )
    @classmethod
    def empty_secrets_are_unset(
        cls,
        value: str | SecretStr | None,
    ) -> str | SecretStr | None:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("session_secret", mode="before")
    @classmethod
    def empty_session_secret_uses_random_key(
        cls,
        value: str | SecretStr | None,
    ) -> str | SecretStr:
        if isinstance(value, str) and value.strip():
            return value
        if isinstance(value, SecretStr) and value.get_secret_value():
            return value
        return SecretStr(secrets.token_urlsafe(32))


settings = Settings()
