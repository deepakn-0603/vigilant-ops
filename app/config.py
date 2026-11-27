"""Application settings loaded from environment variables or the project .env."""

from pydantic import SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    slack_webhook_url: SecretStr | None = None
    github_webhook_secret: SecretStr | None = None
    github_token: SecretStr | None = None
    default_github_repo: str | None = None

    @field_validator(
        "slack_webhook_url",
        "github_webhook_secret",
        "github_token",
        "default_github_repo",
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


settings = Settings()
