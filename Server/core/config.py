from functools import lru_cache
from typing import ClassVar
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, SettingsError
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError


class Settings(BaseSettings):
    model_config: ClassVar[SettingsConfigDict] = SettingsConfigDict(
        env_prefix="SERVER_",
        frozen=True,
        hide_input_in_errors=True,
    )

    database_url: SecretStr
    public_signup_enabled: bool = False
    browser_origin: str | None = None
    browser_session_seconds: int = Field(default=7 * 24 * 60 * 60, ge=1, le=30 * 24 * 60 * 60)

    @field_validator("database_url")
    @classmethod
    def validate_database_url(cls, value: SecretStr) -> SecretStr:
        try:
            url = make_url(value.get_secret_value())
        except (ArgumentError, ValueError):
            raise ValueError("Invalid database URL") from None
        if url.drivername != "postgresql+psycopg":
            raise ValueError("Expected a postgresql+psycopg URL")
        return value

    @field_validator("browser_origin")
    @classmethod
    def validate_browser_origin(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        parsed = urlsplit(value)
        if (
            parsed.hostname is None or parsed.username is not None or parsed.password is not None
            or value != f"{parsed.scheme}://{parsed.netloc}" or parsed.port == 0
            or (parsed.scheme != "https" and not (
                parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            ))
        ):
            raise ValueError("Use an HTTPS browser origin or HTTP loopback origin")
        return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    try:
        # BaseSettings supplies required fields from the environment.
        return Settings()  # pyright: ignore[reportCallIssue]
    except (SettingsError, ValidationError):
        pass

    # Raise outside the handler so the original inputs cannot enter a traceback.
    raise ValueError("Invalid SERVER_DATABASE_URL, SERVER_PUBLIC_SIGNUP_ENABLED, or SERVER_BROWSER_ORIGIN")
