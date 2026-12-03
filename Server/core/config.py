from functools import lru_cache
from typing import ClassVar

from pydantic import SecretStr, ValidationError, field_validator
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


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    try:
        # BaseSettings supplies required fields from the environment.
        return Settings()  # pyright: ignore[reportCallIssue]
    except (SettingsError, ValidationError):
        pass

    # Raise outside the handler so the original inputs cannot enter a traceback.
    raise ValueError("Invalid SERVER_DATABASE_URL or SERVER_PUBLIC_SIGNUP_ENABLED")
