"""Environment-based configuration.

Settings are validated once at startup. Invalid configuration stops the process with an
error that names the offending variables but never echoes their values, because
pydantic's default error text includes the raw input (which may be a secret).
"""

from __future__ import annotations

from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import (
    AliasChoices,
    Field,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_PLACEHOLDER_MARKERS = ("change-me", "changeme", "replace-me", "example", "secret-key")


def _check_service_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("must be an http(s)://host[:port] URL")
    if parts.username or parts.password:
        raise ValueError("must not contain credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ValueError("must not include a path, query or fragment")
    return value.rstrip("/")


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ConfigError(RuntimeError):
    """Raised when configuration is invalid. Message never contains input values."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="AGENTGUARD_",
        populate_by_name=True,
        env_file=None,
        extra="ignore",
        frozen=True,
    )

    app_env: AppEnv = AppEnv.DEVELOPMENT
    database_url: SecretStr
    secret_key: SecretStr = Field(min_length=32)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    session_cookie_secure: bool = True
    db_connect_timeout_seconds: int = Field(default=3, ge=1, le=30)

    # Sessions (cookie sessions + HMAC CSRF, as in APIShield ADR-002)
    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_hours: int = Field(default=8, ge=1, le=72)
    # Browser origins allowed to make state-changing requests (checked against Origin header).
    allowed_origins: Annotated[list[str], NoDecode] = [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    login_attempts_per_minute: int = Field(default=5, ge=1, le=100)

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _valid_origins(cls, value: list[str]) -> list[str]:
        for origin in value:
            if origin == "*" or not origin.startswith(("http://", "https://")):
                raise ValueError("each origin must be an explicit http(s)://host[:port]")
            if origin.endswith("/") or origin.count("/") > 2:
                raise ValueError("origins must not include a path or trailing slash")
        return value

    # Agent credentials (ADR-002)
    credential_default_days: int = Field(default=90, ge=1, le=365)
    credential_max_days: int = Field(default=365, ge=1, le=730)
    max_active_credentials_per_agent: int = Field(default=5, ge=1, le=20)
    # Failed gateway authentications per client IP per minute before 429.
    gateway_auth_failures_per_minute: int = Field(default=20, ge=1, le=1_000)

    @model_validator(mode="after")
    def _credential_days(self) -> Settings:
        if self.credential_default_days > self.credential_max_days:
            raise ValueError("credential_default_days must not exceed credential_max_days")
        return self

    # Tool services (M4). Base URL comes only from here, never from tool metadata. Each tool
    # has its own token; agents never see them. Read from the same TOOL_TOKEN_* variables
    # the tool-services container uses.
    tool_services_url: str = "http://tool-services:8000"
    tool_token_customer_lookup: SecretStr = Field(
        min_length=32,
        validation_alias=AliasChoices(
            "AGENTGUARD_TOOL_TOKEN_CUSTOMER_LOOKUP", "TOOL_TOKEN_CUSTOMER_LOOKUP"
        ),
    )
    tool_token_document_search: SecretStr = Field(
        min_length=32,
        validation_alias=AliasChoices(
            "AGENTGUARD_TOOL_TOKEN_DOCUMENT_SEARCH", "TOOL_TOKEN_DOCUMENT_SEARCH"
        ),
    )
    tool_token_email_send: SecretStr = Field(
        min_length=32,
        validation_alias=AliasChoices("AGENTGUARD_TOOL_TOKEN_EMAIL_SEND", "TOOL_TOKEN_EMAIL_SEND"),
    )
    tool_token_ticket_create: SecretStr = Field(
        min_length=32,
        validation_alias=AliasChoices(
            "AGENTGUARD_TOOL_TOKEN_TICKET_CREATE", "TOOL_TOKEN_TICKET_CREATE"
        ),
    )
    tool_max_response_bytes: int = Field(default=256 * 1024, ge=1_024, le=4 * 1024 * 1024)
    gateway_max_body_bytes: int = Field(default=64 * 1024, ge=1_024, le=1024 * 1024)

    def tool_token(self, adapter: str) -> str:
        token: SecretStr = getattr(self, f"tool_token_{adapter}")
        return token.get_secret_value()

    @field_validator("tool_services_url")
    @classmethod
    def _plain_tools_url(cls, value: str) -> str:
        return _check_service_url(value)

    @model_validator(mode="after")
    def _distinct_tool_tokens(self) -> Settings:
        tokens = [
            self.tool_token_customer_lookup,
            self.tool_token_document_search,
            self.tool_token_email_send,
            self.tool_token_ticket_create,
        ]
        if len({t.get_secret_value() for t in tokens}) != len(tokens):
            raise ValueError("every tool token must be distinct")
        return self

    # Test Lab (M6). The lab drives the real gateway over HTTP as an agent would, and reads
    # the tool services' independent execution counter with its own token.
    lab_gateway_url: str = "http://127.0.0.1:8000"
    tool_lab_token: SecretStr | None = Field(
        default=None,
        min_length=32,
        validation_alias=AliasChoices("AGENTGUARD_TOOL_LAB_TOKEN", "TOOL_LAB_TOKEN"),
    )

    @field_validator("lab_gateway_url")
    @classmethod
    def _plain_lab_url(cls, value: str) -> str:
        return _check_service_url(value)

    # Approvals (ADR-003): how long a request stays usable after it is raised.
    approval_ttl_minutes: int = Field(default=15, ge=1, le=60)

    # Policy decision point (ADR-001). OPA is stateless and reachable only on the internal
    # `pdp` network. Any failure to obtain a decision within the timeout means deny.
    opa_url: str = "http://opa:8181"
    opa_timeout_ms: int = Field(default=500, ge=50, le=2_000)

    @field_validator("opa_url")
    @classmethod
    def _plain_opa_url(cls, value: str) -> str:
        return _check_service_url(value)

    @field_validator("database_url")
    @classmethod
    def _postgres_only(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith("postgresql+psycopg://"):
            raise ValueError("must use the postgresql+psycopg:// scheme")
        return value

    @field_validator("secret_key")
    @classmethod
    def _not_placeholder(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().lower()
        if any(marker in raw for marker in _PLACEHOLDER_MARKERS):
            raise ValueError("looks like a placeholder; generate a random value")
        if len(set(raw)) < 10:
            raise ValueError("has too little variety to be a random secret")
        return value

    @model_validator(mode="after")
    def _production_rules(self) -> Settings:
        if self.app_env is AppEnv.PRODUCTION:
            if not self.session_cookie_secure:
                raise ValueError("session_cookie_secure must be true in production")
            if self.log_level == "DEBUG":
                raise ValueError("log_level DEBUG is not allowed in production")
            if any(not o.startswith("https://") for o in self.allowed_origins):
                raise ValueError("allowed_origins must all be https:// in production")
        return self


def load_settings() -> Settings:
    try:
        return Settings()  # values come from the environment
    except ValidationError as exc:
        problems = []
        for err in exc.errors(include_input=False, include_url=False):
            field = ".".join(str(p) for p in err["loc"]) or "settings"
            env_name = f"AGENTGUARD_{field.upper()}" if err["loc"] else field
            problems.append(f"{env_name}: {err['msg']}")
        raise ConfigError("Invalid configuration: " + "; ".join(problems)) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
