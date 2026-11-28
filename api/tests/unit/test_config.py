from __future__ import annotations

import pytest

from app.config import AppEnv, ConfigError, load_settings
from tests.conftest import TEST_DB_URL, TEST_SECRET, TEST_TOOL_TOKENS


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for key in list(__import__("os").environ):
        if key.startswith("AGENTGUARD_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("AGENTGUARD_DATABASE_URL", TEST_DB_URL)
    monkeypatch.setenv("AGENTGUARD_SECRET_KEY", TEST_SECRET)
    for key, value in TEST_TOOL_TOKENS.items():
        monkeypatch.setenv(key.upper(), value)  # TOOL_TOKEN_* (shared with tool-services)
    return monkeypatch


def test_valid_settings_load(env: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    assert settings.app_env is AppEnv.DEVELOPMENT
    assert settings.secret_key.get_secret_value() == TEST_SECRET


def test_missing_database_url_fails_fast(env: pytest.MonkeyPatch) -> None:
    env.delenv("AGENTGUARD_DATABASE_URL")
    with pytest.raises(ConfigError, match="AGENTGUARD_DATABASE_URL"):
        load_settings()


@pytest.mark.parametrize(
    "url",
    ["sqlite:///x.db", "postgresql://u:p@h/db", "mysql://u:p@h/db", "not a url"],
)
def test_non_postgres_url_rejected(env: pytest.MonkeyPatch, url: str) -> None:
    env.setenv("AGENTGUARD_DATABASE_URL", url)
    with pytest.raises(ConfigError, match="AGENTGUARD_DATABASE_URL"):
        load_settings()


@pytest.mark.parametrize(
    "secret",
    [
        "short",
        "change-me-change-me-change-me-change-me",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "replace-me-with-a-real-value-0123456789",
    ],
)
def test_weak_secret_rejected(env: pytest.MonkeyPatch, secret: str) -> None:
    env.setenv("AGENTGUARD_SECRET_KEY", secret)
    with pytest.raises(ConfigError, match="AGENTGUARD_SECRET_KEY"):
        load_settings()


def test_config_error_never_echoes_secret_values(env: pytest.MonkeyPatch) -> None:
    leaky_secret = "change-me-but-this-is-the-real-secret-XYZ123"
    leaky_url = "mysql://admin:sup3rS3cretPw@db.internal/prod"
    env.setenv("AGENTGUARD_SECRET_KEY", leaky_secret)
    env.setenv("AGENTGUARD_DATABASE_URL", leaky_url)
    with pytest.raises(ConfigError) as excinfo:
        load_settings()
    message = str(excinfo.value)
    assert leaky_secret not in message
    assert "sup3rS3cretPw" not in message
    assert excinfo.value.__cause__ is None  # chained ValidationError would carry inputs


def test_production_requires_secure_cookies(env: pytest.MonkeyPatch) -> None:
    env.setenv("AGENTGUARD_APP_ENV", "production")
    env.setenv("AGENTGUARD_SESSION_COOKIE_SECURE", "false")
    with pytest.raises(ConfigError, match="session_cookie_secure"):
        load_settings()


def test_production_forbids_debug_logging(env: pytest.MonkeyPatch) -> None:
    env.setenv("AGENTGUARD_APP_ENV", "production")
    env.setenv("AGENTGUARD_LOG_LEVEL", "DEBUG")
    with pytest.raises(ConfigError, match="DEBUG"):
        load_settings()


def test_unknown_app_env_rejected(env: pytest.MonkeyPatch) -> None:
    env.setenv("AGENTGUARD_APP_ENV", "staging")
    with pytest.raises(ConfigError, match="AGENTGUARD_APP_ENV"):
        load_settings()


def test_opa_defaults(env: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    assert settings.opa_url == "http://opa:8181"
    assert settings.opa_timeout_ms == 500


@pytest.mark.parametrize(
    "url",
    [
        "opa:8181",
        "ftp://opa:8181",
        "http://user:pw@opa:8181",
        "http://opa:8181/v1/data",
        "http://opa:8181?x=1",
        "http://",
    ],
)
def test_opa_url_must_be_plain_service_url(env: pytest.MonkeyPatch, url: str) -> None:
    env.setenv("AGENTGUARD_OPA_URL", url)
    with pytest.raises(ConfigError, match="AGENTGUARD_OPA_URL"):
        load_settings()


@pytest.mark.parametrize("value", ["0", "10", "5000"])
def test_opa_timeout_bounded(env: pytest.MonkeyPatch, value: str) -> None:
    env.setenv("AGENTGUARD_OPA_TIMEOUT_MS", value)
    with pytest.raises(ConfigError, match="AGENTGUARD_OPA_TIMEOUT_MS"):
        load_settings()


def test_settings_repr_hides_secrets(env: pytest.MonkeyPatch) -> None:
    text = repr(load_settings())
    assert TEST_SECRET not in text
    assert "pw@" not in text


def test_tool_tokens_are_required_distinct_and_hidden(env: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    assert settings.tool_token("email_send") == TEST_TOOL_TOKENS["tool_token_email_send"]
    assert TEST_TOOL_TOKENS["tool_token_email_send"] not in repr(settings)
    env.delenv("TOOL_TOKEN_EMAIL_SEND")
    with pytest.raises(ConfigError, match=r"(?i)tool_token_email_send"):
        load_settings()


def test_tool_tokens_must_differ(env: pytest.MonkeyPatch) -> None:
    env.setenv("TOOL_TOKEN_EMAIL_SEND", TEST_TOOL_TOKENS["tool_token_customer_lookup"])
    with pytest.raises(ConfigError, match="distinct"):
        load_settings()
