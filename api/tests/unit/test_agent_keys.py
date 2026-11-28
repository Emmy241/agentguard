from __future__ import annotations

import pytest

from app.security import agent_keys
from app.security.redaction import redact, redact_text


def test_minted_key_round_trips() -> None:
    minted = agent_keys.mint()
    parsed = agent_keys.parse(minted.plaintext)
    assert parsed is not None
    assert parsed.key_id == minted.key_id
    assert agent_keys.secret_matches(minted.secret_sha256, parsed.secret)


def test_minted_keys_are_unique_and_high_entropy() -> None:
    keys = {agent_keys.mint().plaintext for _ in range(200)}
    assert len(keys) == 200
    secret = agent_keys.parse(next(iter(keys)))
    assert secret is not None and len(secret.secret) == 43  # 256 bits


def test_stored_hash_does_not_contain_secret() -> None:
    minted = agent_keys.mint()
    parsed = agent_keys.parse(minted.plaintext)
    assert parsed is not None
    assert parsed.secret not in minted.secret_sha256
    assert minted.plaintext not in repr(minted)


def test_wrong_secret_does_not_match() -> None:
    minted = agent_keys.mint()
    other = agent_keys.parse(agent_keys.mint().plaintext)
    assert other is not None
    assert not agent_keys.secret_matches(minted.secret_sha256, other.secret)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "agk_",
        "agk_0123456789abcdef",
        "agk_0123456789abcdef.",
        "agk_0123456789ABCDEF." + "a" * 43,  # upper-case key_id
        "agk_0123456789abcde." + "a" * 43,  # short key_id
        "agk_0123456789abcdef." + "a" * 42,  # short secret
        "agk_0123456789abcdef." + "a" * 44,  # long secret
        "agk_0123456789abcdef." + "a" * 42 + "=",
        "xyz_0123456789abcdef." + "a" * 43,
        " agk_0123456789abcdef." + "a" * 43,
        "agk_0123456789abcdef." + "a" * 42 + "\x00",
    ],
)
def test_malformed_keys_rejected(value: str) -> None:
    assert agent_keys.parse(value) is None


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer",
        "Bearer ",
        "Basic agk_0123456789abcdef." + "a" * 43,
        "Bearer agk_0123456789abcdef." + "a" * 43 + " extra",
        "Bearer  agk_0123456789abcdef." + "a" * 43,
        "Bearer " + "a" * 300,
    ],
)
def test_authorization_header_strict(header: str | None) -> None:
    assert agent_keys.parse_authorization(header) is None


def test_authorization_header_accepts_bearer_case_insensitively() -> None:
    key = agent_keys.mint().plaintext
    assert agent_keys.parse_authorization(f"Bearer {key}") is not None
    assert agent_keys.parse_authorization(f"bearer {key}") is not None


def test_agent_keys_redacted_from_free_text_and_structures() -> None:
    key = agent_keys.mint()
    text = f"agent used {key.plaintext} to call the gateway"
    redacted = redact_text(text)
    secret = key.plaintext.split(".", 1)[1]
    assert secret not in redacted
    assert key.key_id in redacted  # key_id is kept so incidents can be traced
    assert secret not in str(redact({"note": text, "items": [text]}))
