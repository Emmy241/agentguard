"""Agent API keys (ADR-002).

Format: ``agk_<key_id>.<secret>``
* ``key_id``: 16 lowercase hex characters (64 random bits), used only for lookup.
* ``secret``: 43 URL-safe base64 characters (256 random bits).

The database stores ``sha256(secret)``. The secret is high-entropy, so a slow password hash
would add cost without adding security. Parsing is strict: anything that does not match the
exact format is rejected before any database access.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

PREFIX = "agk_"
_KEY = re.compile(r"^agk_(?P<key_id>[0-9a-f]{16})\.(?P<secret>[A-Za-z0-9_-]{43})$")
MAX_HEADER_LENGTH = 200


@dataclass(frozen=True)
class ParsedKey:
    key_id: str
    secret: str


@dataclass(frozen=True)
class MintedKey:
    key_id: str
    secret_sha256: str
    plaintext: str

    def __repr__(self) -> str:  # the plaintext must never reach logs via repr()
        return f"MintedKey(key_id={self.key_id!r})"


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


def mint() -> MintedKey:
    key_id = secrets.token_hex(8)
    secret = secrets.token_urlsafe(32)
    return MintedKey(
        key_id=key_id, secret_sha256=hash_secret(secret), plaintext=f"{PREFIX}{key_id}.{secret}"
    )


def parse(value: str) -> ParsedKey | None:
    match = _KEY.fullmatch(value)
    if match is None:
        return None
    return ParsedKey(key_id=match["key_id"], secret=match["secret"])


def parse_authorization(header: str | None) -> ParsedKey | None:
    """Accept exactly ``Bearer <key>``; anything else (other schemes, extra parts) is None."""
    if not header or len(header) > MAX_HEADER_LENGTH:
        return None
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value or " " in value:
        return None
    return parse(value)


def secret_matches(stored_sha256: str, secret: str) -> bool:
    return hmac.compare_digest(stored_sha256, hash_secret(secret))
