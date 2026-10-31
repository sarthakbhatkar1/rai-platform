"""Bearer token helpers shared by every service that authenticates callers.

Kept in one place so all services parse the Authorization header the same way
and always compare secrets in constant time.
"""

from __future__ import annotations

import hmac

_BEARER_PREFIX = "bearer "


def bearer_token(authorization: str | None) -> str | None:
    """Return the token from an ``Authorization: Bearer <token>`` value.

    Args:
        authorization: The raw header or metadata value, if present.

    Returns:
        The token, or None when the value is missing, empty, or not a bearer
        credential.
    """

    if not authorization or not authorization.lower().startswith(_BEARER_PREFIX):
        return None
    return authorization[len(_BEARER_PREFIX):].strip() or None


def token_matches(presented: str | None, expected: str) -> bool:
    """Compare a presented token with the expected one in constant time.

    Args:
        presented: Token sent by the caller, if any.
        expected: The configured secret.

    Returns:
        True only when both are non empty and equal. An unconfigured (empty)
        expected token never matches, so a missing secret cannot open access.
    """

    if not presented or not expected:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def authorization_value(token: str) -> str:
    """Return the ``Authorization`` value a client sends for a token."""

    return f"Bearer {token}"


def derive_key(secret: str, purpose: str) -> bytes:
    """Derive an independent key for one purpose from a service secret.

    Lets one configured secret back several uses (for example signing cache
    entries and hashing audit content) without the uses sharing a key.

    Args:
        secret: The configured service secret.
        purpose: A fixed label for the use, such as "scan-cache".

    Returns:
        A 32 byte key.

    Raises:
        ValueError: If the secret is empty.
    """

    if not secret:
        raise ValueError("cannot derive a key from an empty secret")
    return hmac.new(secret.encode("utf-8"), purpose.encode("utf-8"), "sha256").digest()
