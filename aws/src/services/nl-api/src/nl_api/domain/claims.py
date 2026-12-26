"""Re-check of the identity token claims that API Gateway passes to the function."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from nl_api.domain.errors import UnauthorizedError

EXPECTED_USE_CLAIM = "id"


def authenticated_sub(claims: Mapping[str, Any] | None, expected_client_id: str) -> str:
    """Return the pseudonymous ``sub`` of an ID token issued for the expected app client.

    Fails closed: an empty expected client id, a token that is not an ID token, an audience
    that differs from the expected client or a missing ``sub`` all raise UnauthorizedError.
    """
    if not expected_client_id or not isinstance(claims, Mapping):
        raise UnauthorizedError()
    if claims.get("token_use") != EXPECTED_USE_CLAIM:
        raise UnauthorizedError()
    if claims.get("aud") != expected_client_id:
        raise UnauthorizedError()
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise UnauthorizedError()
    return sub
