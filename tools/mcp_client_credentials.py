"""Non-interactive OAuth client-credentials auth for HTTP MCP servers.

Secrets stay in the profile's environment and are interpolated by
``tools.mcp_tool`` before this module is constructed.  Access tokens are kept
only in process memory, refreshed shortly before expiry, and never logged or
written to Hermes' OAuth browser-token store.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import httpx as _default_httpx


def _resolve_mcp_httpx():
    """Return the HTTP client module used by the installed MCP transport.

    MCP 2.x moved its transports to the separately packaged ``httpx2``
    module.  Auth objects are nominally typed by each package, so an
    ``httpx.Auth`` instance is rejected by an ``httpx2.AsyncClient`` even
    though both expose the same protocol.  Resolve the module from the
    transport itself instead of guessing from an MCP version string.
    """
    try:
        from mcp.client import streamable_http as transport
    except ImportError:
        return _default_httpx
    return (
        getattr(transport, "httpx2", None)
        or getattr(transport, "httpx", None)
        or _default_httpx
    )


httpx = _resolve_mcp_httpx()


logger = logging.getLogger(__name__)


class ClientCredentialsError(RuntimeError):
    """A safe-to-display client-credentials configuration or token error."""


class ClientCredentialsAuth(httpx.Auth):
    """``httpx.Auth`` that obtains a short-lived OAuth service token on demand."""

    requires_response_body = True

    def __init__(
        self,
        *,
        server_name: str,
        token_url: str,
        client_id: str,
        client_secret: str,
        scope: str = "",
        timeout: float = 10.0,
    ) -> None:
        self._server_name = server_name
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._scope = scope
        self._timeout = timeout
        self._access_token = ""
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    async def _token(self, *, force: bool = False) -> str:
        if not force and self._access_token and time.monotonic() < self._expires_at:
            return self._access_token
        async with self._lock:
            if not force and self._access_token and time.monotonic() < self._expires_at:
                return self._access_token
            form = {
                "grant_type": "client_credentials",
                "client_id": self._client_id,
                "client_secret": self._client_secret,
            }
            if self._scope:
                form["scope"] = self._scope
            try:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    response = await client.post(self._token_url, data=form)
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise ClientCredentialsError(
                    f"MCP client_credentials token request failed for '{self._server_name}'"
                ) from exc
            token = payload.get("access_token") if isinstance(payload, dict) else None
            if not isinstance(token, str) or not token:
                raise ClientCredentialsError(
                    f"MCP client_credentials token response for '{self._server_name}' has no access_token"
                )
            expires_in = payload.get("expires_in", 300) if isinstance(payload, dict) else 300
            try:
                ttl = max(1.0, float(expires_in))
            except (TypeError, ValueError):
                ttl = 300.0
            self._access_token = token
            self._expires_at = time.monotonic() + max(0.0, ttl - 30.0)
            return token

    async def async_auth_flow(self, request: httpx.Request):
        request.headers["Authorization"] = f"Bearer {await self._token()}"
        response = yield request
        if response.status_code != 401:
            return
        # A revoked service token is the only retryable auth failure. Retry
        # once with a fresh token; later 401s remain visible to MCP recovery.
        self._expires_at = 0.0
        request.headers["Authorization"] = f"Bearer {await self._token(force=True)}"
        yield request


def build_client_credentials_auth(server_name: str, config: Any) -> ClientCredentialsAuth:
    """Validate an interpolated config mapping and return an auth provider.

    ``client_id`` and ``client_secret`` are deliberately required to be
    resolved values.  An unresolved ``${VAR}`` is refused rather than sent to
    the token endpoint, avoiding an accidental fail-open or secret-like log.
    """
    if not isinstance(config, dict):
        raise ClientCredentialsError(
            f"MCP client_credentials for '{server_name}' requires a configuration mapping"
        )
    required = ("token_url", "client_id", "client_secret")
    values: dict[str, str] = {}
    for key in required:
        value = config.get(key)
        if not isinstance(value, str) or not value.strip() or "${" in value:
            raise ClientCredentialsError(
                f"MCP client_credentials for '{server_name}' requires resolved {key}"
            )
        values[key] = value.strip()
    scope = config.get("scope", "")
    if not isinstance(scope, str):
        raise ClientCredentialsError(
            f"MCP client_credentials for '{server_name}' scope must be a string"
        )
    timeout = config.get("timeout", 10.0)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        timeout = 10.0
    return ClientCredentialsAuth(
        server_name=server_name,
        token_url=values["token_url"],
        client_id=values["client_id"],
        client_secret=values["client_secret"],
        scope=scope.strip(),
        timeout=max(1.0, timeout),
    )
