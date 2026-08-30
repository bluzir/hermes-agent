"""Behavioural tests for non-interactive MCP OAuth client credentials."""

import httpx
import pytest

from tools.mcp_client_credentials import (
    ClientCredentialsAuth,
    ClientCredentialsError,
    build_client_credentials_auth,
)


def test_builder_rejects_unresolved_secret_placeholder():
    with pytest.raises(ClientCredentialsError, match="resolved client_secret"):
        build_client_credentials_auth(
            "gbrain",
            {
                "token_url": "https://brain.example/oauth/token",
                "client_id": "agent",
                "client_secret": "${GBRAIN_CLIENT_SECRET}",
            },
        )


@pytest.mark.asyncio
async def test_auth_uses_the_http_module_owned_by_the_mcp_transport():
    from mcp.client import streamable_http as transport

    sdk_httpx = getattr(transport, "httpx2", None) or getattr(transport, "httpx")
    auth = build_client_credentials_auth(
        "gbrain",
        {
            "token_url": "https://brain.example/oauth/token",
            "client_id": "agent",
            "client_secret": "secret",
        },
    )

    assert isinstance(auth, sdk_httpx.Auth)
    client = sdk_httpx.AsyncClient(auth=auth)
    assert client.auth is auth
    await client.aclose()


@pytest.mark.asyncio
async def test_auth_flow_retries_once_with_a_fresh_token(monkeypatch):
    auth = ClientCredentialsAuth(
        server_name="gbrain",
        token_url="https://brain.example/oauth/token",
        client_id="agent",
        client_secret="secret",
    )
    calls = []

    async def fake_token(*, force=False):
        calls.append(force)
        return "fresh" if force else "initial"

    monkeypatch.setattr(auth, "_token", fake_token)
    flow = auth.async_auth_flow(httpx.Request("GET", "https://brain.example/mcp"))

    first = await anext(flow)
    assert first.headers["Authorization"] == "Bearer initial"
    second = await flow.asend(httpx.Response(401, request=first))
    assert second.headers["Authorization"] == "Bearer fresh"
    with pytest.raises(StopAsyncIteration):
        await flow.asend(httpx.Response(200, request=second))
    assert calls == [False, True]
