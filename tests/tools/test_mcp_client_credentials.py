"""Behavioural tests for non-interactive MCP OAuth client credentials."""

import asyncio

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


@pytest.mark.asyncio
async def test_mcp_server_http_path_builds_client_credentials_auth(monkeypatch):
    """The transport seam must inject client credentials into the SDK client."""
    import tools.mcp_client_credentials as credentials
    import tools.mcp_tool as mcp_tool

    sentinel = RuntimeError("client-credentials-builder-called")
    calls = []

    def fake_builder(server_name, config):
        calls.append((server_name, config))
        raise sentinel

    monkeypatch.setattr(credentials, "build_client_credentials_auth", fake_builder)

    task = mcp_tool.MCPServerTask("gbrain")
    task._auth_type = "client_credentials"
    config = {
        "url": "https://brain.example/mcp",
        "client_credentials": {
            "token_url": "https://brain.example/oauth/token",
            "client_id": "agent",
            "client_secret": "secret",
        },
    }

    with pytest.raises(RuntimeError, match="client-credentials-builder-called") as exc:
        await task._run_http(config)

    assert exc.value is sentinel
    assert calls == [("gbrain", config["client_credentials"])]


def test_run_skips_unauthenticated_preflight_for_client_credentials(monkeypatch):
    """A protected MCP endpoint must authenticate before its first request."""
    import tools.mcp_tool as mcp_tool
    import tools.mcp_tool_server_run as server_run

    preflight_calls = []

    async def fake_preflight(self, url, **kwargs):
        preflight_calls.append(url)

    async def fake_run_http(self, config):
        raise asyncio.CancelledError()

    monkeypatch.setattr(server_run._errors, "_validate_remote_mcp_url", lambda name, url: None)
    monkeypatch.setattr(mcp_tool.MCPServerTask, "_preflight_content_type", fake_preflight)
    monkeypatch.setattr(mcp_tool.MCPServerTask, "_run_http", fake_run_http)

    async def run_task():
        task = mcp_tool.MCPServerTask("gbrain")
        with pytest.raises(asyncio.CancelledError):
            await task.run({
                "url": "https://brain.example/mcp",
                "auth": "client_credentials",
                "client_credentials": {
                    "token_url": "https://brain.example/oauth/token",
                    "client_id": "agent",
                    "client_secret": "secret",
                },
            })

    asyncio.run(run_task())
    assert preflight_calls == []
