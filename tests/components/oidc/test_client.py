"""Tests for the OpenID Connect client."""

from typing import Any
from unittest.mock import patch

import aiohttp
import jwt
import pytest
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from homeassistant.components.oidc.client import OIDCClient, OIDCError
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .conftest import CLIENT_ID, ISSUER, KID, MockIdentityProvider


async def _client(
    hass: HomeAssistant, client_secret: str | None = "s3cret"
) -> OIDCClient:
    """Return a client that read the identity provider metadata."""
    client = OIDCClient(async_get_clientsession(hass), ISSUER, CLIENT_ID, client_secret)
    await client.async_discover()
    return client


@pytest.mark.parametrize(
    "metadata",
    [
        pytest.param({"issuer": "https://other.example.com"}, id="issuer_mismatch"),
        pytest.param({"issuer": ISSUER}, id="missing_endpoints"),
        pytest.param([], id="not_an_object"),
    ],
)
async def test_discover_invalid(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker, metadata: Any
) -> None:
    """Test metadata that cannot be trusted is refused."""
    aioclient_mock.get(f"{ISSUER}/.well-known/openid-configuration", json=metadata)

    with pytest.raises(OIDCError):
        await _client(hass)


@pytest.mark.parametrize(
    ("headers", "algorithm"),
    [
        pytest.param({"kid": KID}, "HS256", id="hmac"),
        pytest.param({"kid": KID}, "none", id="none"),
        pytest.param({"kid": "unknown"}, "RS256", id="unknown_key"),
    ],
)
async def test_validate_refuses_token(
    hass: HomeAssistant,
    idp: MockIdentityProvider,
    headers: dict[str, str],
    algorithm: str,
) -> None:
    """Test tokens not signed by a key of the identity provider are refused."""
    client = await _client(hass)
    key = "secret" if algorithm == "HS256" else idp.key
    token = jwt.encode(
        {"iss": ISSUER, "aud": CLIENT_ID, "sub": "x", "nonce": "n"},
        None if algorithm == "none" else key,
        algorithm=algorithm,
        headers=headers,
    )

    with pytest.raises(OIDCError):
        await client.async_validate_id_token(token, "n")


async def test_validate_fetches_rotated_keys(
    hass: HomeAssistant,
    idp: MockIdentityProvider,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test the keys are fetched again when the token names a new key."""
    client = await _client(hass)
    assert await client.async_validate_id_token(idp.id_token(nonce="n"), "n")
    jwks_calls = len(
        [call for call in aioclient_mock.mock_calls if "jwks" in str(call[1])]
    )

    idp.rotate_key("key-2")

    claims = await client.async_validate_id_token(idp.id_token(nonce="n"), "n")
    assert claims["sub"] == "subject-1"
    assert (
        len([call for call in aioclient_mock.mock_calls if "jwks" in str(call[1])])
        == jwks_calls + 1
    )


@pytest.mark.parametrize(
    ("client_secret", "auth_methods", "body_keys", "basic_auth"),
    [
        pytest.param(
            "s3:cret",
            None,
            set(),
            aiohttp.encode_basic_auth("home-assistant", "s3%3Acret"),
            id="basic",
        ),
        pytest.param(
            "s3cret",
            ["client_secret_post"],
            {"client_id", "client_secret"},
            None,
            id="post",
        ),
        pytest.param(None, None, {"client_id"}, None, id="public"),
    ],
)
async def test_exchange_client_authentication(
    hass: HomeAssistant,
    idp: MockIdentityProvider,
    aioclient_mock: AiohttpClientMocker,
    client_secret: str | None,
    auth_methods: list[str] | None,
    body_keys: set[str],
    basic_auth: str | None,
) -> None:
    """Test the client authenticates the way the identity provider supports."""
    with patch.object(
        aioclient_mock, "match_request", wraps=aioclient_mock.match_request
    ) as mock_request:
        client = await _client(hass, client_secret)
        if auth_methods is not None:
            client.metadata["token_endpoint_auth_methods_supported"] = auth_methods

        await client.async_exchange_code("code", "https://ha/cb", "verifier")

    data = mock_request.call_args.kwargs["data"]
    assert set(data) - {"grant_type", "code", "redirect_uri", "code_verifier"} == (
        body_keys
    )
    assert data["code_verifier"] == "verifier"
    assert mock_request.call_args.kwargs["headers"].get("Authorization") == basic_auth
