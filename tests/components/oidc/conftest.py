"""Fixtures for the OpenID Connect tests."""

from collections.abc import Generator
import time
from typing import Any
from unittest.mock import AsyncMock, patch

from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
import pytest
from pytest_homeassistant.common import MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import (
    AiohttpClientMocker,
    AiohttpClientMockResponse,
)
from yarl import URL

from homeassistant.components.oidc.config_flow import DEFAULT_OPTIONS
from homeassistant.components.oidc.const import CONF_ISSUER, CONF_SCOPE, DOMAIN
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant

ISSUER = "https://idp.example.com/realm"
CLIENT_ID = "home-assistant"
CLIENT_SECRET = "s3cret"
KID = "key-1"


class MockIdentityProvider:
    """Answer identity provider requests and sign ID tokens."""

    def __init__(self, aioclient_mock: AiohttpClientMocker) -> None:
        """Register the discovery and key endpoints."""
        self.aioclient_mock = aioclient_mock
        aioclient_mock.get(
            f"{ISSUER}/.well-known/openid-configuration",
            json={
                "issuer": ISSUER,
                "authorization_endpoint": f"{ISSUER}/authorize",
                "token_endpoint": f"{ISSUER}/token",
                "jwks_uri": f"{ISSUER}/jwks",
            },
        )
        aioclient_mock.get(f"{ISSUER}/jwks", side_effect=self._jwks_response)
        self.rotate_key(KID)
        self.token_claims: dict[str, Any] = {}
        aioclient_mock.post(f"{ISSUER}/token", side_effect=self._token_response)

    def rotate_key(self, kid: str) -> None:
        """Sign with a new key from now on."""
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    async def _jwks_response(
        self, method: str, url: URL, data: Any
    ) -> AiohttpClientMockResponse:
        """Return the current public key."""
        jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
        return AiohttpClientMockResponse(
            method, url, json={"keys": [jwk | {"kid": self.kid, "use": "sig"}]}
        )

    async def _token_response(
        self, method: str, url: URL, data: Any
    ) -> AiohttpClientMockResponse:
        """Return an ID token with the claims set for the next sign in."""
        return AiohttpClientMockResponse(
            method, url, json={"id_token": self.id_token(**self.token_claims)}
        )

    def id_token(self, **claims: Any) -> str:
        """Return a signed ID token, claims override the defaults."""
        now = int(time.time())
        payload = {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "sub": "subject-1",
            "name": "Jane Doe",
        } | claims
        return jwt.encode(
            payload, self.key, algorithm="RS256", headers={"kid": self.kid}
        )


@pytest.fixture
def idp(aioclient_mock: AiohttpClientMocker) -> MockIdentityProvider:
    """Return the mocked identity provider."""
    return MockIdentityProvider(aioclient_mock)


@pytest.fixture
def entry_options() -> dict[str, Any]:
    """Return the options of the mocked config entry."""
    return DEFAULT_OPTIONS


@pytest.fixture
def mock_config_entry(entry_options: dict[str, Any]) -> MockConfigEntry:
    """Return the mocked config entry."""
    return MockConfigEntry(
        domain=DOMAIN,
        title="Example IdP",
        data={
            CONF_ISSUER: ISSUER,
            CONF_CLIENT_ID: CLIENT_ID,
            CONF_CLIENT_SECRET: CLIENT_SECRET,
            CONF_SCOPE: "openid profile",
        },
        options=entry_options,
        unique_id=f"{ISSUER}#{CLIENT_ID}",
    )


@pytest.fixture
async def setup_integration(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry, idp: MockIdentityProvider
) -> MockConfigEntry:
    """Set up the integration with the mocked identity provider."""
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    return mock_config_entry


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock]:
    """Override async_setup_entry."""
    with patch(
        "homeassistant.components.oidc.async_setup_entry", return_value=None
    ) as mock_setup_entry:
        yield mock_setup_entry
