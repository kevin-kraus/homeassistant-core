"""Tests for setting up the OpenID Connect integration."""

from pytest_homeassistant.common import MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant

from .conftest import ISSUER


async def test_setup_and_unload(
    hass: HomeAssistant, setup_integration: MockConfigEntry
) -> None:
    """Test the identity provider is offered while the entry is loaded."""
    assert setup_integration.state is ConfigEntryState.LOADED
    provider = hass.auth.get_auth_provider("oidc", setup_integration.entry_id)
    assert provider is not None
    assert provider.name == "Example IdP"

    await hass.config_entries.async_unload(setup_integration.entry_id)

    assert setup_integration.state is ConfigEntryState.NOT_LOADED
    assert hass.auth.get_auth_provider("oidc", setup_integration.entry_id) is None


async def test_setup_discovery_fails(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    aioclient_mock: AiohttpClientMocker,
) -> None:
    """Test setup is retried when the identity provider is unreachable."""
    aioclient_mock.get(f"{ISSUER}/.well-known/openid-configuration", status=500)
    mock_config_entry.add_to_hass(hass)

    await hass.config_entries.async_setup(mock_config_entry.entry_id)

    assert mock_config_entry.state is ConfigEntryState.SETUP_RETRY
    assert hass.auth.get_auth_provider("oidc", mock_config_entry.entry_id) is None
