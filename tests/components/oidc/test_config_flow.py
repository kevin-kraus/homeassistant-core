"""Tests for the OpenID Connect config flow."""

import pytest
from pytest_homeassistant.common import MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from homeassistant.components.oidc.config_flow import DEFAULT_OPTIONS
from homeassistant.components.oidc.const import (
    CONF_ADMIN_GROUPS,
    CONF_DEFAULT_ROLE,
    CONF_ISSUER,
    CONF_LINK_CLAIM,
    CONF_LINK_ENABLED,
    CONF_ROLE_CLAIM,
    CONF_SCOPE,
    DOMAIN,
)
from homeassistant.config_entries import SOURCE_USER
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

from .conftest import CLIENT_ID, CLIENT_SECRET, ISSUER, MockIdentityProvider

USER_INPUT = {
    CONF_ISSUER: ISSUER,
    CONF_CLIENT_ID: CLIENT_ID,
    CONF_CLIENT_SECRET: CLIENT_SECRET,
    CONF_SCOPE: "openid profile",
}


@pytest.mark.usefixtures("mock_setup_entry", "idp")
async def test_user_flow(hass: HomeAssistant) -> None:
    """Test adding an identity provider."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["description_placeholders"]["callback_url"].endswith(
        "/auth/oidc/callback"
    )

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "idp.example.com"
    assert result["data"] == {
        CONF_ISSUER: ISSUER,
        CONF_CLIENT_ID: CLIENT_ID,
        CONF_CLIENT_SECRET: CLIENT_SECRET,
        CONF_SCOPE: "openid profile",
    }
    assert result["options"] == DEFAULT_OPTIONS
    assert result["result"].unique_id == f"{ISSUER}#{CLIENT_ID}"


@pytest.mark.usefixtures("mock_setup_entry")
async def test_user_flow_errors(
    hass: HomeAssistant, aioclient_mock: AiohttpClientMocker
) -> None:
    """Test the issuer must use HTTPS and serve its configuration."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT | {CONF_ISSUER: "http://idp.example.com/realm"}
    )
    assert result["errors"] == {CONF_ISSUER: "issuer_not_https"}

    aioclient_mock.get(f"{ISSUER}/.well-known/openid-configuration", status=404)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["errors"] == {"base": "cannot_connect"}

    aioclient_mock.clear_requests()
    MockIdentityProvider(aioclient_mock)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


@pytest.mark.usefixtures("mock_setup_entry", "idp")
async def test_user_flow_already_configured(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """Test the same client of the same issuer is only added once."""
    mock_config_entry.add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_options_flow(
    hass: HomeAssistant, setup_integration: MockConfigEntry
) -> None:
    """Test changing role mapping and account linking."""
    result = await hass.config_entries.options.async_init(setup_integration.entry_id)
    assert result["type"] is FlowResultType.FORM

    result = await hass.config_entries.options.async_configure(
        result["flow_id"],
        {
            CONF_ROLE_CLAIM: "roles",
            CONF_ADMIN_GROUPS: ["admins"],
            CONF_DEFAULT_ROLE: "system-read-only",
            CONF_LINK_ENABLED: True,
            CONF_LINK_CLAIM: "upn",
        },
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert setup_integration.options == DEFAULT_OPTIONS | {
        CONF_ROLE_CLAIM: "roles",
        CONF_ADMIN_GROUPS: ["admins"],
        CONF_DEFAULT_ROLE: "system-read-only",
        CONF_LINK_ENABLED: True,
        CONF_LINK_CLAIM: "upn",
    }
