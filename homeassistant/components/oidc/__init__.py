"""Sign in to Home Assistant with an OpenID Connect identity provider."""

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET, CONF_ID, CONF_TYPE
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.typing import ConfigType

from .client import OIDCClient, OIDCError
from .const import AUTH_PROVIDER_TYPE, CONF_ISSUER, DOMAIN
from .provider import OIDCAuthProvider
from .views import OIDCCallbackView

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)

type OIDCConfigEntry = ConfigEntry[OIDCClient]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up the callback view shared by all identity providers."""
    hass.http.register_view(OIDCCallbackView)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: OIDCConfigEntry) -> None:
    """Offer an identity provider on the login screen."""
    client = OIDCClient(
        async_get_clientsession(hass),
        entry.data[CONF_ISSUER],
        entry.data[CONF_CLIENT_ID],
        entry.data.get(CONF_CLIENT_SECRET),
    )
    try:
        await client.async_discover()
    except OIDCError as err:
        raise ConfigEntryNotReady(
            translation_domain=DOMAIN, translation_key="discovery_failed"
        ) from err
    entry.runtime_data = client
    entry.async_on_unload(
        hass.auth.async_register_auth_provider(
            OIDCAuthProvider,
            {CONF_TYPE: AUTH_PROVIDER_TYPE, CONF_ID: entry.entry_id},
        )
    )


async def async_unload_entry(hass: HomeAssistant, entry: OIDCConfigEntry) -> None:
    """Remove the identity provider from the login screen."""
