"""Config flow for the OpenID Connect integration."""

from typing import Any, override

import probatio
from yarl import URL

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_READ_ONLY, GROUP_ID_USER
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.const import CONF_CLIENT_ID, CONF_CLIENT_SECRET
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.selector import (
    BooleanSelector,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .client import OIDCClient, OIDCError
from .const import (
    CALLBACK_PATH,
    CONF_ADMIN_GROUPS,
    CONF_DEFAULT_ROLE,
    CONF_ISSUER,
    CONF_LINK_CLAIM,
    CONF_LINK_ENABLED,
    CONF_READ_ONLY_GROUPS,
    CONF_ROLE_CLAIM,
    CONF_SCOPE,
    CONF_USER_GROUPS,
    DEFAULT_LINK_CLAIM,
    DEFAULT_ROLE_CLAIM,
    DEFAULT_SCOPE,
    DOMAIN,
    LINK_CLAIM_OPTIONS,
)

USER_SCHEMA = probatio.Schema(
    {
        probatio.Required(CONF_ISSUER): TextSelector(
            TextSelectorConfig(type=TextSelectorType.URL)
        ),
        probatio.Required(CONF_CLIENT_ID): str,
        probatio.Optional(CONF_CLIENT_SECRET): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD)
        ),
        probatio.Required(CONF_SCOPE, default=DEFAULT_SCOPE): str,
    }
)

GROUP_LIST_SELECTOR = TextSelector(TextSelectorConfig(multiple=True))

OPTIONS_SCHEMA = probatio.Schema(
    {
        probatio.Required(CONF_ROLE_CLAIM): str,
        probatio.Optional(CONF_ADMIN_GROUPS): GROUP_LIST_SELECTOR,
        probatio.Optional(CONF_USER_GROUPS): GROUP_LIST_SELECTOR,
        probatio.Optional(CONF_READ_ONLY_GROUPS): GROUP_LIST_SELECTOR,
        probatio.Required(CONF_DEFAULT_ROLE): SelectSelector(
            SelectSelectorConfig(
                options=[GROUP_ID_USER, GROUP_ID_READ_ONLY, GROUP_ID_ADMIN],
                translation_key=CONF_DEFAULT_ROLE,
                mode=SelectSelectorMode.DROPDOWN,
            )
        ),
        probatio.Required(CONF_LINK_ENABLED): BooleanSelector(),
        probatio.Required(CONF_LINK_CLAIM): SelectSelector(
            SelectSelectorConfig(
                options=LINK_CLAIM_OPTIONS,
                custom_value=True,
                mode=SelectSelectorMode.DROPDOWN,
            )
        ),
    }
)

DEFAULT_OPTIONS: dict[str, Any] = {
    CONF_ROLE_CLAIM: DEFAULT_ROLE_CLAIM,
    CONF_ADMIN_GROUPS: [],
    CONF_USER_GROUPS: [],
    CONF_READ_ONLY_GROUPS: [],
    CONF_DEFAULT_ROLE: GROUP_ID_USER,
    CONF_LINK_ENABLED: False,
    CONF_LINK_CLAIM: DEFAULT_LINK_CLAIM,
}


class OIDCConfigFlow(ConfigFlow, domain=DOMAIN):
    """Add an OpenID Connect identity provider."""

    @staticmethod
    @callback
    @override
    def async_get_options_flow(config_entry: ConfigEntry) -> OIDCOptionsFlow:
        """Get the options flow for this handler."""
        return OIDCOptionsFlow()

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for the identity provider and client registration."""
        errors: dict[str, str] = {}
        if user_input is not None:
            if URL(user_input[CONF_ISSUER]).scheme != "https":
                errors[CONF_ISSUER] = "issuer_not_https"
            else:
                client = OIDCClient(
                    async_get_clientsession(self.hass),
                    user_input[CONF_ISSUER],
                    user_input[CONF_CLIENT_ID],
                    user_input.get(CONF_CLIENT_SECRET),
                )
                try:
                    await client.async_discover()
                except OIDCError:
                    errors["base"] = "cannot_connect"
                else:
                    await self.async_set_unique_id(
                        f"{client.metadata['issuer']}#{user_input[CONF_CLIENT_ID]}"
                    )
                    self._abort_if_unique_id_configured()
                    return self.async_create_entry(
                        title=URL(user_input[CONF_ISSUER]).host or "OpenID Connect",
                        data=user_input,
                        options=DEFAULT_OPTIONS,
                    )

        try:
            base_url = get_url(self.hass, prefer_external=True)
        except NoURLAvailableError:
            base_url = "https://<your Home Assistant URL>"
        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(USER_SCHEMA, user_input),
            errors=errors,
            description_placeholders={
                "callback_url": f"{base_url}{CALLBACK_PATH}",
                "issuer_example": "https://auth.example.com/application/o/home-assistant/",
            },
        )


class OIDCOptionsFlow(OptionsFlow):
    """Change role mapping and account linking."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Manage the options."""
        if user_input is not None:
            return self.async_create_entry(data=DEFAULT_OPTIONS | user_input)

        return self.async_show_form(
            step_id="init",
            data_schema=self.add_suggested_values_to_schema(
                OPTIONS_SCHEMA, self.config_entry.options
            ),
        )
