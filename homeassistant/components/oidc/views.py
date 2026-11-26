"""HTTP view the identity provider sends the browser back to."""

from http import HTTPStatus
from urllib.parse import urlencode

from aiohttp import web

from homeassistant.components.http import KEY_HASS, HomeAssistantView
from homeassistant.components.http.ban import process_wrong_login
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow

from .const import AUTH_PROVIDER_TYPE, CALLBACK_PATH


class OIDCCallbackView(HomeAssistantView):
    """Hand the authorization response to the login flow."""

    requires_auth = False
    url = CALLBACK_PATH
    name = "auth:oidc:callback"

    async def get(self, request: web.Request) -> web.Response:
        """Resume the login flow named in the state."""
        hass = request.app[KEY_HASS]
        state = request.query.get("state", "")
        flow_id = state.partition(".")[0]
        user_input = {"state": state} | {
            key: request.query[key] for key in ("code", "error") if key in request.query
        }

        result = None
        try:
            flow = hass.auth.login_flow.async_get(flow_id)
            # Only an OIDC flow waiting for the identity provider takes this input.
            if (
                flow["handler"][0] == AUTH_PROVIDER_TYPE
                and flow.get("step_id") == "authorize"
            ):
                result = await hass.auth.login_flow.async_configure(flow_id, user_input)
        except UnknownFlow:
            pass

        if result is None or result["type"] is not FlowResultType.EXTERNAL_STEP_DONE:
            await process_wrong_login(request)
            return web.Response(
                status=HTTPStatus.BAD_REQUEST, text="Invalid or expired sign in"
            )

        raise web.HTTPFound(f"/auth/authorize?{urlencode({'oidc_flow_id': flow_id})}")
