"""OpenID Connect auth provider and login flow."""

from collections.abc import Mapping
import logging
import secrets
from typing import TYPE_CHECKING, Any, override

from homeassistant.auth import DuplicateCredentialsError
from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_READ_ONLY, GROUP_ID_USER
from homeassistant.auth.models import (
    AuthFlowContext,
    AuthFlowResult,
    Credentials,
    User,
    UserMeta,
)
from homeassistant.auth.providers import AuthProvider, MfaLoginFlow
from homeassistant.components import persistent_notification
from homeassistant.helpers.http import current_request
from homeassistant.helpers.oauth2 import compute_code_challenge, generate_code_verifier
from homeassistant.util import dt as dt_util

from .client import OIDCClient, OIDCError
from .const import (
    CALLBACK_PATH,
    CONF_ADMIN_GROUPS,
    CONF_DEFAULT_ROLE,
    CONF_LINK_CLAIM,
    CONF_LINK_ENABLED,
    CONF_READ_ONLY_GROUPS,
    CONF_ROLE_CLAIM,
    CONF_SCOPE,
    CONF_USER_GROUPS,
    LOGIN_TIMEOUT,
)

if TYPE_CHECKING:
    from . import OIDCConfigEntry

_LOGGER = logging.getLogger(__name__)

ROLE_OPTIONS = (
    (CONF_ADMIN_GROUPS, GROUP_ID_ADMIN),
    (CONF_USER_GROUPS, GROUP_ID_USER),
    (CONF_READ_ONLY_GROUPS, GROUP_ID_READ_ONLY),
)


def role_for_claims(options: Mapping[str, Any], claims: Mapping[str, Any]) -> str:
    """Return the group a new user gets, the most privileged match first."""
    values = claims.get(options[CONF_ROLE_CLAIM], [])
    if not isinstance(values, list):
        values = [values]
    for option, group_id in ROLE_OPTIONS:
        if any(value in values for value in options[option]):
            return group_id
    return options[CONF_DEFAULT_ROLE]


class OIDCAuthProvider(AuthProvider):
    """Sign in users with an OpenID Connect identity provider."""

    DEFAULT_TITLE = "OpenID Connect"

    def __init__(self, *args: Any) -> None:
        """Initialize the provider."""
        super().__init__(*args)
        self._new_user_meta: dict[str, UserMeta] = {}

    @property
    def entry(self) -> OIDCConfigEntry:
        """Return the config entry of this provider."""
        assert self.id is not None
        return self.hass.config_entries.async_get_known_entry(self.id)

    @property
    def client(self) -> OIDCClient:
        """Return the identity provider client."""
        return self.entry.runtime_data

    @property
    @override
    def name(self) -> str:
        """Return the name shown on the login screen."""
        return self.entry.title

    @override
    async def async_login_flow(self, context: AuthFlowContext | None) -> OIDCLoginFlow:
        """Return a flow to sign in with the identity provider."""
        return OIDCLoginFlow(self)

    @override
    async def async_get_or_create_credentials(
        self, flow_result: Mapping[str, Any]
    ) -> Credentials:
        """Return the credentials for the subject, linking or preparing a user."""
        sub = flow_result["sub"]
        for credentials in await self.async_credentials():
            if credentials.data["sub"] == sub:
                return credentials

        credentials = self.async_create_credentials({"sub": sub})
        if (user := await self._async_find_user_to_link(flow_result)) is not None:
            await self.hass.auth.async_link_user(user, credentials)
            return credentials

        self._new_user_meta[credentials.id] = UserMeta(
            name=flow_result.get("name") or flow_result.get("preferred_username"),
            # New users wait for an admin to activate them.
            is_active=False,
            group=role_for_claims(self.entry.options, flow_result),
        )
        return credentials

    @override
    async def async_user_meta_for_credentials(
        self, credentials: Credentials
    ) -> UserMeta:
        """Return the user metadata prepared when the credentials were created."""
        return self._new_user_meta.pop(
            credentials.id,
            UserMeta(name=None, is_active=False, group=GROUP_ID_USER),
        )

    async def _async_find_user_to_link(self, claims: Mapping[str, Any]) -> User | None:
        """Return the existing local user the claims match, if linking is enabled."""
        options = self.entry.options
        if not options[CONF_LINK_ENABLED]:
            return None
        claim = options[CONF_LINK_CLAIM]
        if not isinstance(value := claims.get(claim), str) or not value.strip():
            return None
        # Anyone can enter an unverified address at the identity provider.
        if claim == "email" and claims.get("email_verified") is not True:
            return None

        username = value.strip().casefold()
        for user in await self.hass.auth.async_get_users():
            if user.is_owner or user.system_generated:
                continue
            # A second subject must not take over an already linked user.
            if any(
                cred.auth_provider_type == self.type
                and cred.auth_provider_id == self.id
                for cred in user.credentials
            ):
                continue
            if any(
                cred.auth_provider_type == "homeassistant"
                and cred.data["username"].strip().casefold() == username
                for cred in user.credentials
            ):
                return user
        return None


class OIDCLoginFlow(MfaLoginFlow[OIDCAuthProvider]):
    """Sign in by sending the browser to the identity provider."""

    def __init__(self, auth_provider: OIDCAuthProvider) -> None:
        """Initialize the login flow."""
        super().__init__(auth_provider)
        self._redirect_uri = ""
        self._state = ""
        self._nonce = ""
        self._code_verifier = ""
        self._claims: dict[str, Any] | None = None
        self._error = "unknown_error"

    @override
    async def async_step_init(
        self, user_input: dict[str, str] | None = None
    ) -> AuthFlowResult:
        """Prepare the sign in at the identity provider."""
        if (request := current_request.get()) is None:
            return self.async_abort(reason="unknown_error")
        # The browser must return to the origin it started on to resume the flow.
        self._redirect_uri = f"{request.scheme}://{request.host}{CALLBACK_PATH}"
        self._state = f"{self.flow_id}.{secrets.token_urlsafe(32)}"
        self._nonce = secrets.token_urlsafe(32)
        self._code_verifier = generate_code_verifier()
        return await self.async_step_authorize()

    async def async_step_authorize(
        self, user_input: dict[str, str] | None = None
    ) -> AuthFlowResult:
        """Wait for the identity provider to send the browser back."""
        if user_input is None or not secrets.compare_digest(
            str(user_input.get("state", "")), self._state
        ):
            return self.async_external_step(
                step_id="authorize",
                url=self._auth_provider.client.authorize_url(
                    redirect_uri=self._redirect_uri,
                    scope=self._auth_provider.entry.data[CONF_SCOPE],
                    state=self._state,
                    nonce=self._nonce,
                    code_challenge=compute_code_challenge(self._code_verifier),
                ),
            )

        if dt_util.utcnow() > self.created_at + LOGIN_TIMEOUT:
            self._error = "login_expired"
        elif "code" not in user_input:
            self._error = "access_denied"
        else:
            client = self._auth_provider.client
            try:
                id_token = await client.async_exchange_code(
                    str(user_input["code"]), self._redirect_uri, self._code_verifier
                )
                self._claims = await client.async_validate_id_token(
                    id_token, self._nonce
                )
            except OIDCError as err:
                _LOGGER.warning(
                    "Sign in with %s failed: %s", self._auth_provider.name, err
                )
                self._error = "invalid_response"
        return self.async_external_step_done(next_step_id="finish")

    async def async_step_finish(
        self, user_input: dict[str, str] | None = None
    ) -> AuthFlowResult:
        """Finish the sign in once the browser is back on the login page."""
        if self._claims is None:
            return self.async_abort(reason=self._error)
        return await self.async_finish(self._claims)

    @override
    async def async_finish(self, flow_result: Any) -> AuthFlowResult:
        """Only let active users in, creating new users as pending."""
        credentials = await self._auth_provider.async_get_or_create_credentials(
            flow_result
        )
        if credentials.is_new:
            try:
                new_user = await self._auth_manager.async_get_or_create_user(
                    credentials
                )
            except DuplicateCredentialsError:
                return self.async_abort(reason="not_approved")
            persistent_notification.async_create(
                self.hass,
                f"**{new_user.name}** signed in with {self._auth_provider.name} for "
                "the first time. Activate the user under "
                "[Settings > People > Users](/config/users) to let them in.",
                title="User waiting for approval",
                notification_id=f"oidc_pending_{new_user.id}",
            )
            return self.async_abort(reason="not_approved")

        user = await self._auth_manager.async_get_user_by_credentials(credentials)
        if user is None or not user.is_active:
            return self.async_abort(reason="not_approved")
        return await super().async_finish(flow_result)
