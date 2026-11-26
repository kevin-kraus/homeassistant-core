"""Tests for signing in with an OpenID Connect identity provider."""

from http import HTTPStatus
from typing import Any
from unittest.mock import patch

from aiohttp.test_utils import TestClient
from freezegun.api import FrozenDateTimeFactory
import pytest
from pytest_homeassistant.common import CLIENT_ID, CLIENT_REDIRECT_URI, MockConfigEntry
from pytest_homeassistant.typing import ClientSessionGenerator
from yarl import URL

from homeassistant.auth.const import GROUP_ID_ADMIN, GROUP_ID_READ_ONLY, GROUP_ID_USER
from homeassistant.auth.models import Credentials, User
from homeassistant.components.oidc.config_flow import DEFAULT_OPTIONS
from homeassistant.components.oidc.const import (
    CONF_ADMIN_GROUPS,
    CONF_DEFAULT_ROLE,
    CONF_LINK_CLAIM,
    CONF_LINK_ENABLED,
    CONF_READ_ONLY_GROUPS,
    CONF_USER_GROUPS,
)
from homeassistant.core import HomeAssistant

from .conftest import MockIdentityProvider

LINK_OPTIONS = DEFAULT_OPTIONS | {CONF_LINK_ENABLED: True}


@pytest.fixture
async def client(
    hass: HomeAssistant,
    setup_integration: MockConfigEntry,
    hass_client_no_auth: ClientSessionGenerator,
) -> TestClient:
    """Return a client without authentication."""
    return await hass_client_no_auth()


async def _start(client: TestClient, entry: MockConfigEntry) -> tuple[str, URL]:
    """Start a login flow and return its id and the identity provider URL."""
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["oidc", entry.entry_id],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    step = await resp.json()
    assert step["type"] == "external"
    return step["flow_id"], URL(step["url"])


async def _continue(client: TestClient, flow_id: str) -> dict[str, Any]:
    """Progress the flow like the login page does after the redirect."""
    resp = await client.post(
        f"/auth/login_flow/{flow_id}", json={"client_id": CLIENT_ID}
    )
    return await resp.json()


async def _login(
    client: TestClient,
    entry: MockConfigEntry,
    idp: MockIdentityProvider,
    **claims: Any,
) -> dict[str, Any]:
    """Sign in at the identity provider and return the final flow step."""
    flow_id, url = await _start(client, entry)
    idp.token_claims = {"nonce": url.query["nonce"]} | claims
    resp = await client.get(
        "/auth/oidc/callback",
        params={"state": url.query["state"], "code": "the-code"},
        allow_redirects=False,
    )
    assert resp.status == HTTPStatus.FOUND
    assert resp.headers["Location"] == f"/auth/authorize?oidc_flow_id={flow_id}"
    return await _continue(client, flow_id)


async def _oidc_user(hass: HomeAssistant) -> User:
    """Return the only user signed in with the identity provider."""
    users = [
        user
        for user in await hass.auth.async_get_users()
        if any(cred.auth_provider_type == "oidc" for cred in user.credentials)
    ]
    assert len(users) == 1
    return users[0]


async def _local_user(
    hass: HomeAssistant, username: str, *, owner: bool = False
) -> User:
    """Create a user that signs in with a username and password."""
    user = await hass.auth.async_create_user(username)
    user.is_owner = owner
    await hass.auth.async_link_user(
        user,
        Credentials(
            auth_provider_type="homeassistant",
            auth_provider_id=None,
            data={"username": username},
            is_new=False,
        ),
    )
    return user


async def test_authorize_url(
    client: TestClient, setup_integration: MockConfigEntry
) -> None:
    """Test the browser is sent to the identity provider with PKCE and a nonce."""
    flow_id, url = await _start(client, setup_integration)

    assert url.with_query(None) == URL("https://idp.example.com/realm/authorize")
    assert url.query["response_type"] == "code"
    assert url.query["client_id"] == "home-assistant"
    assert url.query["scope"] == "openid profile"
    assert url.query["redirect_uri"].endswith("/auth/oidc/callback")
    assert url.query["code_challenge_method"] == "S256"
    assert url.query["state"].startswith(f"{flow_id}.")
    assert url.query["nonce"]


async def test_new_user_waits_for_approval(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
) -> None:
    """Test a new user is created inactive and admins are notified."""
    with patch(
        "homeassistant.components.oidc.provider.persistent_notification.async_create"
    ) as mock_notify:
        step = await _login(client, setup_integration, idp)

    assert step["type"] == "abort"
    assert step["reason"] == "not_approved"
    user = await _oidc_user(hass)
    assert user.name == "Jane Doe"
    assert not user.is_active
    assert not user.is_owner
    assert [group.id for group in user.groups] == [GROUP_ID_USER]
    assert mock_notify.call_args.kwargs["notification_id"] == f"oidc_pending_{user.id}"

    step = await _login(client, setup_integration, idp)
    assert step["reason"] == "not_approved"
    assert await _oidc_user(hass) is user


async def test_approved_user_signs_in(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
) -> None:
    """Test a user activated by an admin is signed in."""
    await _login(client, setup_integration, idp)
    await hass.auth.async_activate_user(await _oidc_user(hass))

    step = await _login(client, setup_integration, idp)

    assert step["type"] == "create_entry"
    assert isinstance(step["result"], str)


@pytest.mark.parametrize(
    ("entry_options", "groups", "group_id"),
    [
        pytest.param(
            DEFAULT_OPTIONS
            | {CONF_ADMIN_GROUPS: ["admins"], CONF_USER_GROUPS: ["family"]},
            ["family", "admins"],
            GROUP_ID_ADMIN,
            id="admin_wins",
        ),
        pytest.param(
            DEFAULT_OPTIONS | {CONF_READ_ONLY_GROUPS: ["guests"]},
            ["guests"],
            GROUP_ID_READ_ONLY,
            id="read_only",
        ),
        pytest.param(
            DEFAULT_OPTIONS | {CONF_DEFAULT_ROLE: GROUP_ID_READ_ONLY},
            ["other"],
            GROUP_ID_READ_ONLY,
            id="default_role",
        ),
        pytest.param(
            DEFAULT_OPTIONS | {CONF_ADMIN_GROUPS: ["admins"]},
            "admins",
            GROUP_ID_ADMIN,
            id="single_value_claim",
        ),
    ],
)
async def test_role_mapping(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
    groups: list[str] | str,
    group_id: str,
) -> None:
    """Test the role of a new user comes from the groups claim."""
    await _login(client, setup_integration, idp, groups=groups)

    user = await _oidc_user(hass)
    assert [group.id for group in user.groups] == [group_id]


@pytest.mark.parametrize(
    ("entry_options", "claims"),
    [
        pytest.param(LINK_OPTIONS, {"preferred_username": " Jane "}, id="username"),
        pytest.param(
            LINK_OPTIONS | {CONF_LINK_CLAIM: "email"},
            {"email": "jane", "email_verified": True},
            id="verified_email",
        ),
        pytest.param(
            LINK_OPTIONS | {CONF_LINK_CLAIM: "nickname"},
            {"nickname": "jane"},
            id="custom_claim",
        ),
    ],
)
async def test_link_existing_user(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
    claims: dict[str, Any],
) -> None:
    """Test a matching local user is linked and signed in right away."""
    await _local_user(hass, "owner", owner=True)
    user = await _local_user(hass, "jane")

    step = await _login(client, setup_integration, idp, **claims)

    assert step["type"] == "create_entry"
    assert await _oidc_user(hass) is user


@pytest.mark.parametrize(
    ("entry_options", "claims"),
    [
        pytest.param(DEFAULT_OPTIONS, {"preferred_username": "jane"}, id="disabled"),
        pytest.param(LINK_OPTIONS, {"preferred_username": "owner"}, id="owner"),
        pytest.param(LINK_OPTIONS, {"preferred_username": "nobody"}, id="no_match"),
        pytest.param(LINK_OPTIONS, {}, id="claim_missing"),
        pytest.param(
            LINK_OPTIONS | {CONF_LINK_CLAIM: "email"},
            {"email": "jane", "email_verified": False},
            id="unverified_email",
        ),
    ],
)
async def test_no_link(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
    claims: dict[str, Any],
) -> None:
    """Test a new pending user is created when no user may be linked."""
    owner = await _local_user(hass, "owner", owner=True)
    jane = await _local_user(hass, "jane")

    step = await _login(client, setup_integration, idp, **claims)

    assert step["reason"] == "not_approved"
    user = await _oidc_user(hass)
    assert user not in (owner, jane)


@pytest.mark.parametrize("entry_options", [LINK_OPTIONS])
async def test_no_link_to_user_with_other_subject(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
) -> None:
    """Test a second subject cannot take over an already linked user."""
    jane = await _local_user(hass, "jane")
    await _login(client, setup_integration, idp, preferred_username="jane")

    step = await _login(
        client, setup_integration, idp, sub="subject-2", preferred_username="jane"
    )

    assert step["reason"] == "not_approved"
    assert len(jane.credentials) == 2


@pytest.mark.parametrize(
    ("claims", "reason"),
    [
        pytest.param({"nonce": "wrong"}, "invalid_response", id="nonce"),
        pytest.param({"aud": "other-client"}, "invalid_response", id="audience"),
        pytest.param(
            {"iss": "https://evil.example.com"}, "invalid_response", id="issuer"
        ),
        pytest.param({"exp": 1}, "invalid_response", id="expired"),
        pytest.param(
            {"aud": ["home-assistant", "other"], "azp": "other"},
            "invalid_response",
            id="authorized_party",
        ),
    ],
)
async def test_invalid_id_token(
    hass: HomeAssistant,
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
    claims: dict[str, Any],
    reason: str,
) -> None:
    """Test an ID token that fails validation aborts the sign in."""
    flow_id, url = await _start(client, setup_integration)
    idp.token_claims = {"nonce": url.query["nonce"]} | claims
    await client.get(
        "/auth/oidc/callback",
        params={"state": url.query["state"], "code": "the-code"},
        allow_redirects=False,
    )

    step = await _continue(client, flow_id)

    assert step["reason"] == reason
    assert not [
        user
        for user in await hass.auth.async_get_users()
        if any(cred.auth_provider_type == "oidc" for cred in user.credentials)
    ]


async def test_access_denied(
    client: TestClient, setup_integration: MockConfigEntry
) -> None:
    """Test the identity provider refusing the sign in aborts the flow."""
    flow_id, url = await _start(client, setup_integration)
    resp = await client.get(
        "/auth/oidc/callback",
        params={"state": url.query["state"], "error": "access_denied"},
        allow_redirects=False,
    )
    assert resp.status == HTTPStatus.FOUND

    step = await _continue(client, flow_id)

    assert step["reason"] == "access_denied"


async def test_login_expired(
    client: TestClient,
    setup_integration: MockConfigEntry,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test a sign in that took too long is aborted."""
    flow_id, url = await _start(client, setup_integration)
    freezer.tick(11 * 60)
    await client.get(
        "/auth/oidc/callback",
        params={"state": url.query["state"], "code": "the-code"},
        allow_redirects=False,
    )

    step = await _continue(client, flow_id)

    assert step["reason"] == "login_expired"


async def test_continue_before_callback(
    client: TestClient, setup_integration: MockConfigEntry
) -> None:
    """Test progressing the flow before the callback keeps waiting."""
    flow_id, _ = await _start(client, setup_integration)

    step = await _continue(client, flow_id)

    assert step["type"] == "external"


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({}, id="no_state"),
        pytest.param({"state": "unknown.state", "code": "x"}, id="unknown_flow"),
    ],
)
async def test_callback_invalid_state(
    client: TestClient, setup_integration: MockConfigEntry, params: dict[str, str]
) -> None:
    """Test the callback refuses a state that names no waiting flow."""
    resp = await client.get("/auth/oidc/callback", params=params)

    assert resp.status == HTTPStatus.BAD_REQUEST


async def test_callback_wrong_secret(
    client: TestClient, setup_integration: MockConfigEntry
) -> None:
    """Test the callback refuses a state with the wrong secret."""
    flow_id, _ = await _start(client, setup_integration)

    resp = await client.get(
        "/auth/oidc/callback", params={"state": f"{flow_id}.wrong", "code": "x"}
    )

    assert resp.status == HTTPStatus.BAD_REQUEST
    assert (await _continue(client, flow_id))["type"] == "external"


async def test_callback_only_once(
    client: TestClient,
    setup_integration: MockConfigEntry,
    idp: MockIdentityProvider,
) -> None:
    """Test a repeated callback cannot finish the flow."""
    flow_id, url = await _start(client, setup_integration)
    idp.token_claims = {"nonce": url.query["nonce"]}
    params = {"state": url.query["state"], "code": "the-code"}
    await client.get("/auth/oidc/callback", params=params, allow_redirects=False)

    resp = await client.get("/auth/oidc/callback", params=params)

    assert resp.status == HTTPStatus.BAD_REQUEST
    assert (await _continue(client, flow_id))["reason"] == "not_approved"


@pytest.mark.usefixtures("local_auth")
async def test_callback_ignores_other_providers(client: TestClient) -> None:
    """Test the callback does not feed input to flows of other providers."""
    resp = await client.post(
        "/auth/login_flow",
        json={
            "client_id": CLIENT_ID,
            "handler": ["homeassistant", None],
            "redirect_uri": CLIENT_REDIRECT_URI,
        },
    )
    flow_id = (await resp.json())["flow_id"]

    resp = await client.get(
        "/auth/oidc/callback", params={"state": f"{flow_id}.x", "code": "x"}
    )

    assert resp.status == HTTPStatus.BAD_REQUEST
