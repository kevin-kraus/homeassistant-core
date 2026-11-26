"""Constants for the OpenID Connect integration."""

from datetime import timedelta

DOMAIN = "oidc"

AUTH_PROVIDER_TYPE = "oidc"
CALLBACK_PATH = "/auth/oidc/callback"
LOGIN_TIMEOUT = timedelta(minutes=10)

CONF_ISSUER = "issuer"
CONF_SCOPE = "scope"
CONF_ROLE_CLAIM = "role_claim"
CONF_ADMIN_GROUPS = "admin_groups"
CONF_USER_GROUPS = "user_groups"
CONF_READ_ONLY_GROUPS = "read_only_groups"
CONF_DEFAULT_ROLE = "default_role"
CONF_LINK_ENABLED = "link_enabled"
CONF_LINK_CLAIM = "link_claim"

DEFAULT_SCOPE = "openid profile email"
DEFAULT_ROLE_CLAIM = "groups"
DEFAULT_LINK_CLAIM = "preferred_username"
LINK_CLAIM_OPTIONS = ["preferred_username", "email", "name", "sub"]

# Asymmetric algorithms only; HMAC ID tokens are signed with the client secret.
SUPPORTED_ALGORITHMS = [
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
]
