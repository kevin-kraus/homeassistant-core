"""Minimal OpenID Connect relying party client."""

import secrets
from typing import Any
from urllib.parse import quote

import aiohttp
import jwt
from yarl import URL

from .const import SUPPORTED_ALGORITHMS

TIMEOUT = aiohttp.ClientTimeout(total=10)


class OIDCError(Exception):
    """Raised when the identity provider cannot be used or answers wrongly."""


class OIDCClient:
    """Talk to one OpenID Connect identity provider."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        issuer: str,
        client_id: str,
        client_secret: str | None,
    ) -> None:
        """Initialize the client."""
        self._session = session
        self._issuer = issuer
        self.client_id = client_id
        self._client_secret = client_secret
        self.metadata: dict[str, Any] = {}
        self._jwks: jwt.PyJWKSet | None = None

    async def async_discover(self) -> None:
        """Fetch the identity provider metadata."""
        metadata = await self._async_get_json(
            f"{self._issuer.rstrip('/')}/.well-known/openid-configuration"
        )
        issuer = metadata.get("issuer")
        if not isinstance(issuer, str) or issuer.rstrip("/") != self._issuer.rstrip(
            "/"
        ):
            raise OIDCError(f"Issuer {issuer} does not match {self._issuer}")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(metadata.get(key), str):
                raise OIDCError(f"Identity provider metadata misses {key}")
        self.metadata = metadata

    def authorize_url(
        self,
        *,
        redirect_uri: str,
        scope: str,
        state: str,
        nonce: str,
        code_challenge: str,
    ) -> str:
        """Return the URL that starts a sign in at the identity provider."""
        return str(
            URL(self.metadata["authorization_endpoint"]).update_query(
                response_type="code",
                client_id=self.client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                state=state,
                nonce=nonce,
                code_challenge=code_challenge,
                code_challenge_method="S256",
            )
        )

    async def async_exchange_code(
        self, code: str, redirect_uri: str, code_verifier: str
    ) -> str:
        """Exchange an authorization code for an ID token."""
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        headers = {}
        methods = self.metadata.get(
            "token_endpoint_auth_methods_supported", ["client_secret_basic"]
        )
        if self._client_secret is None:
            data["client_id"] = self.client_id
        elif "client_secret_basic" in methods:
            # RFC 6749 2.3.1: both parts are form encoded before base64.
            headers["Authorization"] = aiohttp.encode_basic_auth(
                quote(self.client_id, safe=""), quote(self._client_secret, safe="")
            )
        else:
            data["client_id"] = self.client_id
            data["client_secret"] = self._client_secret

        try:
            async with self._session.post(
                self.metadata["token_endpoint"],
                data=data,
                headers=headers,
                timeout=TIMEOUT,
            ) as resp:
                body = await resp.json(content_type=None)
                status = resp.status
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            raise OIDCError(f"Token request failed: {err}") from err

        if status != 200 or not isinstance(body, dict):
            raise OIDCError(f"Token request failed with status {status}")
        if not isinstance(id_token := body.get("id_token"), str):
            raise OIDCError("Token response has no ID token")
        return id_token

    async def async_validate_id_token(
        self, id_token: str, nonce: str
    ) -> dict[str, Any]:
        """Validate an ID token and return its claims."""
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as err:
            raise OIDCError("ID token is malformed") from err
        if (alg := header.get("alg")) not in SUPPORTED_ALGORITHMS:
            raise OIDCError(f"ID token algorithm {alg} is not supported")

        key = await self._async_signing_key(header.get("kid"))
        try:
            claims: dict[str, Any] = jwt.decode(
                id_token,
                key.key,
                algorithms=[alg],
                audience=self.client_id,
                issuer=self.metadata["issuer"],
                leeway=60,
                options={"require": ["iss", "aud", "exp", "iat", "sub"]},
            )
        except jwt.PyJWTError as err:
            raise OIDCError(f"ID token is invalid: {err}") from err

        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise OIDCError("ID token nonce does not match")
        aud = claims["aud"]
        if (
            isinstance(aud, list)
            and len(aud) > 1
            and claims.get("azp") != self.client_id
        ):
            raise OIDCError("ID token is issued to another party")
        if not isinstance(claims["sub"], str) or not claims["sub"]:
            raise OIDCError("ID token has no subject")
        return claims

    async def _async_signing_key(self, kid: str | None) -> jwt.PyJWK:
        """Return the key the ID token was signed with, refetching on rotation."""
        for refresh in (False, True):
            if refresh or self._jwks is None:
                try:
                    self._jwks = jwt.PyJWKSet.from_dict(
                        await self._async_get_json(self.metadata["jwks_uri"])
                    )
                except jwt.PyJWTError as err:
                    raise OIDCError("Identity provider keys are invalid") from err
            keys = [
                key
                for key in self._jwks.keys
                if key.public_key_use in (None, "sig")
                and (kid is None or key.key_id == kid)
            ]
            if len(keys) == 1:
                return keys[0]
        raise OIDCError("No unique signing key for the ID token")

    async def _async_get_json(self, url: str) -> dict[str, Any]:
        """Fetch a JSON object."""
        try:
            async with self._session.get(
                url, raise_for_status=True, timeout=TIMEOUT
            ) as resp:
                data = await resp.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as err:
            raise OIDCError(f"Request to {url} failed: {err}") from err
        if not isinstance(data, dict):
            raise OIDCError(f"Response from {url} is not a JSON object")
        return data
