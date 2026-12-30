import asyncio
import logging
import time
from dataclasses import dataclass

import httpx
import jwt

logger = logging.getLogger(__name__)

REFETCH_SECONDS = 300
# Minimum gap between fetches, so made-up key IDs cannot flood the auth server.
RETRY_SECONDS = 5


class InvalidToken(Exception):
    """The caller must log in again or refresh."""


class AuthUnavailable(Exception):
    """No public keys yet, so no token can be checked."""


@dataclass(frozen=True)
class User:
    id: str
    session_id: str


class Verifier:
    """Checks access tokens using the auth server's public keys, which it caches.

    If the auth server goes down, the cached keys stay in use.
    """

    def __init__(
        self,
        issuer: str,
        project: str,
        jwks_url: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._issuer = issuer
        self._project = project
        self._jwks_url = jwks_url or issuer.rstrip("/") + "/.well-known/jwks.json"
        self._transport = transport
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at = float("-inf")
        self._tried_at = float("-inf")
        self._lock = asyncio.Lock()

    async def verify(self, token: str) -> User:
        try:
            key = await self._find_key(jwt.get_unverified_header(token).get("kid", ""))
            claims = jwt.decode(
                token,
                key,
                algorithms=["EdDSA"],  # never trust the algorithm named in the token
                audience=self._project,
                issuer=self._issuer,
                leeway=10,  # seconds of clock difference to tolerate
                options={"require": ["exp", "iss", "aud", "sub", "sid"]},
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken from exc
        return User(id=claims["sub"], session_id=claims["sid"])

    async def _find_key(self, key_id: str) -> jwt.PyJWK:
        fresh = time.monotonic() - self._fetched_at < REFETCH_SECONDS
        # While one request refetches, the others carry on with the key they have.
        if key_id in self._keys and (fresh or self._lock.locked()):
            return self._keys[key_id]

        async with self._lock:
            if time.monotonic() - self._tried_at >= RETRY_SECONDS:
                await self._fetch_keys()

        if not self._keys:
            raise AuthUnavailable
        if key_id not in self._keys:
            raise InvalidToken
        return self._keys[key_id]

    async def _fetch_keys(self) -> None:
        self._tried_at = time.monotonic()
        try:
            async with httpx.AsyncClient(timeout=2, transport=self._transport) as client:
                response = await client.get(self._jwks_url)
            response.raise_for_status()
            keys = jwt.PyJWKSet.from_dict(response.json()).keys
        except (httpx.HTTPError, ValueError, AttributeError, jwt.PyJWTError) as exc:
            logger.warning("could not fetch public keys: %s", type(exc).__name__)
            return
        self._keys = {key.key_id: key for key in keys if key.key_id}
        self._fetched_at = time.monotonic()
