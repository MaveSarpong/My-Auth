import hashlib
import time
import uuid
from collections.abc import Sequence
from datetime import timedelta

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
)
from jwt.algorithms import OKPAlgorithm

ALGORITHM = "EdDSA"


def generate_key() -> bytes:
    return Ed25519PrivateKey.generate().private_bytes(
        Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()
    )


def _load_key(pem: bytes) -> Ed25519PrivateKey:
    key = load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("the signing key must be an Ed25519 private key")
    return key


class TokenSigner:
    """Signs with one key. `other_keys` are only published and accepted, which is what
    lets a key be replaced while tokens signed with the old one are still in use."""

    def __init__(
        self,
        key_pem: bytes,
        issuer: str,
        audience: str,
        ttl: timedelta,
        other_keys: Sequence[bytes] = (),
    ) -> None:
        self._issuer = issuer
        self._audience = audience
        self.ttl_seconds = int(ttl.total_seconds())
        self._keys: dict[str, Ed25519PrivateKey] = {}
        published = []
        for pem in (key_pem, *other_keys):
            key = _load_key(pem)
            jwk = OKPAlgorithm.to_jwk(key.public_key(), as_dict=True)
            # Derived from the key, so the same key always has the same ID.
            key_id = hashlib.sha256(jwk["x"].encode()).hexdigest()[:16]
            if key_id not in self._keys:
                self._keys[key_id] = key
                published.append({**jwk, "kid": key_id, "use": "sig", "alg": ALGORITHM})
        self._signing_id = next(iter(self._keys))
        self.jwks = {"keys": published}

    def issue(self, user_id: str, session_id: str) -> str:
        now = int(time.time())
        claims = {
            "iss": self._issuer,
            "aud": self._audience,
            "sub": user_id,
            "sid": session_id,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + self.ttl_seconds,
        }
        key = self._keys[self._signing_id]
        return jwt.encode(claims, key, algorithm=ALGORITHM, headers={"kid": self._signing_id})

    def verify(self, token: str) -> tuple[str, str] | None:
        """The user ID and session ID, or None if we did not issue this or it expired."""
        try:
            key = self._keys.get(jwt.get_unverified_header(token).get("kid", ""))
            if key is None:
                return None
            claims = jwt.decode(
                token,
                key.public_key(),
                algorithms=[ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
            )
        except jwt.PyJWTError:
            return None
        return claims["sub"], claims["sid"]
