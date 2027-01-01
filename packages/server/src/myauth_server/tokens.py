import hashlib
import time
import uuid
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


class TokenSigner:
    def __init__(self, key_pem: bytes, issuer: str, audience: str, ttl: timedelta) -> None:
        key = load_pem_private_key(key_pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("the signing key must be an Ed25519 private key")
        self._key = key
        self._issuer = issuer
        self._audience = audience
        self.ttl_seconds = int(ttl.total_seconds())

        jwk = OKPAlgorithm.to_jwk(key.public_key(), as_dict=True)
        # Derived from the key, so the same key always has the same ID.
        self._kid = hashlib.sha256(jwk["x"].encode()).hexdigest()[:16]
        self.jwks = {"keys": [{**jwk, "kid": self._kid, "use": "sig", "alg": ALGORITHM}]}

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
        return jwt.encode(claims, self._key, algorithm=ALGORITHM, headers={"kid": self._kid})

    def verify(self, token: str) -> tuple[str, str] | None:
        """The user ID and session ID, or None if we did not issue this or it expired."""
        try:
            claims = jwt.decode(
                token,
                self._key.public_key(),
                algorithms=[ALGORITHM],
                audience=self._audience,
                issuer=self._issuer,
            )
        except jwt.PyJWTError:
            return None
        return claims["sub"], claims["sid"]
