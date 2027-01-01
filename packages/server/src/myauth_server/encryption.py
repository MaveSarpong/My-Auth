import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from myauth_db import SetupError

from myauth_server.environment import require_env

_NONCE_BYTES = 12


def new_encryption_key() -> str:
    return base64.b64encode(AESGCM.generate_key(256)).decode()


def _cipher(key: str) -> AESGCM:
    try:
        raw = base64.b64decode(key, validate=True)
    except binascii.Error:
        raw = b""
    if len(raw) != 32:
        raise SetupError(
            ["the encryption key is not valid; create one: myauth-server new-encryption-key"]
        )
    return AESGCM(raw)


class Encryption:
    """Encrypts secrets before they are stored.

    `label` says what a secret is and who owns it. It must match when decrypting, so
    copying one tenant's encrypted value into another tenant's row does not work.
    """

    def __init__(self, key: str, old_key: str | None = None) -> None:
        """`old_key` can still decrypt, for while the key is being replaced."""
        self._ciphers = [_cipher(value) for value in (key, old_key) if value is not None]

    def encrypt(self, secret: str, label: str) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._ciphers[0].encrypt(nonce, secret.encode(), label.encode())

    def decrypt(self, stored: bytes, label: str) -> str:
        nonce, encrypted = stored[:_NONCE_BYTES], stored[_NONCE_BYTES:]
        for cipher in self._ciphers:
            try:
                return cipher.decrypt(nonce, encrypted, label.encode()).decode()
            except (InvalidTag, ValueError):  # ValueError: too short to be real
                continue
        raise SetupError(
            [f"could not decrypt {label}: wrong encryption key, or the data was changed"]
        )


def encryption_from_env() -> Encryption:
    old_key = os.environ.get("MYAUTH_OLD_ENCRYPTION_KEY") or None
    return Encryption(require_env("MYAUTH_ENCRYPTION_KEY"), old_key)
