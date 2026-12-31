import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from myauth_db import SetupError

_NONCE_BYTES = 12


def new_encryption_key() -> str:
    return base64.b64encode(AESGCM.generate_key(256)).decode()


class Encryption:
    """Encrypts secrets before they are stored.

    `label` says what a secret is and who owns it. It must match when decrypting, so
    copying one tenant's encrypted value into another tenant's row does not work.
    """

    def __init__(self, key: str) -> None:
        try:
            raw = base64.b64decode(key, validate=True)
        except binascii.Error:
            raw = b""
        if len(raw) != 32:
            raise SetupError(
                ["the encryption key is not valid; create one: myauth-server new-encryption-key"]
            )
        self._cipher = AESGCM(raw)

    def encrypt(self, secret: str, label: str) -> bytes:
        nonce = os.urandom(_NONCE_BYTES)
        return nonce + self._cipher.encrypt(nonce, secret.encode(), label.encode())

    def decrypt(self, stored: bytes, label: str) -> str:
        nonce, encrypted = stored[:_NONCE_BYTES], stored[_NONCE_BYTES:]
        try:
            return self._cipher.decrypt(nonce, encrypted, label.encode()).decode()
        except InvalidTag:
            raise SetupError(
                [f"could not decrypt {label}: wrong encryption key, or the data was changed"]
            ) from None
