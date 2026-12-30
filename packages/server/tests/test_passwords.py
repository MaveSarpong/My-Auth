import asyncio

import bcrypt
import pytest
from argon2.exceptions import HashingError, VerificationError
from myauth_server import passwords as passwords_module
from myauth_server.passwords import Busy, Passwords, needs_upgrade


async def test_argon2_and_bcrypt_hashes_verify() -> None:
    passwords = Passwords()
    new = await passwords.hash("correct horse")
    old = bcrypt.hashpw(b"correct horse", bcrypt.gensalt(4)).decode()
    for stored in (new, old):
        assert await passwords.verify("correct horse", stored)
        assert not await passwords.verify("wrong", stored)
    assert needs_upgrade(old)
    assert not needs_upgrade(new)
    passwords.close()


async def test_unusable_hashes_never_verify() -> None:
    passwords = Passwords()
    for stored in (None, "", "plaintext", "$2b$broken"):
        assert not await passwords.verify("plaintext", stored)
    assert not await passwords.verify("no such user", None)
    passwords.close()


async def test_excess_work_is_refused_and_capacity_recovers() -> None:
    passwords = Passwords(workers=1, max_pending=2)
    results = await asyncio.gather(
        *(passwords.hash("pw") for _ in range(5)), return_exceptions=True
    )
    assert sum(isinstance(result, Busy) for result in results) == 3
    assert (await passwords.hash("pw")).startswith("$argon2id$")
    passwords.close()


async def test_running_out_of_memory_is_not_a_wrong_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class OutOfMemory:
        def hash(self, *_: str) -> str:
            raise HashingError("Memory allocation error")

        def verify(self, *_: str) -> bool:
            raise VerificationError("Memory allocation error")

    monkeypatch.setattr(passwords_module, "_argon2", OutOfMemory())
    passwords = Passwords(workers=1)
    with pytest.raises(Busy):
        await passwords.verify("pw", "$argon2id$stored")
    with pytest.raises(Busy):
        await passwords.hash("pw")
    passwords.close()
