import asyncio

import bcrypt
import pytest
from argon2.exceptions import HashingError, VerificationError
from myauth_db import SetupError
from myauth_server import passwords as passwords_module
from myauth_server.environment import password_workers
from myauth_server.passwords import Busy, Passwords, needs_upgrade


async def test_argon2_and_bcrypt_hashes_verify() -> None:
    passwords = Passwords()
    new = await passwords.hash("shop", "correct horse")
    old = bcrypt.hashpw(b"correct horse", bcrypt.gensalt(4)).decode()
    for stored in (new, old):
        assert await passwords.verify("shop", "correct horse", stored)
        assert not await passwords.verify("shop", "wrong", stored)
    assert needs_upgrade(old)
    assert not needs_upgrade(new)
    passwords.close()


async def test_unusable_hashes_never_verify() -> None:
    passwords = Passwords()
    for stored in (None, "", "plaintext", "$2b$broken"):
        assert not await passwords.verify("shop", "plaintext", stored)
    assert not await passwords.verify("shop", "no such user", None)
    passwords.close()


async def test_excess_work_is_refused_and_capacity_recovers() -> None:
    passwords = Passwords(workers=1, max_waiting=1)
    results = await asyncio.gather(
        *(passwords.hash("shop", "pw") for _ in range(5)), return_exceptions=True
    )
    assert sum(isinstance(result, Busy) for result in results) == 3
    assert (await passwords.hash("shop", "pw")).startswith("$argon2id$")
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
        await passwords.verify("shop", "pw", "$argon2id$stored")
    with pytest.raises(Busy):
        await passwords.hash("shop", "pw")
    passwords.close()


async def test_a_flooded_project_does_not_hold_up_another() -> None:
    passwords = Passwords(workers=1, max_waiting=5)
    finished: list[str] = []

    async def log_in(project: str) -> None:
        await passwords.hash(project, "pw")
        finished.append(project)

    async with asyncio.TaskGroup() as tasks:
        for _ in range(6):  # one runs, five wait: the shop's queue is now full
            tasks.create_task(log_in("shop"))
        await asyncio.sleep(0)
        tasks.create_task(log_in("blog"))
    assert finished.index("blog") <= 2
    passwords.close()


async def test_giving_up_while_waiting_does_not_lose_a_worker() -> None:
    passwords = Passwords(workers=1)
    tasks = [asyncio.create_task(passwords.hash("shop", "pw")) for _ in range(4)]
    await asyncio.sleep(0)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    async with asyncio.timeout(5):
        assert await passwords.hash("shop", "pw")
    passwords.close()


def test_the_number_of_workers_can_be_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MYAUTH_PASSWORD_WORKERS", "3")
    assert password_workers() == 3
    for wrong in ("0", "-1", "many"):
        monkeypatch.setenv("MYAUTH_PASSWORD_WORKERS", wrong)
        with pytest.raises(SetupError, match="MYAUTH_PASSWORD_WORKERS"):
            password_workers()
