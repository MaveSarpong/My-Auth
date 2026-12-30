import asyncio
import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import bcrypt
from argon2 import PasswordHasher
from argon2.exceptions import (
    HashingError,
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

_argon2 = PasswordHasher()
_DUMMY_HASH = _argon2.hash("no such user")


class Busy(Exception):
    """No capacity for password work right now: the queue is full or memory ran out."""


def _verify(password: str, stored: str | None) -> bool:
    if stored is not None and stored.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            # bcrypt only ever used the first 72 bytes; newer versions insist on it.
            return bcrypt.checkpw(password.encode()[:72], stored.encode())
        except ValueError:
            return False
    try:
        # With no stored hash, do the same work anyway so that response time
        # does not reveal which emails have accounts.
        return _argon2.verify(stored or _DUMMY_HASH, password) and stored is not None
    except (InvalidHashError, VerifyMismatchError):
        return False
    except VerificationError as exc:
        # Argon2 itself failed, usually for lack of memory. That says nothing
        # about the password, so it must not be reported as a wrong one.
        raise Busy from exc


def _hash(password: str) -> str:
    try:
        return _argon2.hash(password)
    except HashingError as exc:
        raise Busy from exc


def needs_upgrade(stored: str) -> bool:
    return not stored.startswith("$argon2") or _argon2.check_needs_rehash(stored)


class Passwords:
    """Runs slow hashing off the event loop, with a limit on how much can queue."""

    def __init__(self, workers: int | None = None, max_pending: int | None = None) -> None:
        workers = workers or os.cpu_count() or 1
        self._executor = ThreadPoolExecutor(workers)
        self._max_pending = max_pending or workers * 8
        self._pending = 0

    async def hash(self, password: str) -> str:
        result: str = await self._run(_hash, password)
        return result

    async def verify(self, password: str, stored: str | None) -> bool:
        result: bool = await self._run(_verify, password, stored)
        return result

    async def _run(self, work: Callable[..., Any], *args: str | None) -> Any:
        if self._pending >= self._max_pending:
            raise Busy
        self._pending += 1
        try:
            return await asyncio.get_running_loop().run_in_executor(self._executor, work, *args)
        finally:
            self._pending -= 1

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
