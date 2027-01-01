import asyncio
from collections import deque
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

from myauth_server.environment import password_workers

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
    """Runs slow hashing off the event loop, sharing the workers fairly.

    When all workers are busy, projects take turns. A project flooded with logins
    fills only its own queue, and the others wait for one turn, not for the flood.
    """

    def __init__(self, workers: int | None = None, max_waiting: int = 16) -> None:
        workers = workers or password_workers()
        self._executor = ThreadPoolExecutor(workers)
        self._free = workers
        self._max_waiting = max_waiting  # per project
        # Only projects with someone waiting. The first one has the next turn.
        self._queues: dict[str, deque[asyncio.Future[None]]] = {}

    async def hash(self, project: str, password: str) -> str:
        result: str = await self._run(project, _hash, password)
        return result

    async def verify(self, project: str, password: str, stored: str | None) -> bool:
        result: bool = await self._run(project, _verify, password, stored)
        return result

    async def _run(self, project: str, work: Callable[..., Any], *args: str | None) -> Any:
        await self._wait_for_turn(project)
        try:
            return await asyncio.get_running_loop().run_in_executor(self._executor, work, *args)
        finally:
            self._give_next_turn()

    async def _wait_for_turn(self, project: str) -> None:
        if self._free:
            self._free -= 1
            return
        queue = self._queues.setdefault(project, deque())
        if len(queue) >= self._max_waiting:
            raise Busy
        turn = asyncio.get_running_loop().create_future()
        queue.append(turn)
        try:
            await turn
        except asyncio.CancelledError:
            if not turn.cancelled():  # the turn came just as the caller gave up
                self._give_next_turn()
            raise

    def _give_next_turn(self) -> None:
        while self._queues:
            project = next(iter(self._queues))
            queue = self._queues.pop(project)
            turn = queue.popleft()
            if queue:
                self._queues[project] = queue  # back of the line
            if not turn.done():  # skip callers that gave up
                turn.set_result(None)
                return
        self._free += 1

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
