import asyncio
import logging
import time
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from myauth_config import AuthConfig
from myauth_db import SetupError, Store, check_database, open_pool
from redis.asyncio import Redis

from myauth_server.limits import Limiter
from myauth_server.tokens import TokenSigner

logger = logging.getLogger(__name__)

# After a failed connection, fail at once for this long instead of trying again.
RETRY_SECONDS = 5
CLEANUP_SECONDS = 60 * 60


class Project:
    """What belongs to one project alone: its keys, limits and database connections."""

    def __init__(
        self,
        config: AuthConfig,
        database_url: str,
        key_pem: bytes,
        issuer: str,
        redis: Redis,
        max_connections: int = 10,
        other_keys: Sequence[bytes] = (),
    ) -> None:
        self.config = config
        self._issuer = issuer
        self.set_keys(key_pem, other_keys)
        self.limiter = Limiter(redis, config.project)
        self._database_url = database_url
        self._max_connections = max_connections
        self._pool: Any = None
        self._store: Store | None = None
        self._cleanup: asyncio.Task[None] | None = None
        self._failed_at = float("-inf")
        self._lock = asyncio.Lock()

    def set_keys(self, key_pem: bytes, other_keys: Sequence[bytes]) -> None:
        """Changes keys without disturbing requests or database connections."""
        ttl = timedelta(minutes=self.config.tokens.access_ttl_minutes)
        self.signer = TokenSigner(key_pem, self._issuer, self.config.project, ttl, other_keys)

    async def store(self) -> Store:
        """The project's database, connected on first use."""
        if self._store:
            return self._store
        async with self._lock:  # so that simultaneous first requests open one pool
            if self._store:
                return self._store
            if time.monotonic() - self._failed_at < RETRY_SECONDS:
                raise SetupError(["the database failed a moment ago"])
            try:
                self._store = await self._connect()
                self._cleanup = asyncio.create_task(self._clean_up_regularly(self._store))
            except Exception:
                self._failed_at = time.monotonic()
                raise
            return self._store

    async def _connect(self) -> Store:
        pool = await open_pool(self._database_url, self._max_connections)
        try:
            async with pool.acquire() as conn:
                users = await check_database(conn, self.config)
        except BaseException:
            await pool.close()
            raise
        self._pool = pool
        return Store(pool, users, timedelta(days=self.config.tokens.refresh_ttl_days))

    async def _clean_up_regularly(self, store: Store) -> None:
        while True:
            try:
                await store.clean_up()
            except Exception as exc:
                # Nothing depends on this. The next round will catch up.
                logger.warning("%s: cleanup failed: %s", self.config.project, type(exc).__name__)
            await asyncio.sleep(CLEANUP_SECONDS)

    async def close(self) -> None:
        async with self._lock:
            if self._cleanup:
                self._cleanup.cancel()
                await asyncio.gather(self._cleanup, return_exceptions=True)
            if self._pool:
                await self._pool.close()
