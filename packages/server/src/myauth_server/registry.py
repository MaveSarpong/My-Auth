"""The control database: which tenants exist, and how to reach them.

It never holds users. Those stay in each tenant's own database.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import asyncpg
from myauth_config import AuthConfig
from myauth_db import SetupError

from myauth_server.encryption import Encryption
from myauth_server.tokens import generate_key

SCHEMA = "myauth_control"

# Same rule as the tenant migrations: never edit one that has shipped; append.
MIGRATIONS = [
    """
    CREATE TABLE myauth_control.tenants (
        project text PRIMARY KEY,
        config jsonb NOT NULL,
        database_url bytea NOT NULL,  -- encrypted
        signing_key bytea NOT NULL,   -- encrypted
        active boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now()
    );
    """,
    """
    CREATE TABLE myauth_control.signing_keys (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        project text NOT NULL REFERENCES myauth_control.tenants ON DELETE CASCADE,
        key bytea NOT NULL,  -- encrypted
        signs_from timestamptz NOT NULL
    );
    CREATE INDEX ON myauth_control.signing_keys (project);
    INSERT INTO myauth_control.signing_keys (project, key, signs_from)
        SELECT project, signing_key, created_at FROM myauth_control.tenants;
    ALTER TABLE myauth_control.tenants DROP COLUMN signing_key;
    """,
]

# A new key is published this long before it signs anything, so that every server and
# app has seen it by then.
PUBLISH_FIRST = timedelta(minutes=10)
# A replaced key stays valid until its last tokens have expired. Access tokens last an
# hour at most; the rest is a margin.
KEEP_REPLACED = timedelta(minutes=65)


@dataclass(frozen=True)
class Tenant:
    config: AuthConfig
    active: bool
    database_url: str = field(repr=False)  # kept out of logs and error messages
    signing_keys: tuple[bytes, ...] = field(repr=False)  # the first one signs


class Registry:
    def __init__(self, pool: Any, encryption: Encryption) -> None:
        self._pool = pool
        self._encryption = encryption

    async def add(self, config: AuthConfig, database_url: str) -> None:
        project = config.project
        try:
            async with self._pool.acquire() as conn, conn.transaction():
                await conn.execute(
                    "INSERT INTO myauth_control.tenants (project, config, database_url) "
                    "VALUES ($1, $2, $3)",
                    project,
                    config.model_dump_json(by_alias=True),
                    self._encryption.encrypt(database_url, f"{project} database URL"),
                )
                await self._add_key(conn, project, timedelta(0))
        except asyncpg.UniqueViolationError:
            raise SetupError([f"project {project} already exists; use: tenants update"]) from None

    async def update(self, config: AuthConfig, database_url: str) -> None:
        """Replaces the config and database URL. Signing keys stay the same."""
        project = config.project
        result = await self._pool.execute(
            "UPDATE myauth_control.tenants SET config = $2, database_url = $3 WHERE project = $1",
            project,
            config.model_dump_json(by_alias=True),
            self._encryption.encrypt(database_url, f"{project} database URL"),
        )
        _require_match(result, project)

    async def set_active(self, project: str, active: bool) -> None:
        result = await self._pool.execute(
            "UPDATE myauth_control.tenants SET active = $2 WHERE project = $1", project, active
        )
        _require_match(result, project)

    async def rotate_key(self, project: str, now: bool) -> None:
        """Gradually, so that nobody notices, or `now`, because the key has leaked."""
        async with self._pool.acquire() as conn, conn.transaction():
            # Locks the project, so that two rotations cannot run at once.
            result = await conn.execute(
                "SELECT 1 FROM myauth_control.tenants WHERE project = $1 FOR UPDATE", project
            )
            _require_match(result, project)
            if now:
                await conn.execute(
                    "DELETE FROM myauth_control.signing_keys WHERE project = $1", project
                )
            elif await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM myauth_control.signing_keys "
                "WHERE project = $1 AND signs_from > now() - $2::interval "
                "AND id <> (SELECT min(id) FROM myauth_control.signing_keys WHERE project = $1))",
                project,
                KEEP_REPLACED,
            ):
                raise SetupError(
                    [f"{project} is already changing keys; wait, or use --now if a key leaked"]
                )
            else:
                # Left over from the previous rotation, and no longer used.
                await conn.execute(
                    "DELETE FROM myauth_control.signing_keys WHERE project = $1 AND id <> "
                    "(SELECT max(id) FROM myauth_control.signing_keys WHERE project = $1)",
                    project,
                )
            await self._add_key(conn, project, timedelta(0) if now else PUBLISH_FIRST)

    async def _add_key(self, conn: Any, project: str, delay: timedelta) -> None:
        await conn.execute(
            "INSERT INTO myauth_control.signing_keys (project, key, signs_from) "
            "VALUES ($1, $2, now() + $3::interval)",
            project,
            self._encryption.encrypt(generate_key().decode(), f"{project} signing key"),
            delay,
        )

    async def reencrypt(self) -> int:
        """Encrypts every secret again with the current key. All or nothing."""
        async with self._pool.acquire() as conn, conn.transaction():
            tenants = await conn.fetch(
                "SELECT project, database_url FROM myauth_control.tenants FOR UPDATE"
            )
            for project, secret in tenants:
                await conn.execute(
                    "UPDATE myauth_control.tenants SET database_url = $2 WHERE project = $1",
                    project,
                    self._encrypt_again(secret, f"{project} database URL"),
                )
            keys = await conn.fetch(
                "SELECT id, project, key FROM myauth_control.signing_keys FOR UPDATE"
            )
            for key_id, project, secret in keys:
                await conn.execute(
                    "UPDATE myauth_control.signing_keys SET key = $2 WHERE id = $1",
                    key_id,
                    self._encrypt_again(secret, f"{project} signing key"),
                )
        return len(tenants)

    def _encrypt_again(self, secret: bytes, label: str) -> bytes:
        return self._encryption.encrypt(self._encryption.decrypt(secret, label), label)

    async def get(self, project: str) -> Tenant | None:
        row = await self._pool.fetchrow(
            "SELECT config, active, database_url FROM myauth_control.tenants WHERE project = $1",
            project,
        )
        if row is None:
            return None
        # Ages come from the database, so servers with wrong clocks still agree.
        keys = await self._pool.fetch(
            "SELECT key, now() - signs_from AS age FROM myauth_control.signing_keys "
            "WHERE project = $1 ORDER BY signs_from DESC",
            project,
        )
        return Tenant(
            config=AuthConfig.model_validate_json(row["config"]),
            active=row["active"],
            database_url=self._encryption.decrypt(row["database_url"], f"{project} database URL"),
            signing_keys=tuple(
                self._encryption.decrypt(key, f"{project} signing key").encode()
                for key in _usable_keys([(key["key"], key["age"]) for key in keys])
            ),
        )

    async def list(self) -> list[tuple[str, bool]]:
        rows = await self._pool.fetch(
            "SELECT project, active FROM myauth_control.tenants ORDER BY project"
        )
        return [(row["project"], row["active"]) for row in rows]


def _usable_keys(newest_first: Sequence[tuple[bytes, timedelta]]) -> list[bytes]:
    """The signing key, followed by the others that apps should still accept.

    `age` is how long ago a key started signing. It is negative if that is still to come.
    """
    upcoming = [key for key, age in newest_first if age < timedelta(0)]
    started = [(key, age) for key, age in newest_first if age >= timedelta(0)]
    # Each older key was replaced when the next newer one started signing.
    replaced = [
        key
        for (key, _), (_, replaced_ago) in zip(started[1:], started, strict=False)
        if replaced_ago < KEEP_REPLACED
    ]
    return [started[0][0], *upcoming, *replaced]


def _require_match(result: str, project: str) -> None:
    if result.endswith(" 0"):
        raise SetupError([f"project {project} does not exist"])
