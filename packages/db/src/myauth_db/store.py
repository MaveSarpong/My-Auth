"""Every query the server runs against one tenant's database.

Column names come from UsersTable, which only holds validated, quoted identifiers.
All values are bound parameters.
"""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import asyncpg

from myauth_db.users_table import UsersTable

ACQUIRE_SECONDS = 2


class DuplicateEmail(Exception):
    pass


@dataclass(frozen=True)
class User:
    id: str
    password_hash: str | None
    is_active: bool


@dataclass(frozen=True)
class Session:
    id: str
    user_id: str
    refresh_token: str


def _digest(token: str) -> bytes:
    # A fast hash is fine here: the token is 256 random bits, not a password.
    return hashlib.sha256(token.encode()).digest()


class Store:
    def __init__(self, pool: Any, users: UsersTable, refresh_ttl: timedelta) -> None:
        self._pool = pool
        self._users = users
        self._refresh_ttl = refresh_ttl

    def _connection(self) -> Any:
        """All queries go through here. If every connection is stuck, for example
        because the database is frozen, callers fail soon instead of piling up."""
        return self._pool.acquire(timeout=ACQUIRE_SECONDS)

    async def find_user_by_email(self, email: str) -> User | None:
        u = self._users
        # We store lowercase, but existing rows may be mixed case. Trying both
        # spellings keeps the tenant's plain index on email usable.
        async with self._connection() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT {u.id}::text AS id, {u.password_hash or "NULL"} AS password_hash,
                       {f"coalesce({u.is_active}, false)" if u.is_active else "true"} AS is_active
                FROM {u.table} WHERE {u.email} = ANY($1::text[])
                ORDER BY {u.email} = $2::text DESC LIMIT 1
                """,  # noqa: S608
                [email, email.lower()],
                email,
            )
        return User(**row) if row else None

    async def create_user(self, email: str, password_hash: str) -> str:
        u = self._users
        if await self.find_user_by_email(email):
            raise DuplicateEmail
        values: dict[str, object] = {u.email: email.lower()}
        if u.password_hash:
            values[u.password_hash] = password_hash
        if u.generate_id:
            values[u.id] = uuid.uuid4()
        if u.email_verified:
            values[u.email_verified] = False
        if u.is_active:
            values[u.is_active] = True
        placeholders = ", ".join(f"${n}" for n in range(1, len(values) + 1))
        try:
            async with self._connection() as conn:
                user_id: str = await conn.fetchval(
                    f"INSERT INTO {u.table} ({', '.join(values)}) VALUES ({placeholders}) "  # noqa: S608
                    f"RETURNING {u.id}::text",
                    *values.values(),
                )
        except asyncpg.UniqueViolationError:
            raise DuplicateEmail from None
        return user_id

    async def replace_password_hash(self, user_id: str, old: str, new: str) -> None:
        """Does nothing if the password changed since `old` was read."""
        u = self._users
        async with self._connection() as conn:
            await conn.execute(
                f"UPDATE {u.table} SET {u.password_hash} = $1 "  # noqa: S608
                f"WHERE {u.id} = $2::text::{u.id_type} AND {u.password_hash} = $3",
                new,
                user_id,
                old,
            )

    async def start_session(self, user_id: str) -> Session:
        async with self._connection() as conn, conn.transaction():
            session_id = await conn.fetchval(
                "INSERT INTO myauth.sessions (user_id, expires_at) "
                "VALUES ($1, now() + $2::interval) RETURNING id::text",
                user_id,
                self._refresh_ttl,
            )
            token = await self._add_refresh_token(conn, session_id)
        return Session(session_id, user_id, token)

    async def rotate_session(self, refresh_token: str) -> Session | None:
        """Swap a refresh token for a new one. None means: log in again.

        The UPDATE both checks and claims the token, so two simultaneous requests
        cannot both win. The loser looks like token theft and ends the session.
        """
        digest = _digest(refresh_token)
        async with self._connection() as conn, conn.transaction():
            row = await conn.fetchrow(
                """
                UPDATE myauth.refresh_tokens t SET used_at = now() FROM myauth.sessions s
                WHERE t.token_hash = $1 AND t.used_at IS NULL AND s.id = t.session_id
                  AND s.revoked_at IS NULL AND s.expires_at > now()
                RETURNING s.id::text AS id, s.user_id
                """,
                digest,
            )
            if row is None or not await self._is_active(conn, row["user_id"]):
                await self._revoke(conn, digest)
                return None
            await conn.execute(
                "UPDATE myauth.sessions SET expires_at = now() + $2::interval "
                "WHERE id = $1::text::uuid",
                row["id"],
                self._refresh_ttl,
            )
            token = await self._add_refresh_token(conn, row["id"])
        return Session(row["id"], row["user_id"], token)

    async def end_session(self, refresh_token: str) -> None:
        async with self._connection() as conn:
            await self._revoke(conn, _digest(refresh_token))

    async def _is_active(self, conn: Any, user_id: str) -> bool:
        u = self._users
        active = await conn.fetchval(
            f"SELECT {u.is_active or 'true'} FROM {u.table} "  # noqa: S608
            f"WHERE {u.id} = $1::text::{u.id_type}",
            user_id,
        )
        return active is True

    async def _revoke(self, conn: Any, digest: bytes) -> None:
        await conn.execute(
            """
            UPDATE myauth.sessions SET revoked_at = now() WHERE revoked_at IS NULL
            AND id = (SELECT session_id FROM myauth.refresh_tokens WHERE token_hash = $1)
            """,
            digest,
        )

    async def _add_refresh_token(self, conn: Any, session_id: str) -> str:
        token = secrets.token_urlsafe(32)
        await conn.execute(
            "INSERT INTO myauth.refresh_tokens (token_hash, session_id) "
            "VALUES ($1, $2::text::uuid)",
            _digest(token),
            session_id,
        )
        return token
