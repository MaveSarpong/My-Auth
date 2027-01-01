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
CLEANUP_BATCH = 1000
# Addresses are personal data, so they are not kept forever.
AUDIT_KEPT = timedelta(days=90)


class DuplicateEmail(Exception):
    pass


@dataclass(frozen=True)
class User:
    id: str
    email: str
    password_hash: str | None
    is_active: bool
    email_verified: bool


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
        return await self._find_user(
            f"{u.email} = ANY($1::text[]) ORDER BY {u.email} = $2::text DESC LIMIT 1",
            [email, email.lower()],
            email,
        )

    async def find_user_by_id(self, user_id: str) -> User | None:
        u = self._users
        return await self._find_user(f"{u.id} = $1::text::{u.id_type}", user_id)

    async def _find_user(self, condition: str, *values: object) -> User | None:
        u = self._users
        async with self._connection() as conn:
            row = await conn.fetchrow(
                f"""
                SELECT {u.id}::text AS id, {u.password_hash or "NULL"} AS password_hash,
                       {u.email}::text AS email,
                       {f"coalesce({u.is_active}, false)" if u.is_active else "true"} AS is_active,
                       {f"coalesce({u.email_verified}, false)" if u.email_verified else "false"}
                           AS email_verified
                FROM {u.table} WHERE {condition}
                """,  # noqa: S608
                *values,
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

    async def change_password(self, user_id: str, old: str, new: str, current_session: str) -> bool:
        """Also ends every other session. False if the password just changed elsewhere."""
        u = self._users
        async with self._connection() as conn, conn.transaction():
            changed = await conn.fetchval(
                f"UPDATE {u.table} SET {u.password_hash} = $1 "  # noqa: S608
                f"WHERE {u.id} = $2::text::{u.id_type} AND {u.password_hash} = $3 RETURNING true",
                new,
                user_id,
                old,
            )
            if not changed:
                return False
            await conn.execute(
                "UPDATE myauth.sessions SET revoked_at = now() "
                "WHERE user_id = $1 AND id <> $2::text::uuid AND revoked_at IS NULL",
                user_id,
                current_session,
            )
            # A reset link sent earlier must not be able to undo this.
            await conn.execute("DELETE FROM myauth.email_tokens WHERE user_id = $1", user_id)
        return True

    async def clean_up(self) -> None:
        """Delete rows that no longer do anything, a batch at a time."""
        # Sessions stay a day longer, in case a refresh is still using one.
        await self._delete_batches(
            "myauth.sessions",
            "id",
            "coalesce(revoked_at, expires_at) < now() - interval '1 day'",
        )
        # Used refresh tokens are how theft is noticed: the real user comes back with
        # one. So they are kept for as long as that token would have been valid.
        await self._delete_batches(
            "myauth.refresh_tokens",
            "token_hash",
            "used_at < now() - $1::interval",
            self._refresh_ttl,
        )
        await self._delete_batches("myauth.email_tokens", "token_hash", "expires_at < now()")
        await self._delete_batches(
            "myauth.audit_log", "id", "at < now() - $1::interval", AUDIT_KEPT
        )

    async def _delete_batches(self, table: str, key: str, condition: str, *values: object) -> None:
        sql = (
            # An array, not IN (...), or Postgres reads the whole table for every batch.
            f"DELETE FROM {table} WHERE {key} = ANY(ARRAY("  # noqa: S608
            f"SELECT {key} FROM {table} WHERE {condition} LIMIT {CLEANUP_BATCH}))"
        )
        deleted = CLEANUP_BATCH
        while deleted == CLEANUP_BATCH:
            # The connection goes back after each batch, so logins can use it.
            async with self._connection() as conn:
                result: str = await conn.execute(sql, *values)
            deleted = int(result.removeprefix("DELETE "))

    async def record(self, event: str, user_id: str | None, address: str) -> None:
        async with self._connection() as conn:
            await self._record(conn, event, user_id, address)

    async def _record(self, conn: Any, event: str, user_id: str | None, address: str) -> None:
        await conn.execute(
            "INSERT INTO myauth.audit_log (event, user_id, address) VALUES ($1, $2, $3)",
            event,
            user_id,
            address,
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

    async def rotate_session(self, refresh_token: str, address: str) -> Session | None:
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
                user_id = await self._revoke(conn, digest)
                if user_id:
                    event = "token_reused" if row is None else "user_inactive"
                    await self._record(conn, event, user_id, address)
                return None
            await conn.execute(
                "UPDATE myauth.sessions SET expires_at = now() + $2::interval "
                "WHERE id = $1::text::uuid",
                row["id"],
                self._refresh_ttl,
            )
            token = await self._add_refresh_token(conn, row["id"])
        return Session(row["id"], row["user_id"], token)

    async def end_session(self, refresh_token: str) -> str | None:
        """Returns the user's ID, or None if there was no live session to end."""
        async with self._connection() as conn:
            return await self._revoke(conn, _digest(refresh_token))

    async def create_email_token(self, user: User, purpose: str, ttl: timedelta) -> str:
        token = secrets.token_urlsafe(32)
        async with self._connection() as conn:
            await conn.execute(
                "INSERT INTO myauth.email_tokens (token_hash, purpose, user_id, email, expires_at) "
                "VALUES ($1, $2, $3, $4, now() + $5::interval)",
                _digest(token),
                purpose,
                user.id,
                user.email,
                ttl,
            )
        return token

    async def verify_email(self, token: str) -> str | None:
        """Returns the user's ID, or None if the token is not valid."""
        async with self._connection() as conn, conn.transaction():
            used = await self._use_email_token(conn, token, "verify")
            return used[0] if used else None

    async def reset_password(self, token: str, password_hash: str) -> tuple[str, str] | None:
        """Returns the user's ID and email, or None if the token is not valid."""
        async with self._connection() as conn, conn.transaction():
            used = await self._use_email_token(conn, token, "reset", password_hash)
            if used is None:
                return None
            # Whoever knew the old password must not stay signed in.
            await conn.execute(
                "UPDATE myauth.sessions SET revoked_at = now() "
                "WHERE user_id = $1 AND revoked_at IS NULL",
                used[0],
            )
            return used

    async def _use_email_token(
        self, conn: Any, token: str, purpose: str, password_hash: str | None = None
    ) -> tuple[str, str] | None:
        """Both kinds of link prove that the user owns the address, so both verify it."""
        u = self._users
        row = await conn.fetchrow(
            "DELETE FROM myauth.email_tokens "
            "WHERE token_hash = $1 AND purpose = $2 AND expires_at > now() "
            "RETURNING user_id, email",
            _digest(token),
            purpose,
        )
        if row is None:
            return None
        user_id, email = row["user_id"], row["email"]
        updated = await conn.fetchval(
            f"UPDATE {u.table} SET {u.email_verified} = true, "  # noqa: S608
            f"{u.password_hash} = coalesce($3, {u.password_hash}) "
            f"WHERE {u.id} = $1::text::{u.id_type} AND {u.email} = $2 RETURNING true",
            user_id,
            email,
            password_hash,
        )
        # Other links sent to this user are now out of date.
        await conn.execute("DELETE FROM myauth.email_tokens WHERE user_id = $1", user_id)
        return (user_id, email) if updated else None

    async def _is_active(self, conn: Any, user_id: str) -> bool:
        u = self._users
        active = await conn.fetchval(
            f"SELECT {u.is_active or 'true'} FROM {u.table} "  # noqa: S608
            f"WHERE {u.id} = $1::text::{u.id_type}",
            user_id,
        )
        return active is True

    async def _revoke(self, conn: Any, digest: bytes) -> str | None:
        user_id: str | None = await conn.fetchval(
            """
            UPDATE myauth.sessions SET revoked_at = now()
            WHERE revoked_at IS NULL AND expires_at > now()
            AND id = (SELECT session_id FROM myauth.refresh_tokens WHERE token_hash = $1)
            RETURNING user_id
            """,
            digest,
        )
        return user_id

    async def _add_refresh_token(self, conn: Any, session_id: str) -> str:
        token = secrets.token_urlsafe(32)
        await conn.execute(
            "INSERT INTO myauth.refresh_tokens (token_hash, session_id) "
            "VALUES ($1, $2::text::uuid)",
            _digest(token),
            session_id,
        )
        return token
