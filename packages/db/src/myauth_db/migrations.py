"""Tables we own, kept in a separate `myauth` schema in the tenant's database.

Migrations only ever move forward. Never edit one that has shipped; append.
"""

from typing import Any

MIGRATIONS: list[str] = [
    """
    CREATE TABLE myauth.sessions (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
        -- Text, with no foreign key, because tenants' ID types differ.
        user_id text NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now(),
        expires_at timestamptz NOT NULL,
        revoked_at timestamptz
    );
    CREATE INDEX ON myauth.sessions (user_id);

    CREATE TABLE myauth.refresh_tokens (
        token_hash bytea PRIMARY KEY,
        session_id uuid NOT NULL REFERENCES myauth.sessions ON DELETE CASCADE,
        created_at timestamptz NOT NULL DEFAULT now(),
        used_at timestamptz
    );
    CREATE INDEX ON myauth.refresh_tokens (session_id);
    """,
]

_LOCK_ID = 7239105518  # arbitrary; stops two migrate runs from overlapping


async def _applied(conn: Any) -> int:
    if await conn.fetchval("SELECT to_regclass('myauth.migrations')") is None:
        return 0
    count: int = await conn.fetchval("SELECT count(*) FROM myauth.migrations")
    return count


async def pending_migrations(conn: Any) -> int:
    return len(MIGRATIONS) - await _applied(conn)


async def migrate(conn: Any) -> int:
    """Apply what is missing, all or nothing. Returns how many were applied."""
    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
        await conn.execute(
            """
            CREATE SCHEMA IF NOT EXISTS myauth;
            CREATE TABLE IF NOT EXISTS myauth.migrations (
                version int PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT now()
            );
            """
        )
        done = await _applied(conn)
        for version, sql in enumerate(MIGRATIONS[done:], start=done + 1):
            await conn.execute(sql)
            await conn.execute("INSERT INTO myauth.migrations (version) VALUES ($1)", version)
    return max(0, len(MIGRATIONS) - done)
