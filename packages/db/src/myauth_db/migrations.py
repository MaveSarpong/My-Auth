"""Tables we own, kept in a separate `myauth` schema in the tenant's database.

Migrations only ever move forward. Never edit one that has shipped; append.
"""

from collections.abc import Sequence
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
    """
    CREATE TABLE myauth.email_tokens (
        token_hash bytea PRIMARY KEY,
        purpose text NOT NULL,
        user_id text NOT NULL,
        -- The link stops working if the user's address changes in the meantime.
        email text NOT NULL,
        expires_at timestamptz NOT NULL
    );
    CREATE INDEX ON myauth.email_tokens (user_id);
    """,
    # These let cleanup find old rows without reading whole tables.
    """
    CREATE INDEX ON myauth.sessions (coalesce(revoked_at, expires_at));
    CREATE INDEX ON myauth.refresh_tokens (used_at);
    CREATE INDEX ON myauth.email_tokens (expires_at);
    """,
    """
    CREATE TABLE myauth.audit_log (
        id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        at timestamptz NOT NULL DEFAULT now(),
        event text NOT NULL,
        user_id text,  -- empty if the email typed in has no account
        address text NOT NULL
    );
    CREATE INDEX ON myauth.audit_log (user_id, at);
    CREATE INDEX ON myauth.audit_log (at);
    """,
]

_LOCK_ID = 7239105518  # arbitrary; stops two migrate runs from overlapping


async def _applied(conn: Any, schema: str) -> int:
    if await conn.fetchval("SELECT to_regclass($1)", f"{schema}.migrations") is None:
        return 0
    count: int = await conn.fetchval(f"SELECT count(*) FROM {schema}.migrations")  # noqa: S608
    return count


async def pending_migrations(conn: Any) -> int:
    return len(MIGRATIONS) - await _applied(conn, "myauth")


async def migrate(conn: Any, migrations: Sequence[str] = MIGRATIONS, schema: str = "myauth") -> int:
    """Apply what is missing, all or nothing. Returns how many were applied.

    `schema` goes straight into SQL, so it must never come from a tenant.
    """
    async with conn.transaction():
        await conn.execute("SELECT pg_advisory_xact_lock($1)", _LOCK_ID)
        await conn.execute(
            f"""
            CREATE SCHEMA IF NOT EXISTS {schema};
            CREATE TABLE IF NOT EXISTS {schema}.migrations (
                version int PRIMARY KEY,
                applied_at timestamptz NOT NULL DEFAULT now()
            );
            """
        )
        done = await _applied(conn, schema)
        for version, sql in enumerate(migrations[done:], start=done + 1):
            await conn.execute(sql)
            await conn.execute(
                f"INSERT INTO {schema}.migrations (version) VALUES ($1)",  # noqa: S608
                version,
            )
    return max(0, len(migrations) - done)
