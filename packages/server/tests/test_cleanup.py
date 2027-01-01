import asyncio
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import pytest
from myauth_config import parse_config
from myauth_db import Store, inspect_users_table, migrate, open_pool, store
from myauth_server.project import Project
from myauth_server.tokens import generate_key
from redis.asyncio import Redis


@pytest.fixture
async def pool(database: str) -> AsyncIterator[Any]:
    pool = await open_pool(database)
    async with pool.acquire() as conn:
        await migrate(conn)
    yield pool
    await pool.close()


async def add_session(
    pool: Any, name: str, expires: str, revoked: str = "NULL", used: str = "NULL"
) -> None:
    """Times are SQL, such as "now() - interval '2 days'"."""
    await pool.execute(
        f"WITH s AS (INSERT INTO myauth.sessions (user_id, expires_at, revoked_at) "  # noqa: S608
        f"VALUES ($1, {expires}, {revoked}) RETURNING id) "
        f"INSERT INTO myauth.refresh_tokens (token_hash, session_id, used_at) "
        f"SELECT convert_to($1, 'UTF8'), id, {used} FROM s",
        name,
    )


async def names(pool: Any, table: str, column: str) -> set[str]:
    return {row[0] for row in await pool.fetch(f"SELECT {column} FROM myauth.{table}")}  # noqa: S608


async def test_only_rows_that_no_longer_matter_are_deleted(
    pool: Any, config_text: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    later, long_ago = "now() + interval '9 days'", "now() - interval '2 days'"
    await add_session(pool, "active", later)
    await add_session(pool, "just expired", "now() - interval '1 hour'")
    await add_session(pool, "expired", long_ago)
    await add_session(pool, "logged out", later, revoked=long_ago)
    await add_session(pool, "recently used", later, used="now() - interval '29 days'")
    await add_session(pool, "used long ago", later, used="now() - interval '31 days'")
    for name, expires in (("old link", long_ago), ("new link", later)):
        await pool.execute(
            "INSERT INTO myauth.email_tokens VALUES "  # noqa: S608
            f"(convert_to($1, 'UTF8'), 'reset', '1', 'a@example.com', {expires})",
            name,
        )
    for name, age in (("old", "91 days"), ("recent", "89 days")):
        await pool.execute(
            "INSERT INTO myauth.audit_log (event, address, at) "  # noqa: S608
            f"VALUES ($1, '192.0.2.1', now() - interval '{age}')",
            name,
        )
    async with pool.acquire() as conn:
        users = await inspect_users_table(conn, parse_config(config_text))
    monkeypatch.setattr(store, "CLEANUP_BATCH", 1)  # so that several batches are needed
    await Store(pool, users, timedelta(days=30)).clean_up()

    kept = {"active", "just expired", "recently used", "used long ago"}
    assert await names(pool, "sessions", "user_id") == kept
    tokens = "convert_from(token_hash, 'UTF8')"
    assert await names(pool, "refresh_tokens", tokens) == kept - {"used long ago"}
    assert await names(pool, "email_tokens", tokens) == {"new link"}
    assert await names(pool, "audit_log", "event") == {"recent"}


async def test_a_running_server_cleans_up_by_itself(
    pool: Any, database: str, config_text: str, redis_url: str
) -> None:
    await add_session(pool, "expired", "now() - interval '2 days'")
    async with Redis.from_url(redis_url) as redis:
        config = parse_config(config_text)
        project = Project(config, database, generate_key(), "https://auth.example.com", redis)
        await project.store()
        async with asyncio.timeout(5):
            while await names(pool, "sessions", "user_id"):  # noqa: ASYNC110
                await asyncio.sleep(0.05)
        await project.close()
