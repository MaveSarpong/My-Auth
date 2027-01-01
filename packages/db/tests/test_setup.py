import asyncio

import asyncpg
import pytest
from myauth_config import parse_config
from myauth_db import (
    SetupError,
    clean_url,
    connection,
    database_url,
    inspect_users_table,
    migrate,
    open_pool,
    pending_migrations,
)
from myauth_db.migrations import MIGRATIONS


async def test_migrate_is_repeatable_and_safe_to_run_twice_at_once(database: str) -> None:
    first, second = [await asyncpg.connect(database) for _ in range(2)]
    try:
        assert await pending_migrations(first) == len(MIGRATIONS)
        applied = await asyncio.gather(migrate(first), migrate(second))
        assert sorted(applied) == [0, len(MIGRATIONS)]
        assert await pending_migrations(first) == 0
    finally:
        await first.close()
        await second.close()


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ("DROP TABLE app_users", "does not exist"),
        ("ALTER TABLE app_users DROP COLUMN pwd_hash", "users.fields.password_hash"),
        ("ALTER TABLE app_users ALTER pwd_hash TYPE varchar(60)", "holds 60 characters"),
        ("ALTER TABLE app_users DROP CONSTRAINT app_users_email_address_key", "unique constraint"),
        ("ALTER TABLE app_users ADD team text NOT NULL", "column team needs a default"),
        (
            "ALTER TABLE app_users ALTER active DROP DEFAULT, ALTER active TYPE int USING 1",
            "must be a boolean",
        ),
    ],
)
async def test_unsuitable_users_table_is_explained(
    database: str, config_text: str, change: str, problem: str
) -> None:
    conn = await asyncpg.connect(database)
    try:
        await inspect_users_table(conn, parse_config(config_text))
        await conn.execute(change)
        with pytest.raises(SetupError, match=problem):
            await inspect_users_table(conn, parse_config(config_text))
    finally:
        await conn.close()


def test_database_url(config_text: str, monkeypatch: pytest.MonkeyPatch) -> None:
    config = parse_config(config_text)
    monkeypatch.delenv("DEMO_DATABASE_URL", raising=False)
    with pytest.raises(SetupError, match="DEMO_DATABASE_URL is not set"):
        database_url(config)
    monkeypatch.setenv("DEMO_DATABASE_URL", "postgresql+asyncpg://u:p@h/d")
    assert database_url(config) == "postgresql://u:p@h/d"


async def test_idle_connections_close_and_reopen(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(connection, "IDLE_SECONDS", 0.2)
    pool = await open_pool(database)
    try:
        assert await pool.fetchval("SELECT 1") == 1
        assert pool.get_size() == 1
        await asyncio.sleep(0.6)
        assert pool.get_size() == 0
        assert await pool.fetchval("SELECT 1") == 1
    finally:
        await pool.close()


def test_settings_that_asyncpg_does_not_know_are_removed() -> None:
    base = "postgresql://u:p@host/db"
    for query, expected in (
        ("?sslmode=require&channel_binding=require", "?sslmode=require"),
        ("?channel_binding=require&sslmode=require", "?sslmode=require"),
        ("?channel_binding=require", ""),
        ("?sslmode=require", "?sslmode=require"),
    ):
        assert clean_url(base + query) == base + expected
