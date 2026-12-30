import os
import uuid
from collections.abc import AsyncIterator

import asyncpg
import pytest

ADMIN_URL = os.environ.get(
    "MYAUTH_TEST_DATABASE_URL", "postgresql://postgres:postgres@127.0.0.1:54329/postgres"
)

USERS_SQL = """
    CREATE TABLE app_users (
        user_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
        email_address varchar(320) NOT NULL UNIQUE,
        pwd_hash text,
        active boolean NOT NULL DEFAULT true
    )
"""

CONFIG = """
version: 1
project: demo-app
database: {type: postgres, url_env: DEMO_DATABASE_URL}
users:
  table: app_users
  fields: {id: user_id, email: email_address, password_hash: pwd_hash, is_active: active}
"""


@pytest.fixture
async def empty_database() -> AsyncIterator[str]:
    """A brand new database per test. Needs: docker compose up -d --wait"""
    name = f"test_{uuid.uuid4().hex}"
    admin = await asyncpg.connect(ADMIN_URL, timeout=5)
    try:
        await admin.execute(f"CREATE DATABASE {name}")
        yield ADMIN_URL.rsplit("/", 1)[0] + f"/{name}"
        await admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
    finally:
        await admin.close()


@pytest.fixture
async def database(empty_database: str) -> str:
    conn = await asyncpg.connect(empty_database)
    await conn.execute(USERS_SQL)
    await conn.close()
    return empty_database


@pytest.fixture
def config_text() -> str:
    return CONFIG
