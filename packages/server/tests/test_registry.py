from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from myauth_cli.main import main as tenant_cli
from myauth_config import parse_config
from myauth_db import SetupError, migrate
from myauth_server.encryption import Encryption, new_encryption_key
from myauth_server.main import main
from myauth_server.registry import MIGRATIONS, SCHEMA, Registry

URL = "postgresql://app:hunter2@db.example.com/shop"


@pytest.fixture
async def pool(empty_database: str) -> AsyncIterator[Any]:
    async with asyncpg.create_pool(empty_database, min_size=1, max_size=2) as pool:
        async with pool.acquire() as conn:
            await migrate(conn, MIGRATIONS, SCHEMA)
        yield pool


@pytest.fixture
def registry(pool: Any) -> Registry:
    return Registry(pool, Encryption(new_encryption_key()))


async def test_a_tenant_comes_back_as_it_was_saved(registry: Registry, config_text: str) -> None:
    config = parse_config(config_text)
    await registry.add(config, URL)
    tenant = await registry.get("demo-app")
    assert tenant is not None
    assert (tenant.config, tenant.database_url, tenant.active) == (config, URL, True)
    assert b"PRIVATE KEY" in tenant.signing_keys[0]
    assert "hunter2" not in repr(tenant)
    assert "PRIVATE KEY" not in repr(tenant)
    assert await registry.get("unknown") is None


async def test_secrets_are_not_readable_in_the_database(
    registry: Registry, pool: Any, config_text: str
) -> None:
    await registry.add(parse_config(config_text), URL)
    tables = ("tenants", "signing_keys")
    rows = [await pool.fetchrow(f"SELECT * FROM myauth_control.{name}") for name in tables]  # noqa: S608
    values = [value for row in rows for value in row.values()]
    stored = b"".join(v if isinstance(v, bytes) else str(v).encode() for v in values)
    assert b"hunter2" not in stored
    assert b"PRIVATE KEY" not in stored


async def test_each_tenant_gets_its_own_signing_key(registry: Registry, config_text: str) -> None:
    for name in ("shop-app", "blog-app"):
        await registry.add(parse_config(config_text.replace("demo-app", name)), URL)
    shop, blog = await registry.get("shop-app"), await registry.get("blog-app")
    assert shop and blog and shop.signing_keys != blog.signing_keys


async def test_secrets_cannot_be_moved_between_tenants(
    registry: Registry, pool: Any, config_text: str
) -> None:
    for name in ("shop-app", "blog-app"):
        await registry.add(parse_config(config_text.replace("demo-app", name)), URL)
    await pool.execute(
        "UPDATE myauth_control.tenants SET database_url = "
        "(SELECT database_url FROM myauth_control.tenants WHERE project = 'shop-app') "
        "WHERE project = 'blog-app'"
    )
    with pytest.raises(SetupError, match="could not decrypt blog-app database URL"):
        await registry.get("blog-app")


async def test_the_wrong_encryption_key_is_explained(
    registry: Registry, pool: Any, config_text: str
) -> None:
    await registry.add(parse_config(config_text), URL)
    with pytest.raises(SetupError, match="wrong encryption key"):
        await Registry(pool, Encryption(new_encryption_key())).get("demo-app")
    for bad in ("", "short", "not base64!"):
        with pytest.raises(SetupError, match="not valid"):
            Encryption(bad)


async def test_update_keeps_the_signing_key(registry: Registry, config_text: str) -> None:
    await registry.add(parse_config(config_text), URL)
    before = await registry.get("demo-app")
    await registry.update(parse_config(config_text.replace("shop.example", "new.example")), URL)
    after = await registry.get("demo-app")
    assert before and after
    assert after.config.allowed_origins == ["https://new.example.com"]
    assert after.signing_keys == before.signing_keys


async def test_adding_twice_or_changing_a_missing_tenant_fails(
    registry: Registry, config_text: str
) -> None:
    config = parse_config(config_text)
    with pytest.raises(SetupError, match="does not exist"):
        await registry.update(config, URL)
    with pytest.raises(SetupError, match="does not exist"):
        await registry.set_active("demo-app", False)
    await registry.add(config, URL)
    with pytest.raises(SetupError, match="already exists"):
        await registry.add(config, URL)


def test_tenant_commands(
    database: str,
    config_text: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    path = tmp_path / "auth.yaml"
    path.write_text(config_text)

    def run(*args: str) -> tuple[int, str]:
        code = main(["tenants", *args])
        output = capsys.readouterr()
        return code, output.out + output.err

    # One database plays both parts here: control database and tenant database.
    monkeypatch.setenv("MYAUTH_CONTROL_DATABASE_URL", database)
    monkeypatch.setenv("MYAUTH_ENCRYPTION_KEY", new_encryption_key())
    monkeypatch.setenv("DEMO_DATABASE_URL", database)  # named by url_env; must be ignored
    monkeypatch.delenv("TENANT_DATABASE_URL", raising=False)
    assert run("list") == (0, "No projects yet.\n")
    code, output = run("add", str(path))
    assert code == 1
    assert "TENANT_DATABASE_URL is not set" in output

    monkeypatch.setenv("TENANT_DATABASE_URL", database)
    code, output = run("add", str(path))
    assert code == 1
    assert "myauth migrate" in output
    assert run("list") == (0, "No projects yet.\n")

    assert tenant_cli(["migrate", str(path)]) == 0
    capsys.readouterr()
    assert run("add", str(path)) == (0, "Added demo-app.\n")
    assert run("update", str(path)) == (0, "Updated demo-app.\n")
    assert run("disable", "demo-app") == (0, "demo-app is now disabled.\n")
    assert run("list") == (0, "demo-app  (disabled)\n")
    assert run("enable", "demo-app") == (0, "demo-app is now enabled.\n")


async def keys(registry: Registry) -> tuple[bytes, ...]:
    tenant = await registry.get("demo-app")
    assert tenant
    return tenant.signing_keys


async def pass_time(pool: Any, minutes: int) -> None:
    await pool.execute(
        "UPDATE myauth_control.signing_keys SET signs_from = signs_from - $1 * interval '1 minute'",
        minutes,
    )


async def test_gradual_rotation(registry: Registry, pool: Any, config_text: str) -> None:
    await registry.add(parse_config(config_text), URL)
    [old] = await keys(registry)
    await registry.rotate_key("demo-app", now=False)
    signing, new = await keys(registry)
    assert signing == old  # the new key is only published for now
    with pytest.raises(SetupError, match="already changing keys"):
        await registry.rotate_key("demo-app", now=False)

    await pass_time(pool, 11)
    assert await keys(registry) == (new, old)
    with pytest.raises(SetupError, match="already changing keys"):
        await registry.rotate_key("demo-app", now=False)
    await pass_time(pool, 66)
    assert await keys(registry) == (new,)

    await registry.rotate_key("demo-app", now=False)
    assert (await keys(registry))[0] == new
    assert await pool.fetchval("SELECT count(*) FROM myauth_control.signing_keys") == 2


async def test_a_leaked_key_is_dropped_at_once(
    registry: Registry, pool: Any, config_text: str
) -> None:
    await registry.add(parse_config(config_text), URL)
    [leaked] = await keys(registry)
    await registry.rotate_key("demo-app", now=False)  # even halfway through a rotation
    before = await keys(registry)
    await registry.rotate_key("demo-app", now=True)
    [new] = await keys(registry)
    assert new not in before
    assert leaked != new
    with pytest.raises(SetupError, match="does not exist"):
        await registry.rotate_key("unknown", now=True)


async def test_changing_the_encryption_key(pool: Any, config_text: str) -> None:
    old_key, new_key = new_encryption_key(), new_encryption_key()
    before = Registry(pool, Encryption(old_key))
    await before.add(parse_config(config_text), URL)
    await before.rotate_key("demo-app", now=False)
    saved = await before.get("demo-app")

    both = Registry(pool, Encryption(new_key, old_key))
    assert await both.get("demo-app") == saved  # readable before and after
    assert await both.reencrypt() == 1
    assert await both.get("demo-app") == saved
    assert await Registry(pool, Encryption(new_key)).get("demo-app") == saved
    with pytest.raises(SetupError, match="could not decrypt"):
        await before.get("demo-app")


async def test_failed_reencryption_changes_nothing(
    registry: Registry, pool: Any, config_text: str
) -> None:
    for name in ("demo-app", "other-app"):
        await registry.add(parse_config(config_text.replace("demo-app", name)), URL)
    await pool.execute(
        "UPDATE myauth_control.signing_keys SET key = 'damaged' WHERE project = 'other-app'"
    )
    table = "SELECT project, database_url FROM myauth_control.tenants ORDER BY project"
    before = await pool.fetch(table)
    with pytest.raises(SetupError, match="could not decrypt other-app signing key"):
        await registry.reencrypt()
    assert await pool.fetch(table) == before


async def test_upgrading_keeps_existing_signing_keys(empty_database: str, config_text: str) -> None:
    encryption, config = Encryption(new_encryption_key()), parse_config(config_text)
    async with asyncpg.create_pool(empty_database, min_size=1, max_size=2) as pool:
        async with pool.acquire() as conn:
            await migrate(conn, MIGRATIONS[:1], SCHEMA)
            await conn.execute(
                "INSERT INTO myauth_control.tenants (project, config, database_url, signing_key) "
                "VALUES ('demo-app', $1, $2, $3)",
                config.model_dump_json(by_alias=True),
                encryption.encrypt(URL, "demo-app database URL"),
                encryption.encrypt("the old key", "demo-app signing key"),
            )
            await migrate(conn, MIGRATIONS, SCHEMA)
        assert await keys(Registry(pool, encryption)) == (b"the old key",)
