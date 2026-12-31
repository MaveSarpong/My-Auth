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
    assert b"PRIVATE KEY" in tenant.signing_key
    assert "hunter2" not in repr(tenant)
    assert "PRIVATE KEY" not in repr(tenant)
    assert await registry.get("unknown") is None


async def test_secrets_are_not_readable_in_the_database(
    registry: Registry, pool: Any, config_text: str
) -> None:
    await registry.add(parse_config(config_text), URL)
    row = await pool.fetchrow("SELECT * FROM myauth_control.tenants")
    stored = b"".join(str(v).encode() if not isinstance(v, bytes) else v for v in row.values())
    assert b"hunter2" not in stored
    assert b"PRIVATE KEY" not in stored


async def test_each_tenant_gets_its_own_signing_key(registry: Registry, config_text: str) -> None:
    for name in ("shop-app", "blog-app"):
        await registry.add(parse_config(config_text.replace("demo-app", name)), URL)
    shop, blog = await registry.get("shop-app"), await registry.get("blog-app")
    assert shop and blog and shop.signing_key != blog.signing_key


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
    assert after.signing_key == before.signing_key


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
