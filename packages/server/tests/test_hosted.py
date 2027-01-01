import asyncio
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from myauth_config import parse_config
from myauth_db import migrate, store
from myauth_sdk import InvalidToken, Verifier, verifier
from myauth_server import hosted
from myauth_server.encryption import Encryption, new_encryption_key
from myauth_server.hosted import create_hosted_app
from myauth_server.registry import Registry

PUBLIC = "https://auth.example.com"
USER = {"email": "ama@example.com", "password": "correct horse"}
UNREACHABLE = "postgresql://u:p@127.0.0.1:1/x"


class Server:
    """A hosted server with two projects, shop-app and blog-app, on two databases."""

    def __init__(self, http: AsyncClient, registry: Registry, control: Any, config: str) -> None:
        self.http = http
        self.registry = registry
        self.control = control
        self._config = config

    def config(self, project: str) -> Any:
        site = project.removesuffix("-app")
        text = self._config.replace("demo-app", project)
        return parse_config(text.replace("shop.example.com", f"{site}.example.com"))

    async def post(self, project: str, path: str, body: Any = USER, **options: Any) -> Any:
        return await self.http.post(f"/t/{project}/v1/{path}", json=body, **options)

    async def sign_in(self, project: str) -> dict[str, Any]:
        assert (await self.post(project, "register")).status_code == 201
        response = await self.post(project, "login")
        assert response.status_code == 200
        tokens: dict[str, Any] = response.json()
        return tokens

    def verifier(self, project: str) -> Verifier:
        return Verifier(f"{PUBLIC}/t/{project}", project, transport=self.http._transport)


async def execute(url: str, sql: str) -> None:
    conn = await asyncpg.connect(url)
    await conn.execute(sql)
    await conn.close()


@pytest.fixture
async def server(database: str, config_text: str, redis_url: str) -> AsyncIterator[Server]:
    # `database` is the shop's. The blog and the control database are made beside it.
    admin, name = database.rsplit("/", 1)
    blog, control = f"{database}_blog", f"{database}_control"
    await execute(f"{admin}/postgres", f"CREATE DATABASE {name}_blog TEMPLATE {name}")
    await execute(f"{admin}/postgres", f"CREATE DATABASE {name}_control")
    for url in (database, blog):
        conn = await asyncpg.connect(url)
        await migrate(conn)
        await conn.close()

    encryption = Encryption(new_encryption_key())
    app = create_hosted_app(control, redis_url, encryption, PUBLIC)
    try:
        async with (
            app.router.lifespan_context(app),
            asyncpg.create_pool(control, min_size=1, max_size=1) as pool,
            AsyncClient(
                transport=ASGITransport(app, raise_app_exceptions=False), base_url=PUBLIC
            ) as http,
        ):
            server = Server(http, Registry(pool, encryption), pool, config_text)
            await server.registry.add(server.config("shop-app"), database)
            await server.registry.add(server.config("blog-app"), blog)
            yield server
    finally:
        for suffix in ("blog", "control"):
            sql = f"DROP DATABASE {name}_{suffix} WITH (FORCE)"
            await execute(f"{admin}/postgres", sql)


async def test_projects_have_separate_users(server: Server) -> None:
    await server.sign_in("shop-app")
    assert (await server.post("blog-app", "login")).status_code == 401
    await server.sign_in("blog-app")


async def test_a_token_works_only_for_its_own_project(server: Server) -> None:
    tokens = await server.sign_in("shop-app")
    await server.sign_in("blog-app")
    shop, blog = server.verifier("shop-app"), server.verifier("blog-app")
    assert (await shop.verify(tokens["access_token"])).id == "1"
    with pytest.raises(InvalidToken):
        await blog.verify(tokens["access_token"])

    body = {"refresh_token": tokens["refresh_token"]}
    assert (await server.post("blog-app", "refresh", body)).status_code == 401
    assert (await server.post("shop-app", "refresh", body)).status_code == 200


async def test_origins_are_per_project(server: Server) -> None:
    async def allowed(project: str, origin: str) -> bool:
        headers = {"Origin": origin, "Access-Control-Request-Method": "POST"}
        response = await server.http.options(f"/t/{project}/v1/login", headers=headers)
        return "access-control-allow-origin" in response.headers

    assert await allowed("shop-app", "https://shop.example.com")
    assert await allowed("blog-app", "https://blog.example.com")
    assert not await allowed("blog-app", "https://shop.example.com")


async def test_a_lockout_in_one_project_does_not_reach_another(server: Server) -> None:
    await server.sign_in("shop-app")
    await server.sign_in("blog-app")
    for _ in range(11):
        response = await server.post("shop-app", "login", {**USER, "password": "wrong"})
    assert response.status_code == 429
    assert (await server.post("blog-app", "login")).status_code == 200


async def test_unknown_projects_are_not_found(server: Server) -> None:
    for path in ("/t/nope/v1/login", "/t/nope/.well-known/jwks.json", "/v1/login"):
        assert (await server.http.post(path, json=USER)).status_code == 404
    assert (await server.http.get("/health")).status_code == 200


async def test_changes_apply_without_a_restart(
    server: Server, database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await server.sign_in("shop-app")
    monkeypatch.setattr(hosted, "RECHECK_SECONDS", 0)

    await server.registry.set_active("shop-app", False)
    assert (await server.post("shop-app", "login")).status_code == 404
    await server.registry.set_active("shop-app", True)
    assert (await server.post("shop-app", "login")).status_code == 200

    changed = server.config("shop-app").model_copy(update={"allowed_origins": []})
    await server.registry.update(changed, database)
    headers = {"Origin": "https://shop.example.com"}
    response = await server.post("shop-app", "login", headers=headers)
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


async def test_a_broken_database_affects_only_its_own_project(server: Server) -> None:
    await server.sign_in("shop-app")
    await server.registry.update(server.config("blog-app"), UNREACHABLE)
    responses = await asyncio.gather(*(server.post("blog-app", "login") for _ in range(5)))
    assert {response.status_code for response in responses} == {503}
    assert (await server.post("shop-app", "login")).status_code == 200
    # Apps can still fetch keys, so users who are signed in stay signed in.
    keys = await server.http.get("/t/blog-app/.well-known/jwks.json")
    assert keys.status_code == 200


async def test_loaded_projects_survive_losing_the_control_database(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    await server.sign_in("shop-app")
    monkeypatch.setattr(hosted, "RECHECK_SECONDS", 0)
    await server.control.execute("ALTER TABLE myauth_control.tenants RENAME TO gone")
    assert (await server.post("shop-app", "login")).status_code == 200


async def test_simultaneous_first_requests_open_one_pool(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    from myauth_server import project

    opened = 0
    real = project.open_pool

    async def counting(*args: Any) -> Any:
        nonlocal opened
        opened += 1
        return await real(*args)

    monkeypatch.setattr(project, "open_pool", counting)
    responses: list[httpx.Response] = await asyncio.gather(
        *(server.post("shop-app", "login") for _ in range(10))
    )
    assert {response.status_code for response in responses} == {401}
    assert opened == 1


async def test_a_frozen_database_fails_soon_instead_of_piling_up(
    server: Server, database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await server.sign_in("shop-app")
    monkeypatch.setattr(store, "ACQUIRE_SECONDS", 0.2)
    conn = await asyncpg.connect(database)
    async with conn.transaction():
        await conn.execute("LOCK TABLE app_users IN ACCESS EXCLUSIVE MODE")
        async with asyncio.timeout(8):  # one query timeout (5s), not one after another
            responses = await asyncio.gather(*(server.post("shop-app", "login") for _ in range(9)))
    await conn.close()
    assert {response.status_code for response in responses} == {503}
    assert (await server.post("shop-app", "login", {**USER, "email": "b@c.d"})).status_code == 401


async def test_rotating_keys_logs_nobody_out(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hosted, "RECHECK_SECONDS", 0)
    monkeypatch.setattr(verifier, "RETRY_SECONDS", 0)
    app = server.verifier("shop-app")
    before = await server.sign_in("shop-app")
    await app.verify(before["access_token"])

    await server.registry.rotate_key("shop-app", now=False)
    await server.control.execute(
        "UPDATE myauth_control.signing_keys SET signs_from = signs_from - interval '11 minutes'"
    )
    after = (await server.post("shop-app", "login")).json()
    key_ids = {jwt.get_unverified_header(t["access_token"])["kid"] for t in (before, after)}
    assert len(key_ids) == 2
    for tokens in (before, after):
        assert (await app.verify(tokens["access_token"])).id == "1"


async def test_a_leaked_key_stops_working_but_sessions_survive(
    server: Server, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hosted, "RECHECK_SECONDS", 0)
    monkeypatch.setattr(verifier, "RETRY_SECONDS", 0)
    tokens = await server.sign_in("shop-app")
    await server.registry.rotate_key("shop-app", now=True)
    app = server.verifier("shop-app")
    with pytest.raises(InvalidToken):
        await app.verify(tokens["access_token"])
    body = {"refresh_token": tokens["refresh_token"]}
    renewed = (await server.post("shop-app", "refresh", body)).json()
    assert (await app.verify(renewed["access_token"])).id == "1"
