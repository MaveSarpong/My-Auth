import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import timedelta
from typing import Any

import asyncpg
import bcrypt
import jwt
import pytest
from httpx import ASGITransport, AsyncClient, Response
from myauth_config import parse_config
from myauth_db import SetupError, migrate
from myauth_server.app import create_app
from myauth_server.limits import address_group
from myauth_server.tokens import TokenSigner, generate_key

ISSUER = "https://auth.example.com"
USER = {"email": "Ama@example.com", "password": "correct horse"}


@pytest.fixture
async def db(database: str) -> AsyncIterator[Any]:
    conn = await asyncpg.connect(database)
    await migrate(conn)
    yield conn
    await conn.close()


@pytest.fixture
async def client(
    database: str, db: Any, config_text: str, redis_url: str
) -> AsyncIterator[AsyncClient]:
    app = create_app(parse_config(config_text), database, redis_url, generate_key(), ISSUER)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app, raise_app_exceptions=False), base_url="http://test/v1"
        ) as http,
    ):
        yield http


async def sign_in(client: AsyncClient) -> dict[str, Any]:
    assert (await client.post("/register", json=USER)).status_code == 201
    response = await client.post("/login", json=USER)
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    tokens: dict[str, Any] = response.json()
    return tokens


async def refresh(client: AsyncClient, token: str) -> Response:
    return await client.post("/refresh", json={"refresh_token": token})


async def test_access_token_verifies_with_only_the_public_key(client: AsyncClient) -> None:
    tokens = await sign_in(client)
    jwks = jwt.PyJWKSet.from_dict((await client.get("http://test/.well-known/jwks.json")).json())
    key = jwks[jwt.get_unverified_header(tokens["access_token"])["kid"]]
    claims = jwt.decode(
        tokens["access_token"], key, algorithms=["EdDSA"], audience="demo-app", issuer=ISSUER
    )
    assert claims["sub"] == "1"
    assert claims["exp"] - claims["iat"] == tokens["expires_in"] == 600


async def test_jwks_never_contains_the_private_key(client: AsyncClient) -> None:
    [key] = (await client.get("http://test/.well-known/jwks.json")).json()["keys"]
    assert set(key) == {"kty", "crv", "x", "kid", "use", "alg"}


async def test_secrets_are_stored_only_as_hashes(client: AsyncClient, db: Any) -> None:
    tokens = await sign_in(client)
    assert (await db.fetchval("SELECT pwd_hash FROM app_users")).startswith("$argon2id$")
    stored = await db.fetchval("SELECT token_hash FROM myauth.refresh_tokens")
    assert stored != tokens["refresh_token"].encode()


async def test_email_case_cannot_create_a_second_account(client: AsyncClient) -> None:
    await sign_in(client)
    for email in ("Ama@example.com", "ama@EXAMPLE.com"):
        assert (await client.post("/register", json={**USER, "email": email})).status_code == 409


async def test_simultaneous_registration_creates_one_account(client: AsyncClient, db: Any) -> None:
    responses = await asyncio.gather(*(client.post("/register", json=USER) for _ in range(5)))
    assert sorted(r.status_code for r in responses) == [201, 409, 409, 409, 409]
    assert await db.fetchval("SELECT count(*) FROM app_users") == 1


async def test_login_failures_all_look_the_same(client: AsyncClient, db: Any) -> None:
    await sign_in(client)
    await db.execute("INSERT INTO app_users (email_address) VALUES ('oauth-only@example.com')")
    wrong = await client.post("/login", json={**USER, "password": "nope"})
    unknown = await client.post("/login", json={**USER, "email": "nobody@example.com"})
    no_password = await client.post("/login", json={**USER, "email": "oauth-only@example.com"})
    await db.execute("UPDATE app_users SET active = false")
    inactive = await client.post("/login", json=USER)
    for response in (wrong, unknown, no_password, inactive):
        assert response.status_code == 401
        assert response.json() == wrong.json()


async def test_existing_bcrypt_user_logs_in_and_is_upgraded(client: AsyncClient, db: Any) -> None:
    old = bcrypt.hashpw(USER["password"].encode(), bcrypt.gensalt(4)).decode()
    await db.execute(
        "INSERT INTO app_users (email_address, pwd_hash) VALUES ($1, $2)", USER["email"], old
    )
    assert (await client.post("/login", json=USER)).status_code == 200
    assert (await db.fetchval("SELECT pwd_hash FROM app_users")).startswith("$argon2id$")
    assert (await client.post("/login", json=USER)).status_code == 200


async def test_refresh_replaces_the_token(client: AsyncClient) -> None:
    first = (await sign_in(client))["refresh_token"]
    second = (await refresh(client, first)).json()["refresh_token"]
    assert second != first
    assert (await refresh(client, second)).status_code == 200


async def test_reusing_an_old_refresh_token_ends_the_session(client: AsyncClient) -> None:
    first = (await sign_in(client))["refresh_token"]
    second = (await refresh(client, first)).json()["refresh_token"]
    assert (await refresh(client, first)).status_code == 401
    assert (await refresh(client, second)).status_code == 401


async def test_simultaneous_refreshes_cannot_both_win(client: AsyncClient) -> None:
    token = (await sign_in(client))["refresh_token"]
    responses = await asyncio.gather(*(refresh(client, token) for _ in range(8)))
    assert sorted(r.status_code for r in responses) == [200] + [401] * 7


async def test_logout_ends_only_that_session(client: AsyncClient) -> None:
    phone = (await sign_in(client))["refresh_token"]
    laptop = (await client.post("/login", json=USER)).json()["refresh_token"]
    for _ in range(2):  # logging out twice is harmless
        response = await client.post("/logout", json={"refresh_token": phone})
        assert response.status_code == 204
    assert (await refresh(client, phone)).status_code == 401
    assert (await refresh(client, laptop)).status_code == 200


@pytest.mark.parametrize(
    "change",
    [
        "UPDATE app_users SET active = false",
        "DELETE FROM app_users",
        "UPDATE myauth.sessions SET expires_at = now()",
    ],
)
async def test_refresh_stops_when_the_user_or_session_is_gone(
    client: AsyncClient, db: Any, change: str
) -> None:
    token = (await sign_in(client))["refresh_token"]
    await db.execute(change)
    assert (await refresh(client, token)).status_code == 401


async def test_validation_errors_do_not_echo_the_password(client: AsyncClient) -> None:
    response = await client.post("/register", json={"email": "a@example.com", "password": "hunt2"})
    assert response.status_code == 422
    assert "password" in response.text
    assert "hunt2" not in response.text


async def test_malformed_input_is_a_client_error(client: AsyncClient) -> None:
    assert (await client.post("/login", json={**USER, "email": "a\x00b"})).status_code == 422
    assert (await refresh(client, "not-a-token")).status_code == 401


async def test_server_works_with_uuid_ids_that_have_no_default(
    empty_database: str, config_text: str, redis_url: str
) -> None:
    conn = await asyncpg.connect(empty_database)
    await conn.execute(
        "CREATE TABLE app_users (user_id uuid PRIMARY KEY, email_address text UNIQUE NOT NULL, "
        "pwd_hash text NOT NULL, active boolean NOT NULL)"
    )
    await migrate(conn)
    await conn.close()
    app = create_app(parse_config(config_text), empty_database, redis_url, generate_key(), ISSUER)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app), base_url="http://test/v1") as http,
    ):
        token = (await sign_in(http))["refresh_token"]
        assert (await refresh(http, token)).status_code == 200


async def test_server_refuses_to_start_before_migration(
    database: str, config_text: str, redis_url: str
) -> None:
    app = create_app(parse_config(config_text), database, redis_url, generate_key(), ISSUER)
    with pytest.raises(SetupError, match="myauth migrate"):
        async with app.router.lifespan_context(app):
            pass


async def test_losing_the_database_is_a_retryable_error(client: AsyncClient, database: str) -> None:
    await sign_in(client)
    server, name = database.rsplit("/", 1)
    admin = await asyncpg.connect(f"{server}/postgres")
    await admin.execute(f"DROP DATABASE {name} WITH (FORCE)")
    await admin.execute(f"CREATE DATABASE {name} ALLOW_CONNECTIONS false")
    await admin.close()
    for _ in range(3):  # the first may hit a dropped connection, later ones a refused one
        response = await client.post("/login", json=USER)
        assert response.status_code == 503
        assert response.headers["retry-after"] == "1"


async def test_guessing_locks_the_email_and_hides_whether_it_exists(client: AsyncClient) -> None:
    await sign_in(client)
    for email in (USER["email"], "nobody@example.com"):
        guess = {"email": email, "password": "wrong"}
        # All at once: parallel guesses must not get past the limit either.
        responses = await asyncio.gather(*(client.post("/login", json=guess) for _ in range(12)))
        assert sorted(r.status_code for r in responses) == [401] * 10 + [429] * 2
        locked = await client.post("/login", json={**USER, "email": email.upper()})
        assert locked.status_code == 429
        assert 0 < int(locked.headers["retry-after"]) <= 900


async def test_successful_login_resets_the_count(client: AsyncClient) -> None:
    await sign_in(client)
    for _ in range(2):
        for _ in range(9):
            await client.post("/login", json={**USER, "password": "wrong"})
        assert (await client.post("/login", json=USER)).status_code == 200


async def test_one_address_cannot_keep_trying_different_emails(client: AsyncClient) -> None:
    statuses = []
    for n in range(32):
        guess = {"email": f"{n}@example.com", "password": "wrong"}
        statuses.append((await client.post("/login", json=guess)).status_code)
    assert statuses == [401] * 30 + [429] * 2
    assert (await client.get("http://test/health")).status_code == 200


async def test_login_still_works_without_redis(
    database: str, db: Any, config_text: str, caplog: pytest.LogCaptureFixture
) -> None:
    dead_redis = "redis://127.0.0.1:1"
    app = create_app(parse_config(config_text), database, dead_redis, generate_key(), ISSUER)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app), base_url="http://test/v1") as http,
    ):
        await sign_in(http)
    assert "rate limits are OFF" in caplog.text


def test_ipv6_neighbours_share_a_limit() -> None:
    assert address_group("2001:db8::1") == address_group("2001:db8::ffff")
    assert address_group("2001:db8::1") != address_group("2001:db8:0:1::1")
    assert address_group("203.0.113.5") == "203.0.113.5"


async def test_browsers_may_log_in_only_from_listed_sites(client: AsyncClient) -> None:
    async def preflight(origin: str) -> Response:
        headers = {
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        }
        return await client.options("/login", headers=headers)

    allowed = await preflight("https://shop.example.com")
    assert allowed.status_code == 200
    assert allowed.headers["access-control-allow-origin"] == "https://shop.example.com"

    refused = await preflight("https://evil.example.com")
    assert refused.status_code == 400
    assert "access-control-allow-origin" not in refused.headers


async def test_pages_can_read_a_lockout(client: AsyncClient) -> None:
    headers = {"Origin": "https://shop.example.com"}
    for _ in range(11):
        response = await client.post("/login", json=USER, headers=headers)
    assert response.status_code == 429
    assert response.headers["access-control-allow-origin"] == "https://shop.example.com"
    assert response.headers["access-control-expose-headers"] == "Retry-After"


async def change(client: AsyncClient, token: str, current: str, new: str) -> int:
    response = await client.post(
        "/change-password",
        json={"current_password": current, "new_password": new},
        headers={"Authorization": f"Bearer {token}"},
    )
    return response.status_code


async def test_changing_the_password_keeps_only_this_session(client: AsyncClient) -> None:
    here = await sign_in(client)
    elsewhere = (await client.post("/login", json=USER)).json()
    assert await change(client, here["access_token"], USER["password"], "battery staple") == 204
    assert (await refresh(client, elsewhere["refresh_token"])).status_code == 401
    assert (await refresh(client, here["refresh_token"])).status_code == 200
    assert (await client.post("/login", json=USER)).status_code == 401
    new = {**USER, "password": "battery staple"}
    assert (await client.post("/login", json=new)).status_code == 200


async def test_changing_the_password_needs_a_token_and_the_old_password(
    client: AsyncClient, db: Any
) -> None:
    token = (await sign_in(client))["access_token"]
    assert await change(client, "forged", USER["password"], "battery staple") == 401
    assert await change(client, token, "wrong", "battery staple") == 403
    assert await change(client, token, USER["password"], "short") == 422
    no_header = {"current_password": USER["password"], "new_password": "battery staple"}
    assert (await client.post("/change-password", json=no_header)).status_code == 401
    await db.execute("UPDATE app_users SET active = false")
    assert await change(client, token, USER["password"], "battery staple") == 401


async def test_a_stolen_access_token_does_not_allow_endless_guesses(client: AsyncClient) -> None:
    token = (await sign_in(client))["access_token"]
    statuses = [await change(client, token, f"guess {n}", "battery staple") for n in range(11)]
    assert statuses == [403] * 10 + [429]


async def test_two_password_changes_at_once_cannot_both_win(client: AsyncClient) -> None:
    token = (await sign_in(client))["access_token"]
    statuses = await asyncio.gather(
        *(change(client, token, USER["password"], f"new password {n}") for n in range(4))
    )
    assert sorted(statuses) == [204, 403, 403, 403]


def test_replacing_a_key_file() -> None:
    old, new = generate_key(), generate_key()
    settings = {"issuer": ISSUER, "audience": "demo-app", "ttl": timedelta(minutes=10)}
    before = TokenSigner(old, **settings)  # type: ignore[arg-type]
    during = TokenSigner(new, **settings, other_keys=[old])  # type: ignore[arg-type]
    after = TokenSigner(new, **settings)  # type: ignore[arg-type]
    token = before.issue("42", "s")
    assert during.verify(token) == ("42", "s")
    assert after.verify(token) is None
    assert after.verify(during.issue("42", "s")) == ("42", "s")
    assert len(during.jwks["keys"]) == 2


async def events(db: Any) -> list[tuple[str, str | None]]:
    rows = await db.fetch("SELECT event, user_id, address FROM myauth.audit_log ORDER BY id")
    assert {row["address"] for row in rows} <= {"127.0.0.1"}
    return [(row["event"], row["user_id"]) for row in rows]


async def test_audit_log_tells_what_happened_to_an_account(client: AsyncClient, db: Any) -> None:
    tokens = await sign_in(client)
    await client.post("/login", json={**USER, "password": "nope"})
    await client.post("/login", json={**USER, "email": "typed-a-password-here"})
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    for current in ("nope", USER["password"]):
        body = {"current_password": current, "new_password": "another horse"}
        await client.post("/change-password", json=body, headers=headers)
    for _ in range(2):  # the second one ends nothing, so it is not recorded
        await client.post("/logout", json={"refresh_token": tokens["refresh_token"]})
    assert await events(db) == [
        ("registered", "1"),
        ("login", "1"),
        ("login_failed", "1"),
        ("login_failed", None),
        ("password_change_failed", "1"),
        ("password_changed", "1"),
        ("logout", "1"),
    ]
    assert "typed-a-password-here" not in str(await db.fetch("SELECT * FROM myauth.audit_log"))


async def test_a_lockout_is_recorded_once(client: AsyncClient, db: Any) -> None:
    await sign_in(client)
    for _ in range(13):
        await client.post("/login", json={**USER, "password": "nope"})
    recorded = await events(db)
    assert recorded.count(("login_failed", "1")) == 10
    assert recorded[-1] == ("locked_out", "1")
    assert recorded.count(("locked_out", "1")) == 1


async def test_audit_log_tells_why_a_session_ended(client: AsyncClient, db: Any) -> None:
    stolen = (await sign_in(client))["refresh_token"]
    await refresh(client, stolen)
    for _ in range(2):
        await refresh(client, stolen)
    expired = (await client.post("/login", json=USER)).json()["refresh_token"]
    await db.execute("UPDATE myauth.sessions SET expires_at = now() WHERE revoked_at IS NULL")
    await refresh(client, expired)  # ordinary, so not recorded
    current = (await client.post("/login", json=USER)).json()["refresh_token"]
    await db.execute("UPDATE app_users SET active = false")
    await refresh(client, current)
    assert [event for event, _ in await events(db)][2:] == [
        "token_reused",
        "login",
        "login",
        "user_inactive",
    ]


async def test_login_works_when_the_audit_log_does_not(client: AsyncClient, db: Any) -> None:
    await db.execute("ALTER TABLE myauth.audit_log RENAME TO broken")
    await sign_in(client)


async def test_a_limited_database_account_is_enough(
    database: str, db: Any, config_text: str, redis_url: str
) -> None:
    """These are the permissions that the README tells tenants to give."""
    role = f"limited_{uuid.uuid4().hex}"
    await db.execute(
        f"""
        CREATE TABLE orders (id int);
        CREATE ROLE {role} LOGIN PASSWORD 'limited';
        GRANT SELECT, INSERT, UPDATE ON app_users TO {role};
        GRANT USAGE ON SCHEMA myauth TO {role};
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA myauth TO {role};
        """
    )
    url = database.replace("postgres:postgres@", f"{role}:limited@")
    try:
        app = create_app(parse_config(config_text), url, redis_url, generate_key(), ISSUER)
        async with (
            app.router.lifespan_context(app),
            AsyncClient(transport=ASGITransport(app), base_url="http://test/v1") as client,
        ):
            tokens = await sign_in(client)
            assert (await refresh(client, tokens["refresh_token"])).status_code == 200
            headers = {"Authorization": f"Bearer {tokens['access_token']}"}
            body = {"current_password": USER["password"], "new_password": "another horse"}
            response = await client.post("/change-password", json=body, headers=headers)
            assert response.status_code == 204
        assert len(await events(db)) == 3
        conn = await asyncpg.connect(url)
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await conn.fetch("SELECT * FROM orders")
        await conn.close()
    finally:
        await db.execute(f"DROP OWNED BY {role}; DROP ROLE {role}")


async def test_only_the_endpoints_apps_call_have_a_version(client: AsyncClient) -> None:
    assert (await client.post("http://test/login", json=USER)).status_code == 404
    for path in ("/.well-known/jwks.json", "/health"):
        assert (await client.get(f"http://test{path}")).status_code == 200
    assert (await client.head("http://test/health")).status_code == 200
