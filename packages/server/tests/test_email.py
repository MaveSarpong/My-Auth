import asyncio
import re
import uuid
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import httpx
import pytest
from httpx import ASGITransport, AsyncClient, Response
from myauth_config import parse_config
from myauth_db import SetupError, migrate
from myauth_server.app import create_app
from myauth_server.mail import Mailer, mailer_from_env
from myauth_server.tokens import generate_key

ISSUER = "https://auth.example.com"
AMA = {"email": "ama@example.com", "password": "correct horse"}
EMAIL = """
email:
  sender_name: Ama's Shop
  verify_url: https://shop.example.com/verify
  reset_url: https://shop.example.com/reset
"""


class Inbox:
    """Stands in for the mail server."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, str]] = []
        self.broken = False

    async def send(self, to: str, sender_name: str, subject: str, text: str) -> None:
        if self.broken:
            raise ConnectionRefusedError
        self.messages.append((to, text))

    def token(self, page: str) -> str:
        """The token from the newest email, which must link to `page`."""
        found = re.search(rf"https://shop\.example\.com/{page}#token=(\S+)", self.messages[-1][1])
        assert found, self.messages[-1][1]
        return found[1]


@pytest.fixture
def inbox() -> Inbox:
    return Inbox()


@pytest.fixture
async def db(database: str) -> AsyncIterator[Any]:
    conn = await asyncpg.connect(database)
    await conn.execute("ALTER TABLE app_users ADD verified boolean NOT NULL DEFAULT false")
    await migrate(conn)
    yield conn
    await conn.close()


@pytest.fixture
def email_config(config_text: str) -> str:
    return config_text.replace("is_active: active", "is_active: active, email_verified: verified")


@pytest.fixture
async def client(
    database: str, db: Any, email_config: str, redis_url: str, inbox: Inbox
) -> AsyncIterator[AsyncClient]:
    config = parse_config(email_config + EMAIL)
    app = create_app(config, database, redis_url, generate_key(), ISSUER, inbox)  # type: ignore[arg-type]
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app), base_url="http://test/v1") as http,
    ):
        yield http


async def post(client: AsyncClient, path: str, **body: str) -> Response:
    return await client.post(path, json=body)


async def sign_up(client: AsyncClient, inbox: Inbox) -> None:
    assert (await post(client, "/register", **AMA)).status_code == 202
    assert (await post(client, "/verify-email", token=inbox.token("verify"))).status_code == 204


async def test_login_needs_a_verified_email(client: AsyncClient, inbox: Inbox) -> None:
    await post(client, "/register", **AMA)
    assert (await post(client, "/login", **AMA)).status_code == 403
    # Only someone with the right password learns that the email is not verified.
    assert (await post(client, "/login", **{**AMA, "password": "wrong"})).status_code == 401
    token = inbox.token("verify")
    assert (await post(client, "/verify-email", token=token)).status_code == 204
    assert (await post(client, "/login", **AMA)).status_code == 200
    assert (await post(client, "/verify-email", token=token)).status_code == 400


async def test_reset_changes_the_password_and_ends_every_session(
    client: AsyncClient, inbox: Inbox
) -> None:
    await sign_up(client, inbox)
    session = (await post(client, "/login", **AMA)).json()["refresh_token"]
    await post(client, "/forgot-password", email=AMA["email"])
    token, new = inbox.token("reset"), {**AMA, "password": "battery staple"}
    assert (
        await post(client, "/reset-password", token=token, password=new["password"])
    ).status_code == 204
    assert (await post(client, "/refresh", refresh_token=session)).status_code == 401
    assert (await post(client, "/login", **AMA)).status_code == 401
    assert (await post(client, "/login", **new)).status_code == 200
    again = await post(client, "/reset-password", token=token, password="another one")
    assert again.status_code == 400


async def test_responses_do_not_reveal_who_has_an_account(
    client: AsyncClient, inbox: Inbox
) -> None:
    await sign_up(client, inbox)
    stranger = {**AMA, "email": "kofi@example.com"}
    for path in ("/register", "/forgot-password", "/resend-verification"):
        known = await post(client, path, **AMA)
        unknown = await post(client, path, **stranger)
        assert (known.status_code, known.json()) == (unknown.status_code, unknown.json())
        assert known.status_code == 202


async def test_unknown_or_disabled_users_get_no_email(
    client: AsyncClient, inbox: Inbox, db: Any
) -> None:
    await post(client, "/forgot-password", email="nobody@example.com")
    assert inbox.messages == []
    await sign_up(client, inbox)
    await db.execute("UPDATE app_users SET active = false")
    sent = len(inbox.messages)
    await post(client, "/forgot-password", email=AMA["email"])
    assert len(inbox.messages) == sent


async def test_owner_takes_back_an_account_someone_else_made_with_their_email(
    client: AsyncClient, inbox: Inbox
) -> None:
    attacker = {**AMA, "password": "attackers password"}
    await post(client, "/register", **attacker)
    await post(client, "/register", **AMA)  # the owner signs up later
    # The owner is sent a link to set a password, not one that approves the attacker's.
    token = inbox.token("reset")
    await post(client, "/reset-password", token=token, password=AMA["password"])
    assert (await post(client, "/login", **attacker)).status_code == 401
    assert (await post(client, "/login", **AMA)).status_code == 200


async def test_links_cannot_be_swapped_reused_or_outlived(
    client: AsyncClient, inbox: Inbox, db: Any
) -> None:
    await post(client, "/register", **AMA)
    verify = inbox.token("verify")
    swapped = await post(client, "/reset-password", token=verify, password="new password")
    assert swapped.status_code == 400

    await db.execute("UPDATE myauth.email_tokens SET expires_at = now()")
    assert (await post(client, "/verify-email", token=verify)).status_code == 400

    await post(client, "/forgot-password", email=AMA["email"])
    reset = inbox.token("reset")
    await db.execute("UPDATE app_users SET email_address = 'new@example.com'")
    changed = await post(client, "/reset-password", token=reset, password="new password")
    assert changed.status_code == 400


async def test_one_link_used_twice_at_once_works_once(client: AsyncClient, inbox: Inbox) -> None:
    await post(client, "/register", **AMA)
    token = inbox.token("verify")
    responses = await asyncio.gather(
        *(post(client, "/verify-email", token=token) for _ in range(5))
    )
    assert sorted(r.status_code for r in responses) == [204, 400, 400, 400, 400]


async def test_tokens_are_stored_only_as_hashes(client: AsyncClient, inbox: Inbox, db: Any) -> None:
    await post(client, "/register", **AMA)
    stored = await db.fetchval("SELECT token_hash FROM myauth.email_tokens")
    assert inbox.token("verify").encode() not in stored


async def test_an_inbox_cannot_be_flooded(client: AsyncClient, inbox: Inbox) -> None:
    await sign_up(client, inbox)
    statuses = [
        (await post(client, "/forgot-password", email=AMA["email"])).status_code for _ in range(6)
    ]
    assert statuses == [202] * 4 + [429] * 2  # signing up was the first of five
    assert len(inbox.messages) == 5


async def test_reset_ends_a_lockout(client: AsyncClient, inbox: Inbox) -> None:
    await sign_up(client, inbox)
    for _ in range(11):
        response = await post(client, "/login", **{**AMA, "password": "wrong"})
    assert response.status_code == 429
    await post(client, "/forgot-password", email=AMA["email"])
    await post(client, "/reset-password", token=inbox.token("reset"), password="battery staple")
    assert (await post(client, "/login", **{**AMA, "password": "battery staple"})).is_success


async def test_a_mail_failure_is_logged_and_can_be_retried(
    client: AsyncClient, inbox: Inbox, caplog: pytest.LogCaptureFixture
) -> None:
    inbox.broken = True
    assert (await post(client, "/register", **AMA)).status_code == 202
    assert "could not send a verify email: ConnectionRefusedError" in caplog.text
    inbox.broken = False
    await post(client, "/resend-verification", email=AMA["email"])
    assert (await post(client, "/verify-email", token=inbox.token("verify"))).status_code == 204


async def test_a_project_with_email_needs_a_mail_server(
    database: str, email_config: str, redis_url: str
) -> None:
    config = parse_config(email_config + EMAIL)
    with pytest.raises(SetupError, match="SMTP_HOST"):
        create_app(config, database, redis_url, generate_key(), ISSUER)


async def test_a_real_mail_server_receives_the_message() -> None:
    to = f"{uuid.uuid4().hex}@example.com"
    mailer = Mailer("127.0.0.1", 1025, "auth@example.com")
    await mailer.send(to, "Ama's Shop", "Hello", "Open https://shop.example.com/verify#token=abc")
    async with httpx.AsyncClient(base_url="http://127.0.0.1:8025/api/v1") as mailpit:
        found = (await mailpit.get("/search", params={"query": f"to:{to}"})).json()["messages"]
        [message] = found
        assert message["From"] == {"Name": "Ama's Shop", "Address": "auth@example.com"}
        text = (await mailpit.get(f"/message/{message['ID']}")).json()["Text"]
    assert "https://shop.example.com/verify#token=abc" in text


async def test_addresses_cannot_smuggle_in_extra_recipients() -> None:
    mailer = Mailer("127.0.0.1", 1025, "auth@example.com")
    for to in ("a@example.com, b@example.com", "a@example.com\nBcc: b@example.com"):
        with pytest.raises(ValueError):
            await mailer.send(to, "Shop", "Hello", "Hi")


def test_mail_settings_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("SMTP_HOST", "SMTP_PORT", "SMTP_USERNAME", "SMTP_PASSWORD", "EMAIL_FROM"):
        monkeypatch.delenv(name, raising=False)
    assert mailer_from_env() is None
    monkeypatch.setenv("SMTP_HOST", "smtp.example.com")
    with pytest.raises(SetupError, match="EMAIL_FROM is not set"):
        mailer_from_env()
    monkeypatch.setenv("EMAIL_FROM", "auth@example.com")
    monkeypatch.setenv("SMTP_PASSWORD", "hunter2")
    mailer = mailer_from_env()
    assert mailer and mailer.port == 587
    assert "hunter2" not in repr(mailer)


async def test_email_events_are_recorded(client: AsyncClient, db: Any, inbox: Inbox) -> None:
    await post(client, "/register", **AMA)
    await post(client, "/login", **AMA)
    await post(client, "/verify-email", token=inbox.token("verify"))
    await post(client, "/forgot-password", email=AMA["email"])
    await post(client, "/reset-password", token=inbox.token("reset"), password="another horse")
    rows = await db.fetch("SELECT event, user_id FROM myauth.audit_log ORDER BY id")
    assert [tuple(row) for row in rows] == [
        ("registered", "1"),
        ("login_unverified", "1"),
        ("email_verified", "1"),
        ("password_reset", "1"),
    ]
