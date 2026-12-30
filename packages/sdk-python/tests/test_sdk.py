import asyncio
from datetime import timedelta
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI, Request, WebSocket
from myauth_sdk import AuthMiddleware, AuthUnavailable, InvalidToken, Verifier, verifier
from myauth_server.tokens import TokenSigner, generate_key
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

ISSUER = "https://auth.example.com"


def signer(pem: bytes | None = None, **changes: Any) -> TokenSigner:
    settings = {"issuer": ISSUER, "audience": "shop", "ttl": timedelta(minutes=10)} | changes
    return TokenSigner(pem or generate_key(), **settings)


class AuthServer:
    """Stands in for the network: serves public keys, counts requests, can go down."""

    def __init__(self, signer: TokenSigner) -> None:
        self.signer = signer
        self.requests = 0
        self.down = False

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        assert str(request.url) == f"{ISSUER}/.well-known/jwks.json"
        self.requests += 1
        await asyncio.sleep(0)
        return httpx.Response(500) if self.down else httpx.Response(200, json=self.signer.jwks)

    def verifier(self) -> Verifier:
        return Verifier(ISSUER, "shop", transport=httpx.MockTransport(self))


@pytest.fixture
def server() -> AuthServer:
    return AuthServer(signer())


async def test_valid_tokens_need_only_one_key_fetch(server: AuthServer) -> None:
    check = server.verifier()
    token = server.signer.issue("42", "session-1")
    users = await asyncio.gather(*(check.verify(token) for _ in range(20)))
    assert {(user.id, user.session_id) for user in users} == {("42", "session-1")}
    assert server.requests == 1


async def test_tokens_that_must_be_rejected(server: AuthServer) -> None:
    pem = generate_key()
    server.signer = signer(pem)
    good = server.signer.issue("42", "s")
    head, body, signature = good.split(".")
    kid = jwt.get_unverified_header(good)["kid"]
    public = server.signer.jwks["keys"][0]["x"]
    claims = jwt.decode(good, options={"verify_signature": False})
    bad = {
        "another project": signer(pem, audience="blog").issue("42", "s"),
        "another issuer": signer(pem, issuer="https://evil.example").issue("42", "s"),
        "expired": signer(pem, ttl=timedelta(minutes=-1)).issue("42", "s"),
        "another key": signer().issue("42", "s"),
        "tampered": f"{head}.{body[:-2]}AA.{signature}",
        "unsigned": jwt.encode(claims, None, algorithm="none", headers={"kid": kid}),
        "public key used as a secret": jwt.encode(
            claims, public, algorithm="HS256", headers={"kid": kid}
        ),
        "not a token": "abc",
        "empty": "",
    }
    check = server.verifier()
    assert (await check.verify(good)).id == "42"
    for reason, token in bad.items():
        with pytest.raises(InvalidToken):
            await check.verify(token)
            pytest.fail(f"accepted: {reason}")


async def test_cached_keys_outlive_the_auth_server(
    server: AuthServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    check = server.verifier()
    token = server.signer.issue("42", "s")
    await check.verify(token)
    server.down = True
    monkeypatch.setattr(verifier, "REFETCH_SECONDS", 0)
    monkeypatch.setattr(verifier, "RETRY_SECONDS", 0)
    assert (await check.verify(token)).id == "42"
    assert server.requests == 2


async def test_no_keys_at_all_is_unavailable_not_invalid(server: AuthServer) -> None:
    server.down = True
    with pytest.raises(AuthUnavailable):
        await server.verifier().verify(server.signer.issue("42", "s"))


async def test_new_signing_key_is_picked_up(
    server: AuthServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    check = server.verifier()
    await check.verify(server.signer.issue("42", "s"))
    server.signer = signer()
    monkeypatch.setattr(verifier, "RETRY_SECONDS", 0)
    assert (await check.verify(server.signer.issue("42", "s"))).id == "42"


async def test_made_up_key_ids_cannot_flood_the_auth_server(server: AuthServer) -> None:
    check = server.verifier()
    await check.verify(server.signer.issue("42", "s"))
    for _ in range(10):
        with pytest.raises(InvalidToken):
            await check.verify(signer().issue("42", "s"))
    assert server.requests == 1


@pytest.fixture
def web(server: AuthServer) -> TestClient:
    app = FastAPI()
    app.add_middleware(AuthMiddleware, verifier=server.verifier(), public=["/open"])

    @app.get("/open")
    async def public_page() -> str:
        return "hello"

    @app.get("/me")
    async def me(request: Request) -> str:
        return str(request.state.user.id)

    @app.websocket("/live")
    async def live(socket: WebSocket) -> None:
        await socket.accept()
        await socket.send_text(socket.state.user.id)
        await socket.close()

    return TestClient(app)


def test_middleware_protects_everything_not_listed(web: TestClient, server: AuthServer) -> None:
    token = server.signer.issue("42", "s")
    assert web.get("/open").status_code == 200
    assert web.get("/me", headers={"Authorization": f"Bearer {token}"}).json() == "42"
    for headers in ({}, {"Authorization": token}, {"Authorization": f"Basic {token}"}):
        response = web.get("/me", headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
    for path in ("/open/", "/open/../me", "//open", "/missing"):
        assert web.get(path).status_code == 401


def test_middleware_protects_websockets(web: TestClient, server: AuthServer) -> None:
    with pytest.raises(WebSocketDisconnect), web.websocket_connect("/live"):
        pass
    headers = {"Authorization": f"Bearer {server.signer.issue('42', 's')}"}
    with web.websocket_connect("/live", headers=headers) as socket:
        assert socket.receive_text() == "42"


def test_middleware_reports_unavailable(web: TestClient, server: AuthServer) -> None:
    server.down = True
    headers = {"Authorization": f"Bearer {server.signer.issue('42', 's')}"}
    assert web.get("/me", headers=headers).status_code == 503
