import json
from collections.abc import Awaitable, Callable, Collection, MutableMapping
from typing import Any

from myauth_sdk.verifier import AuthUnavailable, InvalidToken, Verifier

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]
App = Callable[[Scope, Receive, Send], Awaitable[None]]


class AuthMiddleware:
    """Requires a valid access token everywhere except the exact paths in `public`.

    Works with any ASGI framework. In FastAPI and Starlette, the signed-in user is
    `request.state.user`; on public paths that is not set.
    """

    def __init__(self, app: App, verifier: Verifier, public: Collection[str] = ()) -> None:
        if isinstance(public, str):
            raise TypeError("public must be a list of paths, not a single string")
        self._app = app
        self._verifier = verifier
        self._public = frozenset(public)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan" or scope["path"] in self._public:
            await self._app(scope, receive, send)
            return
        try:
            user = await self._verifier.verify(_bearer_token(scope))
        except InvalidToken:
            await _refuse(scope, send, 401, "Not authenticated", (b"www-authenticate", b"Bearer"))
            return
        except AuthUnavailable:
            await _refuse(scope, send, 503, "Temporarily unavailable", (b"retry-after", b"5"))
            return
        state = {**scope.get("state", {}), "user": user}
        await self._app({**scope, "state": state}, receive, send)


def _bearer_token(scope: Scope) -> str:
    values = [value for name, value in scope["headers"] if name == b"authorization"]
    if len(values) != 1:
        raise InvalidToken
    scheme, _, token = values[0].decode("latin-1").partition(" ")
    if scheme.lower() != "bearer":
        raise InvalidToken
    return str(token.strip())


async def _refuse(
    scope: Scope, send: Send, status: int, detail: str, header: tuple[bytes, bytes]
) -> None:
    if scope["type"] == "websocket":
        await send({"type": "websocket.close", "code": 1008})
        return
    headers = [(b"content-type", b"application/json"), header]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": json.dumps({"detail": detail}).encode()})
