import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Annotated, Any

import asyncpg
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from myauth_config import AuthConfig
from myauth_db import (
    DuplicateEmail,
    Session,
    SetupError,
    Store,
    inspect_users_table,
    open_pool,
    pending_migrations,
)
from pydantic import BaseModel, EmailStr, Field

from myauth_server.passwords import Busy, Passwords, needs_upgrade
from myauth_server.tokens import TokenSigner

logger = logging.getLogger(__name__)

# Postgres text cannot hold NUL characters.
_Text = Annotated[str, Field(min_length=1, max_length=320, pattern=r"^[^\x00]+$")]


class Registration(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=256)


class Credentials(BaseModel):
    email: _Text  # not EmailStr: existing users may have odd addresses
    password: str = Field(min_length=1, max_length=256)


class RefreshToken(BaseModel):
    refresh_token: _Text


class Registered(BaseModel):
    id: str


class TokenPair(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int


def create_app(config: AuthConfig, database_url: str, key_pem: bytes, issuer: str) -> FastAPI:
    """Self-hosted mode: one tenant, fixed for the life of the process."""
    signer = TokenSigner(
        key_pem, issuer, config.project, timedelta(minutes=config.tokens.access_ttl_minutes)
    )
    passwords = Passwords()
    store: Store  # set at startup, once the database has been checked

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        nonlocal store
        pool = await open_pool(database_url)
        try:
            async with pool.acquire() as conn:
                if await pending_migrations(conn) > 0:
                    raise SetupError(["the database is not up to date; run: myauth migrate"])
                users = await inspect_users_table(conn, config)
            store = Store(pool, users, timedelta(days=config.tokens.refresh_ttl_days))
            yield
        finally:
            passwords.close()
            await pool.close()

    app = FastAPI(title="myauth", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        # The default response echoes the input, which here includes passwords.
        detail = [{"field": e["loc"][-1], "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": detail}, status_code=422)

    async def unavailable(_: Request, exc: Exception) -> JSONResponse:
        logger.warning("request refused: %s", type(exc).__name__)
        return JSONResponse(
            {"detail": "Temporarily unavailable"}, status_code=503, headers={"Retry-After": "1"}
        )

    for error in (
        Busy,
        OSError,  # includes timeouts and every failure to connect
        asyncpg.InterfaceError,
        asyncpg.PostgresConnectionError,
        asyncpg.InsufficientResourcesError,
        asyncpg.OperatorInterventionError,
    ):
        app.add_exception_handler(error, unavailable)

    def token_pair(session: Session, response: Response) -> TokenPair:
        response.headers["Cache-Control"] = "no-store"
        return TokenPair(
            access_token=signer.issue(session.user_id, session.id),
            refresh_token=session.refresh_token,
            expires_in=signer.ttl_seconds,
        )

    if config.auth.password:

        @app.post("/register", status_code=201)
        async def register(body: Registration) -> Registered:
            try:
                user_id = await store.create_user(body.email, await passwords.hash(body.password))
            except DuplicateEmail:
                raise HTTPException(409, "Email already registered") from None
            return Registered(id=user_id)

        @app.post("/login")
        async def login(body: Credentials, response: Response) -> TokenPair:
            user = await store.find_user_by_email(body.email)
            stored = user.password_hash if user else None
            correct = await passwords.verify(body.password, stored)
            # One answer for every failure, so callers cannot probe for accounts.
            if not correct or user is None or stored is None or not user.is_active:
                raise HTTPException(401, "Invalid email or password")
            if needs_upgrade(stored):
                upgraded = await passwords.hash(body.password)
                await store.replace_password_hash(user.id, stored, upgraded)
            return token_pair(await store.start_session(user.id), response)

    @app.post("/refresh")
    async def refresh(body: RefreshToken, response: Response) -> TokenPair:
        session = await store.rotate_session(body.refresh_token)
        if session is None:
            raise HTTPException(401, "Session ended. Please log in again")
        return token_pair(session, response)

    @app.post("/logout", status_code=204)
    async def logout(body: RefreshToken) -> None:
        await store.end_session(body.refresh_token)

    @app.get("/.well-known/jwks.json")
    async def jwks(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "public, max-age=300"
        return signer.jwks

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
