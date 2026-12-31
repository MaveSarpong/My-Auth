import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Annotated, Any

import asyncpg
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from myauth_config import AuthConfig
from myauth_db import DuplicateEmail, Session, SetupError
from pydantic import BaseModel, EmailStr, Field
from redis.asyncio import Redis

from myauth_server.limits import PER_ADDRESS, PER_EMAIL, TooManyAttempts, address_group
from myauth_server.passwords import Busy, Passwords, needs_upgrade
from myauth_server.project import Project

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


def connect_redis(url: str) -> Redis:
    return Redis.from_url(url, socket_timeout=0.5, socket_connect_timeout=0.5)


def create_app(
    config: AuthConfig, database_url: str, redis_url: str, key_pem: bytes, issuer: str
) -> FastAPI:
    """Self-hosted mode: one project, fixed for the life of the process."""
    redis = connect_redis(redis_url)
    passwords = Passwords()
    project = Project(config, database_url, key_pem, issuer, redis)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await project.store()  # refuse to start if the database is not usable
            yield
        finally:
            await project.close()
            passwords.close()
            await redis.aclose()

    return project_app(project, passwords, lifespan)


def add_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        # The default response echoes the input, which here includes passwords.
        detail = [{"field": e["loc"][-1], "message": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": detail}, status_code=422)

    @app.exception_handler(TooManyAttempts)
    async def too_many_attempts(_: Request, exc: TooManyAttempts) -> JSONResponse:
        return JSONResponse(
            {"detail": "Too many attempts. Try again later"},
            status_code=429,
            headers={"Retry-After": str(exc.retry_after)},
        )

    async def unavailable(request: Request, exc: Exception) -> JSONResponse:
        reason = str(exc) if isinstance(exc, SetupError) else type(exc).__name__
        logger.warning("%s refused: %s", request.url.path, reason)
        return JSONResponse(
            {"detail": "Temporarily unavailable"}, status_code=503, headers={"Retry-After": "1"}
        )

    for error in (
        Busy,
        SetupError,  # the project's database is not usable
        OSError,  # includes timeouts and every failure to connect
        asyncpg.InterfaceError,
        asyncpg.PostgresConnectionError,
        asyncpg.InsufficientResourcesError,
        asyncpg.OperatorInterventionError,
    ):
        app.add_exception_handler(error, unavailable)


def project_app(
    project: Project,
    passwords: Passwords,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]] | None = None,
) -> FastAPI:
    """The login endpoints for one project."""
    name = project.config.project
    app = FastAPI(title=f"myauth: {name}", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=project.config.allowed_origins,
        allow_methods=["POST"],
        allow_headers=["Content-Type"],
        expose_headers=["Retry-After"],  # so pages can say how long to wait
    )
    add_error_handlers(app)

    def token_pair(session: Session, response: Response) -> TokenPair:
        response.headers["Cache-Control"] = "no-store"
        return TokenPair(
            access_token=project.signer.issue(session.user_id, session.id),
            refresh_token=session.refresh_token,
            expires_in=project.signer.ttl_seconds,
        )

    async def limit_address(request: Request) -> None:
        host = request.client.host if request.client else "unknown"
        await project.limiter.count(PER_ADDRESS, address_group(host))

    if project.config.auth.password:

        @app.post("/register", status_code=201, dependencies=[Depends(limit_address)])
        async def register(body: Registration) -> Registered:
            store = await project.store()
            try:
                user_id = await store.create_user(
                    body.email, await passwords.hash(name, body.password)
                )
            except DuplicateEmail:
                raise HTTPException(409, "Email already registered") from None
            return Registered(id=user_id)

        @app.post("/login", dependencies=[Depends(limit_address)])
        async def login(body: Credentials, response: Response) -> TokenPair:
            # Counted before checking, so parallel guesses cannot slip through.
            await project.limiter.count(PER_EMAIL, body.email)
            store = await project.store()
            user = await store.find_user_by_email(body.email)
            stored = user.password_hash if user else None
            correct = await passwords.verify(name, body.password, stored)
            # One answer for every failure, so callers cannot probe for accounts.
            if not correct or user is None or stored is None or not user.is_active:
                raise HTTPException(401, "Invalid email or password")
            await project.limiter.clear(PER_EMAIL, body.email)
            if needs_upgrade(stored):
                upgraded = await passwords.hash(name, body.password)
                await store.replace_password_hash(user.id, stored, upgraded)
            return token_pair(await store.start_session(user.id), response)

    @app.post("/refresh")
    async def refresh(body: RefreshToken, response: Response) -> TokenPair:
        store = await project.store()
        session = await store.rotate_session(body.refresh_token)
        if session is None:
            raise HTTPException(401, "Session ended. Please log in again")
        return token_pair(session, response)

    @app.post("/logout", status_code=204)
    async def logout(body: RefreshToken) -> None:
        store = await project.store()
        await store.end_session(body.refresh_token)

    @app.get("/.well-known/jwks.json")
    async def jwks(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "public, max-age=300"
        return project.signer.jwks

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
