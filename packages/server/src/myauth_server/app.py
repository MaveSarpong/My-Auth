import logging
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Annotated, Any

import asyncpg
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from myauth_config import AuthConfig
from myauth_db import DuplicateEmail, Session, SetupError
from pydantic import BaseModel, Field
from redis.asyncio import Redis

from myauth_server.email_routes import add_email_routes
from myauth_server.limits import PER_EMAIL, TooManyAttempts
from myauth_server.mail import Mailer
from myauth_server.passwords import Busy, Passwords, needs_upgrade
from myauth_server.project import Project
from myauth_server.requests import (
    NewPassword,
    Registration,
    Text,
    client_address,
    count_guess,
    limit_address,
    record,
)

logger = logging.getLogger(__name__)


class Credentials(BaseModel):
    email: Text  # not EmailStr: existing users may have odd addresses
    password: str = Field(min_length=1, max_length=256)


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: NewPassword


class RefreshToken(BaseModel):
    refresh_token: Text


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
    config: AuthConfig,
    database_url: str,
    redis_url: str,
    key_pem: bytes,
    issuer: str,
    mailer: Mailer | None = None,
    other_keys: Sequence[bytes] = (),
) -> FastAPI:
    """Self-hosted mode: one project, fixed for the life of the process."""
    redis = connect_redis(redis_url)
    passwords = Passwords()
    project = Project(config, database_url, key_pem, issuer, redis, other_keys=other_keys)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            await project.store()  # refuse to start if the database is not usable
            yield
        finally:
            await project.close()
            passwords.close()
            await redis.aclose()

    return project_app(project, passwords, mailer, lifespan)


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
    mailer: Mailer | None = None,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[None]] | None = None,
) -> FastAPI:
    """The login endpoints for one project."""
    name = project.config.project
    app = FastAPI(title=f"myauth: {name}", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=project.config.allowed_origins,
        allow_methods=["POST"],
        allow_headers=["Content-Type", "Authorization"],
        expose_headers=["Retry-After"],  # so pages can say how long to wait
    )
    add_error_handlers(app)
    # A change that would break apps goes into a new version, beside this one.
    v1 = APIRouter(prefix="/v1")

    def token_pair(session: Session, response: Response) -> TokenPair:
        response.headers["Cache-Control"] = "no-store"
        return TokenPair(
            access_token=project.signer.issue(session.user_id, session.id),
            refresh_token=session.refresh_token,
            expires_in=project.signer.ttl_seconds,
        )

    email = project.config.email
    if email:
        if mailer is None:
            raise SetupError(["this project sends email, so SMTP_HOST must be set"])
        add_email_routes(v1, project, passwords, email, mailer)
    elif project.config.auth.password:
        # Without email there is no way to keep this private: the caller has to be
        # told that the address is taken.
        @v1.post("/register", status_code=201)
        async def register(body: Registration, request: Request) -> Registered:
            await limit_address(project, request)
            store = await project.store()
            password_hash = await passwords.hash(name, body.password)
            try:
                user_id = await store.create_user(body.email, password_hash)
            except DuplicateEmail:
                raise HTTPException(409, "Email already registered") from None
            await record(project, request, "registered", user_id)
            return Registered(id=user_id)

    if project.config.auth.password:

        @v1.post("/login")
        async def login(body: Credentials, request: Request, response: Response) -> TokenPair:
            await limit_address(project, request)
            # Counted before checking, so parallel guesses cannot slip through.
            await count_guess(project, request, body.email)
            store = await project.store()
            user = await store.find_user_by_email(body.email)
            stored = user.password_hash if user else None
            correct = await passwords.verify(name, body.password, stored)
            # One answer for every failure, so callers cannot probe for accounts.
            if not correct or user is None or stored is None or not user.is_active:
                await record(project, request, "login_failed", user.id if user else None)
                raise HTTPException(401, "Invalid email or password")
            await project.limiter.clear(PER_EMAIL, body.email)
            if email and not user.email_verified:
                await record(project, request, "login_unverified", user.id)
                raise HTTPException(403, "Confirm your email address first")
            if needs_upgrade(stored):
                upgraded = await passwords.hash(name, body.password)
                await store.replace_password_hash(user.id, stored, upgraded)
            session = await store.start_session(user.id)
            await record(project, request, "login", user.id)
            return token_pair(session, response)

        @v1.post("/change-password", status_code=204)
        async def change_password(
            body: PasswordChange,
            request: Request,
            access_token: Annotated[HTTPAuthorizationCredentials, Depends(HTTPBearer())],
        ) -> None:
            await limit_address(project, request)
            signed_in = project.signer.verify(access_token.credentials)
            store = await project.store()
            user = await store.find_user_by_id(signed_in[0]) if signed_in else None
            if signed_in is None or user is None or not user.is_active:
                raise HTTPException(401, "Not authenticated")
            # Shares the login lockout, or a stolen access token would allow more guesses.
            await count_guess(project, request, user.email)
            old = user.password_hash
            # 403, not 401: apps react to a 401 by refreshing and trying again.
            if not await passwords.verify(name, body.current_password, old) or old is None:
                await record(project, request, "password_change_failed", user.id)
                raise HTTPException(403, "Current password is wrong")
            new = await passwords.hash(name, body.new_password)
            if not await store.change_password(user.id, old, new, signed_in[1]):
                raise HTTPException(403, "Current password is wrong")
            await record(project, request, "password_changed", user.id)
            await project.limiter.clear(PER_EMAIL, user.email)

    @v1.post("/refresh")
    async def refresh(body: RefreshToken, request: Request, response: Response) -> TokenPair:
        store = await project.store()
        session = await store.rotate_session(body.refresh_token, client_address(request))
        if session is None:
            raise HTTPException(401, "Session ended. Please log in again")
        return token_pair(session, response)

    @v1.post("/logout", status_code=204)
    async def logout(body: RefreshToken, request: Request) -> None:
        store = await project.store()
        user_id = await store.end_session(body.refresh_token)
        if user_id:
            await record(project, request, "logout", user_id)

    app.include_router(v1)

    # No version: the SDK and monitoring look for these at fixed addresses.
    @app.get("/.well-known/jwks.json")
    async def jwks(response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "public, max-age=300"
        return project.signer.jwks

    @app.head("/health", include_in_schema=False)  # some uptime monitors only send HEAD
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return app
