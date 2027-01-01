"""Hosted mode: many projects on one server, each at /t/<project>/."""

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace

import asyncpg
from fastapi import FastAPI, HTTPException
from myauth_db import SetupError, migrate, open_pool
from redis.asyncio import Redis
from starlette.types import Receive, Scope, Send

from myauth_server.app import add_error_handlers, connect_redis, project_app
from myauth_server.encryption import Encryption
from myauth_server.mail import Mailer
from myauth_server.passwords import Passwords
from myauth_server.project import Project
from myauth_server.registry import MIGRATIONS, SCHEMA, Registry, Tenant

logger = logging.getLogger(__name__)

# How long a change made with `myauth-server tenants` can take to apply.
RECHECK_SECONDS = 30
CONNECTIONS_PER_PROJECT = 5


@dataclass
class _Loaded:
    tenant: Tenant
    project: Project
    app: FastAPI
    checked_at: float


class Projects:
    """Loads projects from the registry when first used, and sends requests to them.

    Every project has its own app, so nothing about one can leak into another. Only
    the password workers and the Redis connection are shared.
    """

    def __init__(
        self,
        registry: Registry,
        passwords: Passwords,
        redis: Redis,
        public_url: str,
        mailer: Mailer | None = None,
    ) -> None:
        self._registry = registry
        self._passwords = passwords
        self._redis = redis
        self._mailer = mailer
        self._public_url = public_url.rstrip("/")
        self._loaded: dict[str, _Loaded] = {}
        self._closing: set[asyncio.Task[None]] = set()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        app = await self._find(scope["path_params"]["project"])
        if app is None:
            raise HTTPException(404, "No such project")
        await app(scope, receive, send)

    async def _find(self, name: str) -> FastAPI | None:
        loaded = self._loaded.get(name)
        if loaded and time.monotonic() - loaded.checked_at < RECHECK_SECONDS:
            return loaded.app
        try:
            tenant = await self._registry.get(name)
        except (OSError, SetupError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
            if loaded is None:
                raise
            # The control database is down, or the encryption key does not fit it.
            # Projects that are already running should not be affected.
            logger.error("could not recheck %s: %s", name, type(exc).__name__)
            loaded.checked_at = time.monotonic()
            return loaded.app

        # Nothing below waits, so simultaneous requests cannot load a project twice.
        loaded = self._loaded.get(name)
        if (
            loaded
            and tenant
            and replace(tenant, signing_keys=()) == replace(loaded.tenant, signing_keys=())
        ):
            if tenant.signing_keys != loaded.tenant.signing_keys:
                loaded.project.set_keys(tenant.signing_keys[0], tenant.signing_keys[1:])
            loaded.tenant = tenant
            loaded.checked_at = time.monotonic()
            return loaded.app
        if loaded:
            self._unload(name)
        if tenant is None or not tenant.active:
            return None
        project = Project(
            tenant.config,
            tenant.database_url,
            tenant.signing_keys[0],
            f"{self._public_url}/t/{name}",
            self._redis,
            CONNECTIONS_PER_PROJECT,
            tenant.signing_keys[1:],
        )
        app = project_app(project, self._passwords, self._mailer)
        self._loaded[name] = _Loaded(tenant, project, app, time.monotonic())
        return app

    def _unload(self, name: str) -> None:
        # Closing waits for queries in progress, so it must not hold up this request.
        task = asyncio.create_task(self._loaded.pop(name).project.close())
        self._closing.add(task)  # keeps the task alive until it is done
        task.add_done_callback(self._closing.discard)

    async def close(self) -> None:
        for name in list(self._loaded):
            self._unload(name)
        await asyncio.gather(*self._closing, return_exceptions=True)


def create_hosted_app(
    control_url: str,
    redis_url: str,
    encryption: Encryption,
    public_url: str,
    mailer: Mailer | None = None,
) -> FastAPI:
    projects: Projects

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        nonlocal projects
        pool = await open_pool(control_url)
        passwords = Passwords()
        redis = connect_redis(redis_url)
        projects = Projects(Registry(pool, encryption), passwords, redis, public_url, mailer)
        try:
            async with pool.acquire() as conn:
                await migrate(conn, MIGRATIONS, SCHEMA)
            yield
        finally:
            await projects.close()
            passwords.close()
            await redis.aclose()
            await pool.close()

    app = FastAPI(title="myauth", lifespan=lifespan, docs_url=None, redoc_url=None)
    add_error_handlers(app)

    @app.head("/health", include_in_schema=False)  # some uptime monitors only send HEAD
    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    async def dispatch(scope: Scope, receive: Receive, send: Send) -> None:
        await projects(scope, receive, send)

    app.mount("/t/{project}", dispatch)
    return app
