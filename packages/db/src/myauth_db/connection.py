import os
import re
from typing import Any

import asyncpg
from myauth_config import AuthConfig

IDLE_SECONDS = 60


class SetupError(Exception):
    """The tenant's database cannot be used yet. `problems` says why, one per line."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def clean_url(url: str) -> str:
    """Accept SQLAlchemy-style URLs such as postgresql+asyncpg://, and Neon's, which
    have a setting that asyncpg does not know and would pass on to the database."""
    url = re.sub(r"^(postgres(?:ql)?)\+\w+://", r"\1://", url)
    return re.sub(r"([?&])channel_binding=\w+(&|$)", r"\1", url).rstrip("?&")


def database_url(config: AuthConfig) -> str:
    """Read the connection string named by `url_env` from this process's environment.

    Only for the CLI and self-hosted mode. A hosted server must never call this:
    a tenant could name another tenant's variable.
    """
    name = config.database.url_env
    url = os.environ.get(name)
    if not url:
        raise SetupError([f"environment variable {name} is not set"])
    return clean_url(url)


async def _connect(*args: Any, **kwargs: Any) -> Any:
    try:
        return await asyncpg.connect(*args, **kwargs)
    except asyncpg.PostgresError as exc:
        # Postgres has many ways to refuse a connection. Callers need only one:
        # the database is unavailable, as opposed to a query being wrong.
        raise ConnectionError("the database refused the connection") from exc


async def open_pool(url: str, max_size: int = 10) -> Any:
    """Opens connections as needed and closes them again when idle.

    Connects once right away, so that a wrong URL is noticed here.
    """
    try:
        pool = await asyncpg.create_pool(
            url,
            connect=_connect,
            min_size=0,
            max_size=max_size,
            max_inactive_connection_lifetime=IDLE_SECONDS,
            timeout=5,
            command_timeout=5,
        )
        try:
            async with pool.acquire():
                pass
        except BaseException:
            pool.terminate()
            raise
    except (OSError, ValueError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
        # Only the type: driver messages can quote parts of the connection string.
        raise SetupError(
            [f"could not connect to the database ({type(exc.__cause__ or exc).__name__})"]
        ) from None
    return pool
