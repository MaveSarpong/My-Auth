"""The control database: which tenants exist, and how to reach them.

It never holds users. Those stay in each tenant's own database.
"""

from dataclasses import dataclass, field
from typing import Any

import asyncpg
from myauth_config import AuthConfig
from myauth_db import SetupError

from myauth_server.encryption import Encryption
from myauth_server.tokens import generate_key

SCHEMA = "myauth_control"

# Same rule as the tenant migrations: never edit one that has shipped; append.
MIGRATIONS = [
    """
    CREATE TABLE myauth_control.tenants (
        project text PRIMARY KEY,
        config jsonb NOT NULL,
        database_url bytea NOT NULL,  -- encrypted
        signing_key bytea NOT NULL,   -- encrypted
        active boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now()
    );
    """,
]


@dataclass(frozen=True)
class Tenant:
    config: AuthConfig
    active: bool
    database_url: str = field(repr=False)  # kept out of logs and error messages
    signing_key: bytes = field(repr=False)


class Registry:
    def __init__(self, pool: Any, encryption: Encryption) -> None:
        self._pool = pool
        self._encryption = encryption

    async def add(self, config: AuthConfig, database_url: str) -> None:
        project = config.project
        try:
            await self._pool.execute(
                "INSERT INTO myauth_control.tenants (project, config, database_url, signing_key) "
                "VALUES ($1, $2, $3, $4)",
                project,
                config.model_dump_json(by_alias=True),
                self._encryption.encrypt(database_url, f"{project} database URL"),
                self._encryption.encrypt(generate_key().decode(), f"{project} signing key"),
            )
        except asyncpg.UniqueViolationError:
            raise SetupError([f"project {project} already exists; use: tenants update"]) from None

    async def update(self, config: AuthConfig, database_url: str) -> None:
        """Replaces the config and database URL. The signing key stays the same."""
        project = config.project
        result = await self._pool.execute(
            "UPDATE myauth_control.tenants SET config = $2, database_url = $3 WHERE project = $1",
            project,
            config.model_dump_json(by_alias=True),
            self._encryption.encrypt(database_url, f"{project} database URL"),
        )
        _require_match(result, project)

    async def set_active(self, project: str, active: bool) -> None:
        result = await self._pool.execute(
            "UPDATE myauth_control.tenants SET active = $2 WHERE project = $1", project, active
        )
        _require_match(result, project)

    async def get(self, project: str) -> Tenant | None:
        row = await self._pool.fetchrow(
            "SELECT config, active, database_url, signing_key "
            "FROM myauth_control.tenants WHERE project = $1",
            project,
        )
        if row is None:
            return None
        return Tenant(
            config=AuthConfig.model_validate_json(row["config"]),
            active=row["active"],
            database_url=self._encryption.decrypt(row["database_url"], f"{project} database URL"),
            signing_key=self._encryption.decrypt(
                row["signing_key"], f"{project} signing key"
            ).encode(),
        )

    async def list(self) -> list[tuple[str, bool]]:
        rows = await self._pool.fetch(
            "SELECT project, active FROM myauth_control.tenants ORDER BY project"
        )
        return [(row["project"], row["active"]) for row in rows]


def _require_match(result: str, project: str) -> None:
    if result == "UPDATE 0":
        raise SetupError([f"project {project} does not exist"])
