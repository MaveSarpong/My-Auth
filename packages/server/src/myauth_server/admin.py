"""The `myauth-server tenants` commands, for whoever runs the hosted server."""

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import asyncpg
from myauth_config import ConfigError, load_config
from myauth_db import SetupError, check_database, clean_url, migrate, open_pool

from myauth_server.encryption import Encryption
from myauth_server.registry import MIGRATIONS, SCHEMA, Registry


def add_commands(commands: Any) -> None:
    tenants = commands.add_parser("tenants", help="manage projects on a hosted server")
    actions = tenants.add_subparsers(required=True, dest="action", metavar="action")
    for name, summary in (
        ("add", "add a project; its database URL is read from TENANT_DATABASE_URL"),
        ("update", "replace a project's config and database URL"),
    ):
        action = actions.add_parser(name, help=summary)
        action.add_argument("config", nargs="?", type=Path, default=Path("auth.yaml"))
    for name in ("disable", "enable"):
        actions.add_parser(name, help=f"{name} a project").add_argument("project")
    actions.add_parser("list", help="list all projects")


def _env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SetupError([f"environment variable {name} is not set"])
    return value


async def _save(registry: Registry, action: str, path: Path) -> str:
    config = load_config(path)
    # A fixed name on purpose. Reading the variable named by the tenant's url_env
    # would let a tenant's file point at any secret in this environment.
    url = clean_url(_env("TENANT_DATABASE_URL"))
    pool = await open_pool(url, max_size=1)
    try:
        async with pool.acquire() as conn:
            await check_database(conn, config)
    finally:
        await pool.close()
    if action == "add":
        await registry.add(config, url)
        return f"Added {config.project}."
    await registry.update(config, url)
    return f"Updated {config.project}."


async def _run(args: argparse.Namespace) -> str:
    encryption = Encryption(_env("MYAUTH_ENCRYPTION_KEY"))
    pool = await open_pool(clean_url(_env("MYAUTH_CONTROL_DATABASE_URL")), max_size=1)
    try:
        async with pool.acquire() as conn:
            await migrate(conn, MIGRATIONS, SCHEMA)
        registry = Registry(pool, encryption)
        if args.action in ("add", "update"):
            return await _save(registry, args.action, args.config)
        if args.action == "list":
            tenants = await registry.list()
            lines = [f"{project}{'' if on else '  (disabled)'}" for project, on in tenants]
            return "\n".join(lines) or "No projects yet."
        await registry.set_active(args.project, args.action == "enable")
        return f"{args.project} is now {args.action}d."
    finally:
        await pool.close()


def run_tenants(args: argparse.Namespace) -> int:
    try:
        print(asyncio.run(_run(args)))
    except (ConfigError, SetupError) as exc:
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    except (OSError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
        print(f"Database error: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 0
