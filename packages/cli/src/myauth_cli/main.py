import argparse
import asyncio
import sys
from collections.abc import Sequence
from pathlib import Path

import asyncpg
from myauth_config import AuthConfig, ConfigError, load_config
from myauth_db import SetupError, database_url, inspect_users_table, open_pool
from myauth_db import migrate as apply_migrations

DEFAULT_PATH = Path("auth.yaml")

TEMPLATE = """\
version: 1
project: my-app                # lowercase letters, digits and hyphens

database:
  type: postgres
  url_env: DATABASE_URL        # the variable's NAME; the secret stays in your environment

# Your existing users table. Right-hand values are your column names.
users:
  schema: public
  table: users
  fields:
    id: id
    email: email
    password_hash: password_hash
    # email_verified: email_verified
    # is_active: is_active

auth:
  password: true
  oauth:
    google: false
    github: false

tokens:
  access_ttl_minutes: 10       # also how long a revoked session can linger
  refresh_ttl_days: 30

# Websites whose pages may log in from the browser. Not needed for the same domain.
allowed_origins:
  - http://localhost:3000

# Email verification and password reset. Needs users.fields.email_verified.
# email:
#   sender_name: My App
#   verify_url: http://localhost:3000/verify-email      # your pages; see the README
#   reset_url: http://localhost:3000/reset-password
"""


def init(path: Path) -> int:
    try:
        with path.open("x", encoding="utf-8", newline="\n") as file:
            file.write(TEMPLATE)
    except FileExistsError:
        print(f"{path} already exists; leaving it alone.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Could not write {path}: {exc.strerror}", file=sys.stderr)
        return 1
    print(f"Created {path}. Edit it, then run: myauth validate")
    return 0


def validate(path: Path) -> int:
    try:
        config = load_config(path)
    except ConfigError as exc:
        print(f"{path} has {len(exc.problems)} problem(s):", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"{path} is valid (project: {config.project}).")
    return 0


async def _migrate(config: AuthConfig) -> int:
    pool = await open_pool(database_url(config), max_size=1)
    try:
        async with pool.acquire() as conn:
            # Check first, so a wrong mapping leaves the database untouched.
            await inspect_users_table(conn, config)
            return await apply_migrations(conn)
    finally:
        await pool.close()


def migrate(path: Path) -> int:
    try:
        applied = asyncio.run(_migrate(load_config(path)))
    except (ConfigError, SetupError) as exc:
        print("Nothing was changed:", file=sys.stderr)
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    except (OSError, asyncpg.PostgresError, asyncpg.InterfaceError) as exc:
        print(f"Migration failed and was rolled back: {exc}", file=sys.stderr)
        return 1
    print(f"Applied {applied} migration(s)." if applied else "Already up to date.")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="myauth")
    commands = parser.add_subparsers(required=True, metavar="command")
    for name, handler, summary in (
        ("init", init, "create a starter auth.yaml"),
        ("validate", validate, "check auth.yaml without connecting to anything"),
        ("migrate", migrate, "create the tables we need in your database"),
    ):
        command = commands.add_parser(name, help=summary)
        command.add_argument("path", nargs="?", type=Path, default=DEFAULT_PATH)
        command.set_defaults(handler=handler)
    args = parser.parse_args(argv)
    result: int = args.handler(args.path)
    return result
