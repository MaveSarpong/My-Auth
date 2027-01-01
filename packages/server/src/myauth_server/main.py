import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn
from myauth_config import ConfigError, load_config
from myauth_db import SetupError, clean_url, database_url

from myauth_server.admin import add_commands, run_tenants
from myauth_server.app import create_app
from myauth_server.encryption import encryption_from_env, new_encryption_key
from myauth_server.environment import redis_url, require_env
from myauth_server.hosted import create_hosted_app
from myauth_server.mail import mailer_from_env
from myauth_server.tokens import generate_key


def keygen(path: Path) -> int:
    try:
        # O_EXCL refuses to replace a key: that would sign every user out.
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        print(f"Could not create {path}: {exc.strerror}", file=sys.stderr)
        return 1
    with os.fdopen(descriptor, "wb") as file:
        file.write(generate_key())
    print(f"Created {path}. Keep it secret and out of git.")
    return 0


def run(
    config_path: Path, key_path: Path, other_keys: list[Path], issuer: str, host: str, port: int
) -> int:
    try:
        config = load_config(config_path)
        app = create_app(
            config,
            database_url(config),
            redis_url(),
            key_path.read_bytes(),
            issuer,
            mailer_from_env(),
            [path.read_bytes() for path in other_keys],
        )
    except (ConfigError, SetupError) as exc:
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"Could not load a signing key: {exc}", file=sys.stderr)
        return 1
    uvicorn.run(app, host=host, port=port)
    return 0


def run_hosted(public_url: str, host: str, port: int) -> int:
    try:
        app = create_hosted_app(
            clean_url(require_env("MYAUTH_CONTROL_DATABASE_URL")),
            redis_url(),
            encryption_from_env(),
            public_url,
            mailer_from_env(),
        )
    except SetupError as exc:
        for problem in exc.problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    uvicorn.run(app, host=host, port=port)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="myauth-server")
    commands = parser.add_subparsers(required=True, dest="command", metavar="command")

    keygen_parser = commands.add_parser("keygen", help="create a signing key")
    keygen_parser.add_argument("path", nargs="?", type=Path, default=Path("signing.pem"))

    run_parser = commands.add_parser("run", help="start the server for one project")
    run_parser.add_argument("--config", type=Path, default=Path("auth.yaml"))
    run_parser.add_argument("--key", type=Path, default=Path("signing.pem"))
    run_parser.add_argument(
        "--other-key",
        type=Path,
        action="append",
        default=[],
        help="also accept tokens signed with this key; used while replacing a key",
    )
    run_parser.add_argument("--issuer", help="public URL of this server, written into tokens")
    run_parser.add_argument("--host", default="127.0.0.1")
    run_parser.add_argument("--port", type=int, default=8000)

    hosted_parser = commands.add_parser("run-hosted", help="start the server for many projects")
    hosted_parser.add_argument("--public-url", help="public URL of this server")
    hosted_parser.add_argument("--host", default="127.0.0.1")
    hosted_parser.add_argument("--port", type=int, default=8000)

    commands.add_parser("new-encryption-key", help="print a key for MYAUTH_ENCRYPTION_KEY")
    add_commands(commands)

    args = parser.parse_args(argv)
    if args.command == "tenants":
        return run_tenants(args)
    if args.command == "new-encryption-key":
        print(new_encryption_key())
        return 0
    if args.command == "keygen":
        return keygen(args.path)
    local_url = f"http://localhost:{args.port}"
    if args.command == "run-hosted":
        return run_hosted(args.public_url or local_url, args.host, args.port)
    return run(
        args.config, args.key, args.other_key, args.issuer or local_url, args.host, args.port
    )
