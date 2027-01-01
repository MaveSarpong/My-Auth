import os

from myauth_db import SetupError


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SetupError([f"environment variable {name} is not set"])
    return value


def password_workers() -> int:
    """How many passwords to hash at once. Each one needs 64 MiB of memory."""
    value = os.environ.get("MYAUTH_PASSWORD_WORKERS")
    if not value:
        # In a container this counts the whole machine's cores, not the container's share.
        return os.cpu_count() or 1
    if not value.isdecimal() or int(value) < 1:
        raise SetupError(["MYAUTH_PASSWORD_WORKERS must be a whole number, 1 or more"])
    return int(value)


def redis_url() -> str:
    url = require_env("REDIS_URL")
    if not url.startswith(("redis://", "rediss://")):
        raise SetupError(["REDIS_URL must start with redis:// or rediss://"])
    return url
