import os

from myauth_db import SetupError


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SetupError([f"environment variable {name} is not set"])
    return value


def redis_url() -> str:
    url = require_env("REDIS_URL")
    if not url.startswith(("redis://", "rediss://")):
        raise SetupError(["REDIS_URL must start with redis:// or rediss://"])
    return url
