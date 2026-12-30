"""The auth.yaml contract.

In hosted mode this file is written by a tenant and read by our server, so it is
untrusted input. Table and column names end up in SQL, where they cannot be bound
as parameters, so the identifier pattern below is a security boundary.
"""

import re
from typing import Annotated, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}")  # 63 is Postgres' length limit
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")
_ORIGIN = re.compile(r"(https://[a-z0-9.-]+|http://(localhost|127\.0\.0\.1))(:[0-9]+)?")
_PROJECT = re.compile(r"[a-z][a-z0-9-]{1,38}[a-z0-9]")


def _check_identifier(value: str) -> str:
    if not _IDENTIFIER.fullmatch(value):
        raise ValueError(
            "must be a plain SQL name: letters, digits and underscores, "
            "not starting with a digit, 63 characters at most"
        )
    return value


def _check_env_name(value: str) -> str:
    if not _ENV_NAME.fullmatch(value):
        raise ValueError(
            "must be the NAME of an environment variable, such as DATABASE_URL. "
            "Never put the connection string itself in this file"
        )
    return value


def _check_project(value: str) -> str:
    if not _PROJECT.fullmatch(value):
        raise ValueError("must be 3 to 40 characters: lowercase letters, digits and hyphens")
    return value


def _check_origin(value: str) -> str:
    if not _ORIGIN.fullmatch(value):
        raise ValueError(
            "must look like https://shop.example.com, in lowercase with no path or trailing "
            "slash. http is only allowed for localhost, and * is not allowed"
        )
    return value


Identifier = Annotated[str, AfterValidator(_check_identifier)]
EnvName = Annotated[str, AfterValidator(_check_env_name)]
Origin = Annotated[str, AfterValidator(_check_origin)]
ProjectSlug = Annotated[str, AfterValidator(_check_project)]


class _Section(BaseModel):
    # Unknown keys are errors: a typo in a security setting must not be ignored.
    # Strict mode stops YAML values such as "yes" or 1 from being read as booleans.
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class Database(_Section):
    type: Literal["postgres"]
    url_env: EnvName = "DATABASE_URL"


class UserFields(_Section):
    """Where each canonical user attribute lives in the tenant's own table."""

    id: Identifier
    email: Identifier
    password_hash: Identifier | None = None
    email_verified: Identifier | None = None
    is_active: Identifier | None = None

    @model_validator(mode="after")
    def _columns_are_distinct(self) -> Self:
        columns = [column for column in self.model_dump().values() if column is not None]
        if len(columns) != len(set(columns)):
            raise ValueError("two fields point at the same column")
        return self


class Users(_Section):
    db_schema: Identifier = Field(default="public", alias="schema")
    table: Identifier
    fields: UserFields


class OAuth(_Section):
    google: bool = False
    github: bool = False


class Auth(_Section):
    password: bool = True
    oauth: OAuth = OAuth()


class Tokens(_Section):
    # The access TTL is also the worst-case time for a killed session to die,
    # because SDKs verify tokens locally. Hence the low ceiling.
    access_ttl_minutes: int = Field(default=10, ge=1, le=60)
    refresh_ttl_days: int = Field(default=30, ge=1, le=90)


class AuthConfig(_Section):
    version: Literal[1]
    project: ProjectSlug
    database: Database
    users: Users
    auth: Auth = Auth()
    tokens: Tokens = Tokens()
    # Websites whose pages may call the auth server from a browser (CORS).
    allowed_origins: list[Origin] = []

    @model_validator(mode="after")
    def _login_methods_are_usable(self) -> Self:
        if not (self.auth.password or self.auth.oauth.google or self.auth.oauth.github):
            raise ValueError("enable at least one login method under auth")
        if self.auth.password and self.users.fields.password_hash is None:
            raise ValueError("auth.password is on, so users.fields.password_hash is required")
        return self
