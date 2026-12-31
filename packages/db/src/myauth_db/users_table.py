"""Checks that the tenant's users table really looks the way auth.yaml says."""

from dataclasses import dataclass
from typing import Any

from myauth_config import AuthConfig

from myauth_db.connection import SetupError
from myauth_db.migrations import pending_migrations

ARGON2_HASH_LENGTH = 97


@dataclass(frozen=True)
class UsersTable:
    """SQL fragments for the tenant's table. Names are validated and quoted."""

    table: str
    id: str
    id_type: str
    generate_id: bool  # a uuid column with no database default
    email: str
    password_hash: str | None
    email_verified: str | None
    is_active: str | None


def _quote(name: str) -> str:
    return f'"{name}"'


async def inspect_users_table(conn: Any, config: AuthConfig) -> UsersTable:
    users, fields = config.users, config.users.fields
    name = f"{users.db_schema}.{users.table}"
    oid = await conn.fetchval(
        """
        SELECT c.oid FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p')
        """,
        users.db_schema,
        users.table,
    )
    if oid is None:
        raise SetupError([f"table {name} does not exist"])

    rows = await conn.fetch(
        """
        SELECT attname, attnum, atttypmod, format_type(atttypid, NULL) AS type,
               attnotnull AND NOT atthasdef AND attidentity = '' AS must_be_supplied
        FROM pg_attribute WHERE attrelid = $1 AND attnum > 0 AND NOT attisdropped
        """,
        oid,
    )
    columns = {row["attname"]: row for row in rows}
    mapped = {key: column for key, column in fields.model_dump().items() if column is not None}

    missing = [
        f"users.fields.{key}: {name} has no column {column}"
        for key, column in mapped.items()
        if column not in columns
    ]
    if missing:
        raise SetupError(missing)

    problems = []
    for key in ("email_verified", "is_active"):
        if key in mapped and columns[mapped[key]]["type"] != "boolean":
            problems.append(f"users.fields.{key}: column {mapped[key]} must be a boolean")

    unique_email = await conn.fetchval(
        """
        SELECT EXISTS (
            SELECT 1 FROM pg_index WHERE indrelid = $1 AND indisunique AND indisvalid
            AND indpred IS NULL AND indnkeyatts = 1 AND indkey[0] = $2
        )
        """,
        oid,
        columns[fields.email]["attnum"],
    )
    if not unique_email:
        problems.append(f"column {fields.email} needs a unique constraint")

    if config.auth.password and fields.password_hash is not None:
        column = columns[fields.password_hash]
        limit = column["atttypmod"] - 4  # Postgres stores varchar(n) as n + 4
        if column["type"] not in ("text", "character varying"):
            problems.append(f"column {fields.password_hash} must be text or varchar")
        elif 0 <= limit < ARGON2_HASH_LENGTH:
            problems.append(
                f"column {fields.password_hash} holds {limit} characters, but password "
                f"hashes need {ARGON2_HASH_LENGTH}; make it text"
            )

    # Registration fills the mapped columns, plus the ID if it is a uuid.
    id_column = columns[fields.id]
    generate_id = id_column["must_be_supplied"] and id_column["type"] == "uuid"
    filled = set(mapped.values())
    if not generate_id:
        filled.remove(fields.id)
    for column_name, column in columns.items():
        if column["must_be_supplied"] and column_name not in filled:
            problems.append(f"column {column_name} needs a default, or registration cannot fill it")

    if problems:
        raise SetupError(problems)

    return UsersTable(
        table=f"{_quote(users.db_schema)}.{_quote(users.table)}",
        id=_quote(fields.id),
        id_type=id_column["type"],
        generate_id=generate_id,
        email=_quote(fields.email),
        password_hash=_quote(fields.password_hash) if fields.password_hash else None,
        email_verified=_quote(fields.email_verified) if fields.email_verified else None,
        is_active=_quote(fields.is_active) if fields.is_active else None,
    )


async def check_database(conn: Any, config: AuthConfig) -> UsersTable:
    """Everything that must be true before the server can use this database."""
    if await pending_migrations(conn) > 0:
        raise SetupError(["the database is not up to date; run: myauth migrate"])
    return await inspect_users_table(conn, config)
