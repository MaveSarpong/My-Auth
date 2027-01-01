import copy
from pathlib import Path
from typing import Any

import pytest
import yaml
from myauth_config import AuthConfig, ConfigError, load_config, parse_config

VALID: dict[str, Any] = {
    "version": 1,
    "project": "my-app",
    "database": {"type": "postgres", "url_env": "DATABASE_URL"},
    "users": {
        "table": "app_users",
        "fields": {"id": "user_id", "email": "email_address", "password_hash": "pwd_hash"},
    },
}


def parse_with(path: str, value: object) -> AuthConfig:
    data = copy.deepcopy(VALID)
    *parents, key = path.split(".")
    section = data
    for parent in parents:
        section = section.setdefault(parent, {})
    section[key] = value
    return parse_config(yaml.safe_dump(data))


def test_minimal_config_gets_safe_defaults() -> None:
    config = parse_config(yaml.safe_dump(VALID))
    assert config.users.db_schema == "public"
    assert config.auth.password is True
    assert config.auth.oauth.google is False
    assert config.tokens.access_ttl_minutes == 10


@pytest.mark.parametrize("path", ["users.schema", "users.table", "users.fields.email"])
@pytest.mark.parametrize(
    "name", ['users"; DROP TABLE x; --', "a b", "public.users", "1st", "", "users\n", "a" * 64]
)
def test_unsafe_sql_names_are_rejected(path: str, name: str) -> None:
    with pytest.raises(ConfigError, match="plain SQL name"):
        parse_with(path, name)


def test_pasted_connection_string_is_rejected_without_echoing_it() -> None:
    with pytest.raises(ConfigError) as caught:
        parse_with("database.url_env", "postgres://admin:hunter2@db/app")
    assert "NAME of an environment variable" in str(caught.value)
    assert "hunter2" not in str(caught.value)


def test_yaml_syntax_error_does_not_echo_the_file() -> None:
    with pytest.raises(ConfigError) as caught:
        parse_config("version: 1\nurl: [hunter2")
    assert "not valid YAML" in str(caught.value)
    assert "hunter2" not in str(caught.value)


@pytest.mark.parametrize(
    ("path", "value", "expected"),
    [
        ("tokens.acces_ttl_minutes", 5, "unknown setting"),
        ("tokens.access_ttl_minutes", 0, "tokens.access_ttl_minutes"),
        ("tokens.access_ttl_minutes", 1440, "tokens.access_ttl_minutes"),
        ("auth.password", "true", "auth.password"),
        ("auth.password", False, "at least one login method"),
        ("users.fields.password_hash", None, "password_hash is required"),
        ("users.fields.email", "user_id", "same column"),
        ("database.type", "mongodb", "database.type"),
        ("project", "My App", "project"),
        ("version", 2, "version"),
    ],
)
def test_bad_settings_are_explained(path: str, value: object, expected: str) -> None:
    with pytest.raises(ConfigError, match=expected):
        parse_with(path, value)


def test_oauth_only_project_needs_no_password_column() -> None:
    data = copy.deepcopy(VALID)
    del data["users"]["fields"]["password_hash"]
    data["auth"] = {"password": False, "oauth": {"google": True}}
    assert parse_config(yaml.safe_dump(data)).auth.oauth.google is True


def test_every_problem_is_reported_at_once() -> None:
    data = copy.deepcopy(VALID)
    data["project"] = "X"
    data["users"]["table"] = "a b"
    with pytest.raises(ConfigError) as caught:
        parse_config(yaml.safe_dump(data))
    assert len(caught.value.problems) == 2


@pytest.mark.parametrize("text", ["", "just text", "- a\n- b"])
def test_non_mapping_documents_are_rejected(text: str) -> None:
    with pytest.raises(ConfigError, match="must contain settings"):
        parse_config(text)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="does not exist"):
        load_config(tmp_path / "auth.yaml")


def test_origins_default_to_none_and_accept_real_sites() -> None:
    assert parse_config(yaml.safe_dump(VALID)).allowed_origins == []
    origins = ["https://shop.example.com", "https://shop.example.com:8443", "http://localhost:3000"]
    assert parse_with("allowed_origins", origins).allowed_origins == origins


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "null",
        "shop.example.com",
        "https://*.example.com",
        "https://shop.example.com/",
        "https://Shop.example.com",
        "http://shop.example.com",
        "http://localhost.evil.com",
    ],
)
def test_unsafe_or_unusable_origins_are_rejected(origin: str) -> None:
    with pytest.raises(ConfigError, match="allowed_origins.0: must look like"):
        parse_with("allowed_origins", [origin])


EMAIL = {
    "sender_name": "My Shop",
    "verify_url": "https://shop.example.com/verify",
    "reset_url": "http://localhost:3000/reset",
}


def test_email_needs_somewhere_to_record_verification() -> None:
    with pytest.raises(ConfigError, match="email_verified is required"):
        parse_with("email", EMAIL)
    data = copy.deepcopy(VALID)
    data["users"]["fields"]["email_verified"] = "verified"
    data["email"] = EMAIL
    assert parse_config(yaml.safe_dump(data)).email is not None


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("verify_url", "http://shop.example.com/verify"),
        ("verify_url", "https://shop.example.com/verify?next=x"),
        ("verify_url", "https://shop.example.com@evil.example/verify"),
        ("reset_url", "javascript:alert(1)"),
        ("sender_name", "Shop\nBcc: everyone@example.com"),
        ("sender_name", "Visit https://evil.example"),
        ("sender_name", ""),
    ],
)
def test_unsafe_email_settings_are_rejected(key: str, value: str) -> None:
    with pytest.raises(ConfigError, match=f"email.{key}: must"):
        parse_with("email", {**EMAIL, key: value})
