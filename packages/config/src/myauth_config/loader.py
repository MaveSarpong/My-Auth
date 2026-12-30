from pathlib import Path

import yaml
from pydantic import ValidationError

from myauth_config.models import AuthConfig


class ConfigError(Exception):
    """The config is unusable. `problems` holds one readable line per mistake.

    Problems never quote the offending value, which could be a pasted secret.
    """

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


def parse_config(text: str) -> AuthConfig:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" near line {mark.line + 1}" if mark else ""
        # `from None`: the original error quotes the file's contents.
        raise ConfigError([f"not valid YAML{where}"]) from None

    if not isinstance(data, dict):
        raise ConfigError(["the file must contain settings such as 'version' and 'project'"])

    try:
        return AuthConfig.model_validate(data)
    except ValidationError as exc:
        problems = []
        for error in exc.errors(include_input=False, include_url=False):
            path = ".".join(str(part) for part in error["loc"])
            message = error["msg"].removeprefix("Value error, ")
            if error["type"] == "extra_forbidden":
                message = "unknown setting (check the spelling)"
            problems.append(f"{path}: {message}" if path else message)
        raise ConfigError(problems) from None


def load_config(path: Path) -> AuthConfig:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ConfigError([f"{path} does not exist"]) from None
    except (OSError, UnicodeDecodeError):
        raise ConfigError([f"{path} could not be read as a UTF-8 text file"]) from None
    return parse_config(text)
