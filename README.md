# myauth

Auth for many projects, where each project keeps its users in its own database.
Early stage: the config format and two CLI commands work; the server is next.
See [docs/architecture.md](docs/architecture.md).

## Setup

Requires [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run myauth init        # creates auth.yaml
uv run myauth validate    # checks it without connecting to anything
```

## Checks

```
uv run pytest
uv run ruff check packages
uv run ruff format --check packages
uv run mypy
```
