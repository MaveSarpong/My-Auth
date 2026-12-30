# myauth

Auth for many projects, where each project keeps its users in its own database.
Early stage: one project works end to end. It is not ready for public use, because
rate limits and email verification are missing.
See [docs/architecture.md](docs/architecture.md).

## Run it for one project

Requires [uv](https://docs.astral.sh/uv/) and a Postgres database with a users table.

```
uv sync
uv run myauth init              # creates auth.yaml; edit it to match your table
uv run myauth validate          # checks the file without connecting to anything
uv run myauth-server keygen     # creates signing.pem; keep it secret
```

Set `DATABASE_URL` in your environment, then:

```
uv run myauth migrate           # creates our tables in a separate `myauth` schema
uv run myauth-server run        # http://localhost:8000, API docs at /docs
```

| Endpoint | Body |
|---|---|
| `POST /register` | `email`, `password` |
| `POST /login` | `email`, `password` |
| `POST /refresh` | `refresh_token` |
| `POST /logout` | `refresh_token` |
| `GET /.well-known/jwks.json` | |

## Checks

Tests need Docker. They create and drop their own databases.

```
docker compose up -d --wait
uv run pytest
uv run ruff check packages
uv run ruff format --check packages
uv run mypy
```
