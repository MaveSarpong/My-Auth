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

## Protect an app

```python
from myauth_sdk import AuthMiddleware, Verifier

verifier = Verifier(issuer="http://localhost:8000", project="my-app")
app.add_middleware(AuthMiddleware, verifier=verifier, public=["/"])
```

`issuer` must equal the server's `--issuer`, and `project` the name in `auth.yaml`.
Every path not listed in `public` now needs an `Authorization: Bearer` access token,
and the signed-in user's ID is `request.state.user.id`. Tokens are checked inside
your app, so the auth server is not called on each request.

- Use an `https` issuer in production. The app trusts whatever keys that URL returns.
- If browsers on another domain call your app, add `CORSMiddleware` after
  `AuthMiddleware`, so that preflight requests are answered first.

Full example: [examples/notes_app.py](examples/notes_app.py).

## Checks

Tests need Docker. They create and drop their own databases.

```
docker compose up -d --wait
uv run pytest
uv run ruff check packages examples
uv run ruff format --check packages examples
uv run mypy
```
