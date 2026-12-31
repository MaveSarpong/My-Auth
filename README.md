# myauth

Auth for many projects, where each project keeps its users in its own database.
Early stage: it works end to end, for one project or many. It is not ready for public use, because
email verification and password reset are missing.
See the [architecture](docs/architecture.md) and the
[decisions behind it](docs/decisions.md).

## Run it for one project

Requires [uv](https://docs.astral.sh/uv/) and a Postgres database with a users table.

```
uv sync
uv run myauth init              # creates auth.yaml; edit it to match your table
uv run myauth validate          # checks the file without connecting to anything
uv run myauth-server keygen     # creates signing.pem; keep it secret
```

Set `DATABASE_URL` and `REDIS_URL` in your environment, then:

```
uv run myauth migrate           # creates our tables in a separate `myauth` schema
uv run myauth-server run        # http://localhost:8000, API docs at /docs
```

## Run it for many projects

Hosted mode serves each project at its own URL, such as `/t/shop-app/login`. It needs:

| Variable | Purpose |
|---|---|
| `MYAUTH_CONTROL_DATABASE_URL` | A separate Postgres database that lists the projects |
| `MYAUTH_ENCRYPTION_KEY` | From `uv run myauth-server new-encryption-key`. Back it up |
| `REDIS_URL` | Rate limits |

For each project, run `myauth migrate` against its database. Then set
`TENANT_DATABASE_URL` to that database and add it:

```
uv run myauth-server tenants add auth.yaml
uv run myauth-server run-hosted --public-url https://auth.example.com
```

`tenants` also has `update`, `disable`, `enable` and `list`. Changes reach a running
server within 30 seconds. In the SDK, a project's issuer is its URL, such as
`https://auth.example.com/t/shop-app`.

## Endpoints

| Endpoint | Body |
|---|---|
| `POST /register` | `email`, `password` |
| `POST /login` | `email`, `password` |
| `POST /refresh` | `refresh_token` |
| `POST /logout` | `refresh_token` |
| `GET /.well-known/jwks.json` | |

Too many tries get a 429 with `Retry-After`: 30 a minute from one address, and 10
wrong passwords in 15 minutes for one email. If the server sits behind a proxy, set
`FORWARDED_ALLOW_IPS` to the proxy's address. Otherwise every user appears to share
one address, and they will hit the limit together.

If your frontend is on another domain, list it under `allowed_origins` in `auth.yaml`,
or browsers will block its calls to the auth server.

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

## Checks

Tests need Docker. They create and drop their own databases.

```
docker compose up -d --wait
uv run pytest
uv run ruff check packages
uv run ruff format --check packages
uv run mypy
```
