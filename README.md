# myauth

Auth for many projects, where each project keeps its users in its own database.
Early stage: it works end to end, for one project or many, but it is not ready for
public use yet. See the [known gaps](docs/decisions.md#known-gaps), the
[architecture](docs/architecture.md) and the [decisions behind it](docs/decisions.md).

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

## Give the server limited database access

`myauth migrate` needs an account that can create a schema. The server itself does not.
Run `migrate` with your own account, then give the server one that can only reach the
users table and our tables:

```sql
CREATE ROLE myauth_server LOGIN PASSWORD '...';
GRANT SELECT, INSERT, UPDATE ON users TO myauth_server;
GRANT USAGE ON SCHEMA myauth TO myauth_server;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA myauth TO myauth_server;
```

Repeat the last line after each `migrate`, because it does not cover new tables. If your
user IDs come from a `serial` column, also grant `USAGE` on its sequence.

## Run it for many projects

Hosted mode serves each project at its own URL, such as `/t/shop-app/v1/login`. It needs:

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

`tenants` also has `update`, `disable`, `enable`, `list` and the key commands
[below](#replacing-keys). Changes reach a running
server within 30 seconds. In the SDK, a project's issuer is its URL, such as
`https://auth.example.com/t/shop-app`.

## Run it with Docker

To put hosted mode on a server with HTTPS and backups, follow the
[deployment guide](docs/deploy.md). This section is about the image itself.

The image contains both commands, `myauth-server` and `myauth`. By default it starts
hosted mode on port 8000. Put the variables above in a file that stays out of git, such
as `.env`, and tell the server its public URL:

```
docker build -t myauth .
docker run --env-file .env -p 8000:8000 myauth \
  myauth-server run-hosted --host 0.0.0.0 --public-url https://auth.example.com
```

Commands run in `/work`, so mount your files there, for example to add a project:

```
docker run --rm --env-file .env -v ./auth.yaml:/work/auth.yaml:ro myauth \
  myauth-server tenants add
```

If you limit the container's CPU, also set `MYAUTH_PASSWORD_WORKERS` to the number of
cores it gets. The server hashes that many passwords at once, with 64 MiB of memory for
each, and would otherwise count every core of the machine.

Inside a container, `localhost` means the container itself, so the database and Redis
URLs need another host name.

## Endpoints

| Endpoint | Body |
|---|---|
| `POST /v1/register` | `email`, `password` |
| `POST /v1/login` | `email`, `password` |
| `POST /v1/refresh` | `refresh_token` |
| `POST /v1/logout` | `refresh_token` |
| `POST /v1/change-password` | `current_password`, `new_password`, with an `Authorization: Bearer` access token |
| `GET /.well-known/jwks.json` | |

Within `/v1` we only add things. A change that would break your app gets a new version.

With email set up, there are also:

| Endpoint | Body |
|---|---|
| `POST /v1/verify-email` | `token` |
| `POST /v1/resend-verification` | `email` |
| `POST /v1/forgot-password` | `email` |
| `POST /v1/reset-password` | `token`, `password` |

## Email verification and password reset

Map `users.fields.email_verified` to a boolean column and add this to `auth.yaml`:

```yaml
email:
  sender_name: My Shop
  verify_url: https://shop.example.com/verify-email
  reset_url: https://shop.example.com/reset-password
```

Then tell the server which mail server to use:

| Variable | Example |
|---|---|
| `SMTP_HOST` | `smtp.resend.com`, or `localhost` for the test inbox |
| `SMTP_PORT` | `465` or `587` (the default), or `1025` for the test inbox |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | From your provider; not needed for the test inbox |
| `EMAIL_FROM` | `auth@example.com` |

`docker compose up -d` starts a test inbox at http://localhost:8025. It catches every
email, so nothing reaches real people.

The two URLs are pages in your app. The link in the email ends in `#token=...`, and the
page sends that token to us:

```js
const token = new URLSearchParams(location.hash.slice(1)).get("token");
await fetch("https://auth.example.com/v1/verify-email", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ token }),
});
```

The reset page asks for a new password and sends it along to `/v1/reset-password`. With
email on, users cannot log in until their address is verified (403), and `/v1/register`
gives the same answer whether or not the address already has an account.

Too many tries get a 429 with `Retry-After`: 30 a minute from one address, and 10
wrong passwords in 15 minutes for one email. If the server sits behind a proxy, set
`FORWARDED_ALLOW_IPS` to the proxy's address. Otherwise every user appears to share
one address, and they will hit the limit together.

If your frontend is on another domain, list it under `allowed_origins` in `auth.yaml`,
or browsers will block its calls to the auth server.

## Audit log

Each project's database has a `myauth.audit_log` table with the time, event, user ID and
address. To see what happened to one account:

```sql
SELECT at, event, address FROM myauth.audit_log WHERE user_id = '42' ORDER BY at DESC;
```

| Event | Meaning |
|---|---|
| `registered`, `login`, `logout`, `email_verified` | As named |
| `login_failed` | Wrong password, unknown email (no user ID) or deactivated user |
| `login_unverified` | Right password, but the email is not confirmed yet |
| `locked_out` | Too many wrong passwords; recorded once per lockout |
| `password_changed`, `password_reset` | Other sessions ended too; a reset ends all of them |
| `password_change_failed` | Wrong current password |
| `token_reused` | An old refresh token came back, so the session ended. Possible theft |
| `user_inactive` | The session ended because the user was deactivated |

Entries are deleted after 90 days. Behind a proxy, addresses are only right if
`FORWARDED_ALLOW_IPS` is set.

## Replacing keys

**Signing key, hosted mode.** One command, and nobody is logged out:

```
uv run myauth-server tenants rotate-key shop-app
```

If the key has leaked, add `--now`. Apps then stop accepting the old key within about 5
minutes, and recover by refreshing their tokens.

**Signing key, one project.** Create the new key with `myauth-server keygen new.pem`, then:

1. Restart with `--key signing.pem --other-key new.pem`, and wait 10 minutes so that
   every app has seen the new key.
2. Restart with `--key new.pem --other-key signing.pem`, and wait until the last old
   access tokens expire. 65 minutes is always enough.
3. Restart with `--key new.pem` and delete the old file.

If the key has leaked, go straight to step 3.

**Encryption key, hosted mode.** Create one with `myauth-server new-encryption-key`, then:

1. Set `MYAUTH_ENCRYPTION_KEY` to the new key and `MYAUTH_OLD_ENCRYPTION_KEY` to the old
   one, and restart every server.
2. With the same two variables set, run `uv run myauth-server tenants reencrypt`.
3. Remove `MYAUTH_OLD_ENCRYPTION_KEY` and restart. Keep the old key somewhere safe for as
   long as you keep database backups made before the change.

If someone may have both the old encryption key and a copy of the control database, this
is not enough. Also change every project's database password (`tenants update`) and
signing key (`tenants rotate-key --now`).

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

Tests need Docker. They create and drop their own databases. GitHub runs all of this on
every push, with Python 3.12 and 3.14.

```
docker compose up -d --wait
uv run pytest
uv run ruff check packages
uv run ruff format --check packages
uv run mypy
```
