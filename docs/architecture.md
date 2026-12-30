# Architecture

An auth service where each project (tenant) keeps its users in its own database.
A project describes itself in `auth.yaml`, and its backend verifies tokens
locally with an SDK. "myauth" is a working name.

Status: one self-hosted project works end to end with email and password, and apps
can verify its tokens with the Python SDK. Hosted mode, rate limits and OAuth are
still the plan. See the build order.

## Shape

```
 end user ── login, refresh ──▶ auth server ──▶ tenant's Postgres (users, sessions)
    │                             │    │
    │                             │    ├──▶ control database (tenant registry)
    │                             │    └──▶ Redis (rate limits)
    │                             │
    │                     public keys (JWKS), cached
    │                             ▼
    └── request + access token ──▶ tenant's app with SDK (verifies in-process)
```

Ordinary requests never touch the auth server. If it goes down, signed-in users
keep working until their access token expires; only login and refresh fail.

| Path | Purpose | State |
|---|---|---|
| `packages/config` | The `auth.yaml` contract, shared by everything | built |
| `packages/cli` | `init`, `validate`, `migrate`; later `doctor` | built |
| `packages/db` | Migrations and queries for a tenant's database | built |
| `packages/server` | FastAPI: register, login, refresh, logout, JWKS | self-hosted mode built |
| `packages/sdk-python` | ASGI middleware that verifies tokens locally | built |
| `loadtest` | k6 scenarios and recorded results | after hosted mode |

## What lives where

| Data | Location |
|---|---|
| Email, password hash | Tenant's own users table, reached by field mapping |
| Refresh sessions, OAuth links, lockouts, audit log | Tenant's database, in tables we create |
| Tenant slug, status, validated config | Control database |
| Tenant database credentials, private signing keys | Control database, encrypted |
| Rate-limit counters | Redis; safe to lose |

Lockouts and sessions get their own tables so we never alter a tenant's users table.

Self-hosted mode is the same server with one tenant, loaded from `auth.yaml` and
the environment instead of the control database.

## Decisions

**1. Tokens are signed with asymmetric keys, separately per tenant.**
With a shared secret, any app that can verify a token can also forge one. Each
tenant gets its own keys, issuer and JWKS URL, so one tenant's token is invalid
at another. SDKs pin the algorithm rather than trusting the token header.

**2. Access tokens are short-lived; refresh tokens are random strings.**
Refresh tokens are stored only as hashes and replaced on every use, in one atomic
database update. Reusing an old one revokes that whole login session. Rotation is
always on, so it is not a setting in `auth.yaml`.

**3. Revocation is not instant.** Logout and password changes kill the refresh
session at once, but an issued access token lasts until it expires (10 minutes by
default). Instant revocation would need a network check on every request.

**4. `auth.yaml` is untrusted input.**
- Table and column names go into SQL, so only plain identifiers are accepted.
- In hosted mode the server must **never** look up `url_env` in its own environment.
  Otherwise a tenant could name another tenant's variable, or the control
  database's. Credentials are stored per tenant ID; `url_env` applies only to the
  CLI and self-hosted mode.
- A hosted tenant also chooses which host we connect to, so private and loopback
  addresses must be blocked before outsiders can register.

**5. One slow tenant must not hurt the others.** Connection pools are created on
first use, small, closed when idle, and capped in total. Every tenant has a
connection timeout, a query timeout and a limit on concurrent work. Past that
limit its requests fail fast. Built so far: the timeouts and a capped pool.

**6. Password hashing runs in a bounded worker pool.** New hashes use Argon2id.
Existing bcrypt hashes still verify and are upgraded at next login. When the queue
is full or memory runs out, the answer is 503, never "wrong password".

**7. Python first.** Another language comes in only when a load test shows which
part needs it.

## What we take from the earlier projects

`Rate Limit API` and `asgi-ratelimit` are references. They are separate
repositories outside this one, and nothing here imports them.

Worth porting from `Rate Limit API`: the atomic Redis sliding-window script,
account lockout, and the audit event list. From `asgi-ratelimit`: the plain ASGI
middleware structure, as a pattern for the SDK.

Problems in `Rate Limit API` that must not come along:

| Problem | Effect |
|---|---|
| bcrypt runs directly inside async handlers | Each login blocks every other request in that process |
| Logout revokes only the access token | The refresh token still works for up to 7 days |
| Refresh checks the blacklist, then writes to it | Two simultaneous requests can both succeed |
| Client IP comes from an unchecked `X-Forwarded-For` | Callers can dodge the IP limit by changing a header |
| Limits are keyed on the raw token, even an invalid one | Each made-up token gets a fresh allowance |
| Reset tokens, verification tokens and API keys stored as plain text | A database leak makes them usable |
| Every request writes a log row to Postgres | Database load grows with all traffic |

## Build order

1. **Config contract and CLI basics.** Done.
2. **One tenant, end to end.** Server in self-hosted mode with `migrate`, register,
   login, refresh, logout and JWKS, tested against real Postgres. Done.
3. **Python SDK** and a small demo app (`examples/notes_app.py`). Done.
   Before any public use, the server also needs: rate limits and account lockout,
   email verification and password reset, signing key rotation, and cleanup of
   expired sessions.
4. **Hosted mode.** Tenant registry, encrypted credentials, pool manager.
5. **Break it.** Record throughput and p99 latency, then repeat with one tenant's
   database made slow. Target: other tenants' p99 barely moves.
6. **OAuth**, then the real-time alert service as a tenant.
