# Architecture

An auth service where each project (tenant) keeps its users in its own database.
A project describes itself in `auth.yaml`, and its backend verifies tokens
locally with an SDK. "myauth" is a working name.

Status: login with email and password works, for one self-hosted project or many hosted
ones, with email verification and password reset. Apps can verify tokens with the
Python SDK. OAuth is still the plan. See the build order.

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
| `packages/server` | FastAPI: login, sessions, email links, JWKS, many projects | built |
| `packages/sdk-python` | ASGI middleware that verifies tokens locally | built |
| `loadtest` | Load tests and recorded results | first one built |

## What lives where

| Data | Location |
|---|---|
| Email, password hash | Tenant's own users table, reached by field mapping |
| Refresh sessions, email links, OAuth links, audit log | Tenant's database, in tables we create |
| Tenant slug, status, validated config | Control database |
| Tenant database credentials, private signing keys | Control database, encrypted |
| Rate-limit and lockout counters | Redis; safe to lose |

Sessions get their own tables so we never alter a tenant's users table.

Self-hosted mode is the same server with one tenant, loaded from `auth.yaml` and
the environment instead of the control database.

## Decisions

See [decisions.md](decisions.md) for what we chose, why, and what each choice costs.

## What we take from the earlier projects

`Rate Limit API` and `asgi-ratelimit` are references. They are separate
repositories outside this one, and nothing here imports them.

Worth porting from `Rate Limit API`: the audit event list, and the atomic Redis
sliding-window script if per-tenant limits ever need that precision. From
`asgi-ratelimit`: the plain ASGI middleware structure, as a pattern for the SDK.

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
3. **Python SDK.** Done.
   Before any public use, close the [known gaps](decisions.md#known-gaps).
4. **Hosted mode.** Tenant registry with encrypted credentials, a URL per tenant, and
   isolation between tenants. Done.
5. **Break it.** The [noisy neighbour test](../loadtest/README.md) is done. Still to
   measure: throughput and p99 latency on a real server, with many tenants.
6. **OAuth**, then the real-time alert service as a tenant.
