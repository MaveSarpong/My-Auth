# Architectural decisions

What we chose, why, what it costs, and what we expect to happen because of it.
[architecture.md](architecture.md) describes the system itself.

Each decision is marked **Built** or **Planned**.
"Expected" lines are predictions until a load test confirms them. Measurements come
from a 4-core, 8 GB development laptop, so they show scale, not production capacity.

## Summary

| # | Decision | Main cost | Status |
|---|---|---|---|
| 1 | Apps verify tokens themselves | Logout is not instant | Built |
| 2 | Self-hosted first, hosted from the same code | Hard scaling problems come later | Built |
| 3 | Map onto the tenant's users table | We depend on a table we do not control | Built |
| 4 | Treat `auth.yaml` as untrusted | Stricter rules for tenants | Built, hosted parts planned |
| 5 | Sign with a private key, check with a public one | A key file to protect | Built |
| 6 | Random refresh tokens, replaced on each use | Some honest clients get logged out | Built |
| 7 | Argon2id in a limited worker pool | Logins are slow and use a lot of memory | Built |
| 8 | Simple Redis counters for login limits | Strangers can lock someone out | Built |
| 9 | Keep logins working when Redis is down | No limits during that time | Built |
| 10 | Isolate tenants from each other | More limits to tune | Built |
| 11 | Python first | Slower token checks than Go or Rust | Built |
| 12 | List browser origins in `auth.yaml` | One more setting per project | Built |
| 13 | Encrypt tenants' secrets with one master key | Losing the key loses them all | Built |
| 14 | Only the operator adds tenants, by command line | No self-service sign-up | Built |
| 15 | Run a separate app for each hosted project | Some memory per project | Built |
| 16 | Email links that work once, sent after the response | Failed sends are only logged | Built |
| 17 | Changing a password needs the old one and ends other sessions | Other devices must log in again | Built |
| 18 | The server deletes old rows itself | Theft can be noticed for a limited time only | Built |
| 19 | Replace keys in steps, worked out from the time | A normal change takes over an hour | Built |
| 20 | Keep the audit log in the tenant's database | Tenants can edit it | Built |
| 21 | Put a version in the URLs | Old versions must be kept running | Built |

## Decisions

### 1. Apps verify tokens themselves

The first idea was middleware that sent every request to the auth server. Instead,
the SDK checks tokens inside the app, using public keys it caches.

- **Why:** otherwise the auth server would be a bottleneck and a single point of
  failure for every app, and would add a network trip to every request.
- **Trade-off:** logout ends the refresh token at once, but an access token already
  issued works until it expires: 10 minutes by default. The same applies to a
  deactivated user.
- **Expected:** auth server load grows with logins and refreshes, not with total
  traffic. If it goes down, signed-in users carry on until their token expires.
- **Seen so far:** an app kept serving a signed-in user with the auth server
  stopped. One check took about 0.4 ms (median) and 2 ms (p99).

### 2. Self-hosted first, hosted from the same code

Self-hosted means one project runs its own server beside its database. Hosted means
one server handles many projects. We planned to start with hosted, then switched.

- **Why:** a full login flow for one tenant had to work before many tenants could
  be tested. Self-hosting also keeps database credentials with their owner.
- **Trade-off:** connection pools, noisy neighbours and encrypted credentials, the
  main things this project is meant to explore, come later.
- **Result:** the queries, password and token code carried over unchanged. Hosted mode
  runs the self-hosted app once per project (decision 15).

### 3. Map onto the tenant's users table

Tenants say which of their columns hold the ID, email and password hash. They cannot
define arbitrary schemas. Our own tables live in a separate `myauth` schema.

- **Why:** each supported schema shape would be code to maintain forever. We also
  never have to alter a table we do not own.
- **Trade-off:** user IDs may be any type, so sessions store them as text without a
  foreign key. Deleting a user leaves their sessions behind.
- **Expected:** leftovers are harmless, because refresh checks that the user still
  exists, and cleanup removes them once they expire (decision 18). If a tenant
  changes a mapped column while the server runs, logins fail until it is fixed.
- **Also:** `migrate` and server startup check the table and explain any mismatch,
  rather than letting registration fail later.

### 4. Treat `auth.yaml` as untrusted

- **Why:** in hosted mode, strangers write this file and our server acts on it.
- **Built:** table and column names must be plain identifiers, because they go into
  SQL. Unknown settings are errors, so a typo cannot silently weaken security. Error
  messages never repeat values, which could be a pasted password.
- **Planned:** a hosted server must never read `url_env` from its own environment, or
  one tenant could name another's variable and reach their database. It must also
  refuse to connect to private network addresses.
- **Trade-off:** tables with spaces or punctuation in their names are not supported.

### 5. Sign with a private key, check with a public one

Tokens are signed with Ed25519. Each token also names the project it is for (`aud`).

- **Why:** with one shared secret, any app able to check a token could also forge
  one. The public key can only check. Naming the project stops a token for user 42
  of one app from working as user 42 of another.
- **Trade-off:** anyone who gets `signing.pem` can sign in as anyone until the key is
  replaced, as described in decision 19.
- **Also:** the SDK fetches keys at most once every 5 seconds, so made-up tokens
  cannot be used to flood the auth server.

### 6. Random refresh tokens, replaced on each use

Only a hash is stored. Using an old token again ends the whole session.

- **Why:** a stolen token is then noticed as soon as both the thief and the real user
  have used it. One database update both checks and claims the token, so two
  simultaneous requests cannot both succeed.
- **Trade-off:** we cannot tell a thief from an honest client that retries.
- **Expected:** some unexplained logouts. The likely causes are two browser tabs
  refreshing together, or a client that retries after losing the response. Clients
  should let only one refresh run at a time. If that is not enough, a grace period
  of a few seconds would help, at some cost in security.
- **Changed:** we dropped the `refresh_rotation` setting. Turning it off would only
  have made a project less safe.

### 7. Argon2id in a limited worker pool

- **Why:** slow, memory-hungry hashing makes stolen passwords expensive to guess.
  Running it outside the event loop keeps other requests moving, and the queue limit
  stops a flood of logins from piling up without end.
- **Trade-off:** each hash uses 64 MiB. With 4 workers, that is up to 256 MiB.
- **Seen so far:** about 9 password checks a second.
- **Confirmed by load test:** this is the first limit a login flood hits. Each project may
  have 16 checks waiting. Beyond that, its callers get a 503.
- **Open question:** OWASP also accepts 19 MiB, 2 passes and 1 lane, which should
  allow more logins per second. Measure on the real hardware before choosing.
- **Also:** existing bcrypt hashes still work and are upgraded at the next login.

### 8. Simple Redis counters for login limits

30 register or login tries a minute per address, and 10 failed logins in 15 minutes
per email.

- **Why counters:** Redis adds one and returns the new number in a single step, so
  simultaneous requests cannot share a count. The sliding-window script from the
  earlier project is more exact, but login limits do not need that.
- **Trade-off:** the window resets, so someone can make 30 tries at the end of one
  minute and 30 more at the start of the next.
- **Why emails without an account lock too:** otherwise a lockout would reveal which
  emails are registered. Registration still reveals this through its "already
  registered" answer, unless the project has email set up (decision 16).
- **Expected:**
  - A stranger can lock someone out for 15 minutes on purpose.
  - Offices and universities sharing one address may hit the 30-a-minute limit.
  - If an app's backend passes logins along, all its users look like one address and
    share one limit. Browsers should call the auth server directly. Otherwise, set
    `FORWARDED_ALLOW_IPS` to the backend's address and have it send
    `X-Forwarded-For`. That header must never be trusted from just anyone, or
    attackers can invent a new address for every request.

### 9. Keep logins working when Redis is down

- **Why:** a Redis failure should not stop everyone from logging in.
- **Trade-off:** there are no limits during that time. Decision 7 still caps how much
  password work can queue.
- **Expected:** logins get slower too, because each one waits for Redis to time out.
  The server logs an error every time, so this should trigger an alert.

### 10. Isolate tenants from each other

- **Why:** in hosted mode, one tenant's slow database must not slow down the rest.
- **Built:** a pool of at most 5 connections per tenant, opened on first use, with
  connection and query timeouts of 5 seconds. After a failed connection, that tenant's
  requests fail at once for 5 seconds instead of each waiting for a timeout.
  Requests wait at most 2 seconds for a free connection. Idle connections close after a
  minute. For password work, projects take turns, each with its own queue.
- **Measured:** when a neighbour was flooded with logins, a quiet project's successful
  logins went from 13% to 100%. See the [load test](../loadtest/README.md).
- **Not built:** an overall cap on connections. The worst case is 5 for every active
  project, spread over their own databases, so we left it out until it matters.
- **Trade-off:** a tenant returning after a quiet period waits for a new connection.
- **Still true:** tenants share the CPU. During a flood, the quiet project's logins took
  about 1.2 seconds instead of 0.1. Many flooded tenants at once would make that worse,
  because each of them gets a turn.

### 11. Python first

- **Why:** rewriting before measuring risks optimising the wrong part.
- **Expected:** a faster language will not help logins much, because Argon2 is already
  compiled code and slow on purpose. Token checking is the likelier candidate, since
  it runs on every request. The 0.4 ms above is the figure to beat.

### 12. List browser origins in `auth.yaml`

Browsers block a page from calling an auth server on another domain unless that
server allows it (CORS). The server does the enforcing; the list of domains,
`allowed_origins`, is a setting for each project.

- **Why:** adding a project or domain should not mean editing server code.
- **Rules:** an empty list allows no other domains. `*` is rejected, and so is `http`
  except on localhost, because such pages can be altered on their way to the user.
- **Trade-off:** wildcards such as `*.example.com` are not supported, so every
  preview or staging domain must be listed.
- **Hosted mode:** each project has its own list, so one project's site cannot call
  another's login.
- **Limits:** this only affects browsers. Scripts ignore it, so it does not replace
  the login limits.

### 13. Encrypt tenants' secrets with one master key

The control database stores each tenant's database URL and signing key encrypted with
AES-256-GCM. The key comes from `MYAUTH_ENCRYPTION_KEY`, never from the database.

- **Why:** a leaked copy or backup of the control database is then not enough to reach
  tenants' databases or forge their tokens.
- **Trade-off:** someone who takes over the running server can read everything,
  because the server needs the key to work.
- **Expected:** if the key is lost, every tenant must be added again with a new signing
  key, so it needs its own backup, kept apart from the database's. Decision 19
  covers changing it.
- **Also:** each value is tied to its tenant, so copying one tenant's encrypted
  database URL into another's row fails instead of quietly connecting them.

### 14. Only the operator adds tenants, by command line

- **Why:** a tenant chooses which host we connect to. Until private addresses are
  blocked, letting strangers do that would let them probe our internal network.
- **Trade-off:** no sign-up page, and someone must run a command for every change.
- **Also:** `tenants add` reads the URL from `TENANT_DATABASE_URL`, not from the variable
  the tenant's file names, for the reason given in decision 4. It checks the database
  first, so a broken project is never saved.

### 15. Run a separate app for each hosted project

A small dispatcher reads the project from `/t/<project>/...` and passes the request to
that project's own copy of the login app. Copies are created on first use.

- **Why:** the alternative is one app that looks up the right keys, origins, limits and
  database on every request, where one missed lookup mixes up two projects. Here a
  project's app has no access to another's settings.
- **Shared on purpose:** the password workers, because memory has to be limited for the
  whole server, and the Redis connection.
- **Trade-off:** memory for each project in use. Measured at about 85 KiB, plus roughly
  4 ms on its first request, before any database connections.
- **Expected:** apps stay loaded until their project changes or the server restarts.
  That is fine for hundreds of projects. For many thousands, idle ones should be unloaded
  along with their connections.
- **Also:** the registry is rechecked every 30 seconds, so disabling a project takes up
  to that long, and access tokens already issued still last until they expire. If the
  control database is down, projects already loaded keep working.

### 16. Email links that work once, sent after the response

Projects that set up `email` get email verification and password reset. We send over
plain SMTP, so any provider works and changing provider needs no code.

- **Links:** the token is random, stored only as a hash, works once, and expires after 24
  hours (verification) or 1 hour (reset). It stops working if the user's address changes.
  It follows a `#` in the link, which browsers do not send to servers, so it stays out
  of logs.
- **Nothing reveals who has an account:** sign-up and "forgot password" always answer the
  same. Looking up the user and sending happen after the response, so timing does not
  give it away either.
- **Signing up with someone else's address:** the real owner would later sign up and be
  told the account exists. We send them a link to set a new password, never one that
  approves the password the other person chose.
- **Reset also ends every session and lifts a lockout.** An intruder is thrown out, and
  someone locked out on purpose can get back in.
- **Trade-off:** if sending fails, the user is not told. We log it, and they can ask for
  another email.
- **Trade-off:** one address gets at most 5 emails an hour, so a stranger can use up
  someone's allowance and delay their reset.
- **Expected:** existing users whose `email_verified` is false cannot log in once a project
  turns this on, until they ask for a link. Set the column for trusted users first.
- **Expected:** all hosted projects send from one address, so one project that attracts
  spam complaints can hurt delivery for all of them.
- **Upgrading:** this adds a table, so every project's database needs `myauth migrate`
  before the new server will use it.

### 17. Changing a password needs the old one and ends other sessions

- **Why the old password:** someone who picks up an unlocked laptop or steals an access
  token must not be able to take over the account.
- **Why it ends other sessions:** people change passwords when they suspect someone else
  is in. The device used for the change stays signed in. Reset links sent earlier stop
  working too.
- **Limits:** wrong guesses count towards the same lockout as logins.
- **Trade-off:** other devices keep working until their access token expires, 10 minutes
  by default, as in decision 1.
- **Also:** a wrong old password gives a 403, not a 401, because apps react to a 401 by
  refreshing their token and trying again.

### 18. The server deletes old rows itself

Every hour, and when it first connects, the server deletes what no longer does anything:

| Rows | Deleted |
|---|---|
| Expired or ended sessions | After a day |
| Used refresh tokens | After the refresh lifetime, 30 days by default |
| Expired email links | At the next cleanup |
| Audit log entries | After 90 days |

- **Why not a separate scheduled job:** it would be one more thing to set up for every
  project, and easy to forget.
- **Why used tokens are kept so long:** if a thief uses a stolen token first, we notice
  when the real user comes back with the same one. Deleting it sooner would miss that.
- **Trade-off:** someone who uses a session all day, every day, leaves up to about 4,300
  used tokens at the default settings. Rows are small, and the lookups use indexes.
- **Expected:** rows go in batches of 1,000, so a large backlog does not hold up logins.
  With several servers, each one cleans up. That is wasteful but harmless.
- **Limit:** hosted projects that nobody uses are not cleaned until their next request.

### 19. Replace keys in steps, worked out from the time

Apps cache our public keys for 5 minutes, and tokens outlive the moment they were signed.
So a signing key is replaced in steps:

| Time | New key | Old key |
|---|---|---|
| 0 | Published, not used yet | Signs |
| 10 minutes | Signs | Published, so its tokens still work |
| 75 minutes | Signs | Gone |

- **Why steps:** swapping at once makes apps reject every current access token, and all
  of them then refresh at about the same time.
- **Why worked out from the time:** each key is stored with the time it starts signing,
  and servers derive the rest. There is no background job that could stop halfway. The
  database's clock is used, so servers with wrong clocks still agree.
- **If a key has leaked:** `--now` skips the steps. Sessions survive, because refresh
  tokens are random and not signed, but apps may accept the old key for about 5 minutes
  more. The burst of refreshes is the price of stopping forged tokens.
- **Trade-off:** a second normal change has to wait until the first one has finished.
  `--now` always works.
- **Encryption key:** the server can read secrets with an old key as well as the new one,
  and `tenants reencrypt` rewrites them all in one transaction, so a failure changes
  nothing. Old backups can still be read only with the old key.
- **Not automatic:** keys change only when the operator runs the command. A schedule can
  be added later by running the same command from one.
- **Upgrading:** signing keys move to their own table in the control database, and older
  server versions cannot read it. Stop the old servers before starting new ones.

### 20. Keep the audit log in the tenant's database

Logins, failed logins, lockouts, password changes and ended sessions are recorded in the
`myauth` schema, next to the sessions.

- **Why there:** it is the tenant's data about their own users, and we already store
  sessions there, so it needs no new kind of access.
- **Trade-off:** the tenant can change or delete entries. The log helps them investigate,
  but it proves nothing against them.
- **No typed emails:** a failed login for an unknown account stores only the address.
  People sometimes type their password into the email box, and it would end up in the log.
- **If recording fails:** the request carries on, and the failure goes to the server's own
  log. Otherwise a user could be told that a password change failed when it had worked.
- **Not recorded:** ordinary token refreshes, which would make up most of the log, and
  requests for reset links.
- **Expected:** one more small write per login. Guessing attacks add rows too, but the
  login limits cap how many one address can add.
- **Upgrading:** this adds a table, so every project's database needs `myauth migrate`
  before the new server will use it.

### 21. Put a version in the URLs

The endpoints that apps call start with `/v1`, such as `/v1/login`.

- **Why now:** adding it after deployment would itself break every app.
- **Why in the URL, not a header:** it is easy to see in logs and to try by hand.
- **What needs a new version:** removing or renaming a field, or changing what an answer
  means. New endpoints and new optional fields go into `/v1`.
- **No version on** the public keys and `/health`. The SDK and monitoring look for them at
  fixed addresses, and the key format is a standard.
- **Trade-off:** once there is a `/v2`, both must work until every app has moved.
- **Limit:** this covers requests, not access tokens. Every app reads those, so a change to
  their contents has to work with the SDK versions already in use.

## Changes made along the way

| What happened | What we changed | Effect |
|---|---|---|
| Under load, correct passwords were reported as wrong. Argon2 had run out of memory, and we treated every failure as a mismatch. | Only a real mismatch counts as wrong. Anything else returns 503. | Users are asked to retry instead of being told their password is wrong. |
| A dropped tenant database returned a 500, and listing Postgres error codes missed a case. | Any failure to connect counts as "unavailable". | Clients get a 503 they can retry. |
| Tests failed at random when memory ran low. | Server tests use cheap hashing. | Reliable and faster, but tests say nothing about real login speed. |
| A login flood at one project made 87% of another's logins fail. They shared one queue for password work. | Each project has its own queue, and they take turns. | All of the other project's logins succeed, but more slowly. |
| With its database frozen, a project's requests took up to 16 seconds to fail. | Requests wait at most 2 seconds for a connection. | They usually fail after 2 seconds. A database that is merely slow may now refuse some requests that would have succeeded. |
| Lockouts were planned as a table in the tenant's database. | They became Redis counters. | Less code and no extra database writes, but losing Redis clears all lockouts. |
| Some code was more complicated than it needed to be. | We simplified five places. | A logout at the same instant as a refresh may still yield one access token, which expires as usual. |

## Known gaps

Every feature we planned to have before public use is built. Still to do before then:

- A security review by someone who did not write the code
- A load test on a real server, with many tenants
