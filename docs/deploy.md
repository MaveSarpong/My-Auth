# Deploying myauth in hosted mode

This sets up one server that handles logins for all your projects, at
`https://<your domain>/t/<project>/`. It takes about an hour the first time.

```
Internet ──HTTPS──> Caddy ──> myauth ──> Postgres
                                    └──> Redis
```

All four run on one machine with Docker Compose, from the files in [deploy/](../deploy).
Only Caddy can be reached from the internet. It gets and renews the HTTPS certificate.

- [Before you start](#before-you-start)
- [Part 1: Set up the server](#part-1-set-up-the-server)
- [Part 2: Add a project](#part-2-add-a-project)
- [Part 3: Protect your app](#part-3-protect-your-app)
- [Part 4: Backups and monitoring](#part-4-backups-and-monitoring)
- [Everyday tasks](#everyday-tasks)
- [When something goes wrong](#when-something-goes-wrong)

## Before you start

You need:

- **A Linux server** with Ubuntu and at least 2 GB of memory. Each password being checked
  uses 64 MB, and by default there is one check at a time for each CPU core.
- **A domain name**, or a free subdomain from a service such as DuckDNS. Choose it
  carefully: it is written into every token, and your apps check it. Changing it later
  means changing every app and logging everyone in again.
- **A password manager**, or another safe place away from the server, for two secrets.

## Part 1: Set up the server

Run the commands in this guide on the server, unless it says otherwise.

### 1. Point the domain at the server

At your domain provider, add an **A record** with the server's IPv4 address. Do not add an
AAAA (IPv6) record. With this setup, IPv6 visitors could all appear to share one address,
and they would hit the login limits together.

Check it from your own computer. It should print your server's address:

```
nslookup auth.example.com
```

### 2. Open the ports

In your provider's firewall, allow incoming TCP traffic on ports **22** (SSH), **80** and
**443**. Port 80 is needed to get the certificate. Do not open any others.

### 3. Install Docker

```
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER
```

Log out and back in, then check that `docker compose version` prints a version.

### 4. Get the code

```
git clone https://github.com/MaveSarpong/My-Auth.git
cd My-Auth/deploy
mkdir projects
cp .env.example .env
chmod 600 .env
```

Every `docker compose` command below must be run in this `deploy` folder.

### 5. Fill in the secrets

Open the file with `nano .env`. Set `DOMAIN` to your domain, without `https://`. Then
create a database password and paste it in as `POSTGRES_PASSWORD`:

```
openssl rand -hex 24
```

Build the image, create the encryption key, and paste that in as `MYAUTH_ENCRYPTION_KEY`:

```
docker compose build
docker compose run --rm --no-deps myauth myauth-server new-encryption-key
```

**Save both values in your password manager now.** The encryption key protects every
project's database password and signing key. If you lose it, backups cannot bring those
back, and every project has to be added again.

`POSTGRES_PASSWORD` only takes effect the first time Postgres starts. Changing it in
`.env` later does not change the real password.

### 6. Start it

```
docker compose up -d
curl https://auth.example.com/health
```

The second command should print `{"status":"ok"}`. The certificate can take a minute. If
it does not work, see [When something goes wrong](#when-something-goes-wrong).

## Part 2: Add a project

Repeat this part for each project. The example is called `shop-app`.

### 1. Choose where its users live

Each project has its own database, which can be anywhere this server can reach:

- **Already somewhere else**, such as Neon: use that, and skip to step 2. Use the direct
  connection URL, not the "pooled" one.
- **On this server:** create it here.

```
docker compose exec postgres psql -U postgres -c "CREATE DATABASE shop"
docker compose exec postgres psql -U postgres -d shop
```

The second command opens a prompt. Create a users table if the project has none, then type
`\q` to leave:

```sql
CREATE TABLE users (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email text NOT NULL UNIQUE,
    password_hash text
);
```

### 2. Describe it

Create `projects/shop-app.yaml`. The right-hand side of `fields` is your column names:

```yaml
version: 1
project: shop-app
database:
  type: postgres
  url_env: TENANT_DATABASE_URL
users:
  table: users
  fields:
    id: id
    email: email
    password_hash: password_hash
allowed_origins:
  - https://shop.example.com   # websites whose pages call the auth server
```

### 3. Create our tables

This needs the database owner's URL. For a database on this server, that is:

```
postgresql://postgres:<POSTGRES_PASSWORD>@postgres:5432/shop
```

`read -rs` lets you paste it without showing it or saving it in the shell's history:

```
read -rs TENANT_DATABASE_URL && export TENANT_DATABASE_URL
docker compose run --rm -e TENANT_DATABASE_URL myauth myauth migrate shop-app.yaml
```

### 4. Create a limited account

The running server should not be able to read the project's other tables. Create a password
with `openssl rand -hex 24`, then run this in the project's database, as its owner:

```sql
CREATE ROLE shop_auth LOGIN PASSWORD '<the new password>';
GRANT SELECT, INSERT, UPDATE ON users TO shop_auth;
GRANT USAGE ON SCHEMA myauth TO shop_auth;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA myauth TO shop_auth;
```

If the user IDs come from a `serial` column, also grant `USAGE` on its sequence.

### 5. Add it

Use the limited account's URL this time, such as
`postgresql://shop_auth:<the new password>@postgres:5432/shop`:

```
read -rs TENANT_DATABASE_URL && export TENANT_DATABASE_URL
docker compose run --rm -e TENANT_DATABASE_URL myauth myauth-server tenants add shop-app.yaml
unset TENANT_DATABASE_URL
```

It should print `Added shop-app.` No restart is needed.

### 6. Try it

Open `https://auth.example.com/t/shop-app/docs` in a browser. Use **Try it out** on
`/v1/register` and then `/v1/login`. A login should return an `access_token` and a
`refresh_token`.

Then check that visitors' addresses arrive correctly:

```
docker compose exec postgres psql -U postgres -d shop \
  -c "SELECT at, event, address FROM myauth.audit_log ORDER BY at DESC LIMIT 5"
```

`address` should be your own public address. If it starts with `172.` or `10.`, all
visitors look the same and will share one login limit. Fix that before going further.

## Part 3: Protect your app

In the project's own code:

```python
from myauth_sdk import AuthMiddleware, Verifier

verifier = Verifier(issuer="https://auth.example.com/t/shop-app", project="shop-app")
app.add_middleware(AuthMiddleware, verifier=verifier, public=["/"])
```

Its login page sends the email and password to
`https://auth.example.com/t/shop-app/v1/login`, and the app's own API then expects the
access token in an `Authorization: Bearer` header. The [README](../README.md#endpoints)
lists every endpoint.

## Part 4: Backups and monitoring

### Nightly backup

```
mkdir -p ~/backups && chmod 700 ~/backups
crontab -e
```

Add these two lines. They back up every database on this server at 03:00 and delete
backups older than 14 days:

```
0 3 * * * cd ~/My-Auth/deploy && docker compose exec -T postgres pg_dumpall -U postgres | gzip > ~/backups/myauth-$(date +\%F).sql.gz
30 3 * * * find ~/backups -name "myauth-*.sql.gz" -mtime +14 -delete
```

- **Copy backups off the server.** If the server is lost, so is everything on it. From
  your own computer: `scp "user@auth.example.com:backups/*" .`
- **Keep them private.** They contain email addresses and password hashes.
- **Keep the encryption key somewhere else**, so that one leak does not expose both.
- Databases hosted elsewhere are not included. Their provider has to back those up.

### Restoring a backup

Do this on a server with no data yet, after steps 1 to 5 of Part 1. Use the **same**
`POSTGRES_PASSWORD` and `MYAUTH_ENCRYPTION_KEY` as before.

```
docker compose up -d --wait postgres
gunzip -c ~/backups/myauth-2027-01-31.sql.gz | docker compose exec -T postgres psql -U postgres
docker compose up -d
```

Two errors are expected: `role "postgres" already exists` and `database "myauth_control"
already exists`. Try a restore once on another machine before you have real users. A
backup that has never been restored may not work.

### Uptime

In UptimeRobot or a similar service, monitor `https://auth.example.com/health` every 5
minutes. This tells you that the server is up, but not that every database is.

## Everyday tasks

| Task | Command |
|---|---|
| See the logs | `docker compose logs -f myauth` |
| See memory and CPU use | `docker stats` |
| List projects | `docker compose run --rm myauth myauth-server tenants list` |
| Turn a project off or on | `docker compose run --rm myauth myauth-server tenants disable shop-app` (or `enable`) |
| Replace a signing key | `docker compose run --rm myauth myauth-server tenants rotate-key shop-app` |
| Change a project's settings | Edit its file, then repeat step 5 with `tenants update` instead of `tenants add` |
| Stop everything | `docker compose down` |

**Never run `docker compose down -v`.** The `-v` deletes the databases.

### Installing a new version

```
git pull
docker compose build
```

If the new version changes project databases, its notes in [decisions.md](decisions.md)
say that `myauth migrate` is needed. In that case, repeat steps 3 and 4 of Part 2 for
**every** project first. In step 4, only the last `GRANT` line is needed. Then:

```
docker compose up -d
```

Logins fail for a few seconds while the server restarts. Apps keep accepting the tokens
they already have.

### Sending email

Email verification and password reset need a mail provider. Add `SMTP_HOST`, `SMTP_PORT`,
`SMTP_USERNAME`, `SMTP_PASSWORD` and `EMAIL_FROM` to `.env`, run `docker compose up -d`,
and follow the [README](../README.md#email-verification-and-password-reset). Some hosting
providers block the usual mail ports. If nothing arrives, check the logs, then ask your
mail provider for another port.

## When something goes wrong

Start with `docker compose ps` and `docker compose logs --tail 50 myauth caddy`.

| What you see | Likely cause |
|---|---|
| The browser cannot connect | Ports 80 and 443 are closed in the provider's firewall |
| A certificate error | The domain does not point here yet, or port 80 is closed. Caddy's logs say which, and it keeps trying |
| `502` | myauth is not running. Its logs say why |
| `404 No such project` | A typo in the URL, or the project is disabled. Changes take up to 30 seconds |
| `503 Temporarily unavailable` | The project's database cannot be reached, its tables are out of date, or the server is overloaded. The logs name the reason |
| `429` | Too many tries. Wait, or clear every limit: `docker compose exec redis redis-cli flushall` |
| `could not decrypt` in the logs | `MYAUTH_ENCRYPTION_KEY` is not the key the data was saved with |
| The browser blocks the call (CORS) | The website is missing from `allowed_origins`. Add it and run `tenants update` |
| The app rejects every token | `issuer` in the app must be exactly `https://<domain>/t/<project>`, with no slash at the end |
