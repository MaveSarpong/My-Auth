"""Does one project's trouble reach another? Takes about a minute.

    docker compose up -d --wait
    uv run python loadtest/noisy_neighbour.py

Starts a real hosted server with two projects. "quiet" gets a steady trickle of
logins, while "noisy" is flooded with logins and then has its database freeze.
The client shares the machine with the server, so compare runs with each other
rather than reading the numbers as production capacity.
"""

import asyncio
import itertools
import os
import random
import statistics
import subprocess
import sys
import time
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import asyncpg
import httpx
from argon2 import PasswordHasher
from myauth_config import parse_config
from myauth_db import migrate
from myauth_server.encryption import Encryption, new_encryption_key
from myauth_server.registry import MIGRATIONS, SCHEMA, Registry

POSTGRES = "postgresql://postgres:postgres@127.0.0.1:54329"
REDIS = "redis://127.0.0.1:56379/8"
PORT = 8155
PASSWORD = "correct horse"  # noqa: S105
USERS = 300
PHASE_SECONDS = 15
QUIET_PER_SECOND = 2
NOISY_CLIENTS = 40

CONFIG = """
version: 1
project: {project}
database: {{type: postgres}}
users: {{table: users, fields: {{id: id, email: email, password_hash: password_hash}}}}
"""


@dataclass
class Results:
    seconds: list[float] = field(default_factory=list)
    statuses: Counter[int] = field(default_factory=Counter)

    def line(self, name: str) -> str:
        times = sorted(self.seconds)
        if not times:
            return f"  {name:<6} no requests finished"
        ok = 100 * self.statuses[200] / len(times)
        p95 = times[min(len(times) - 1, int(len(times) * 0.95))]
        return (
            f"  {name:<6} {len(times):>5} requests  {ok:>4.0f}% ok  "
            f"median {statistics.median(times):>6.2f}s  p95 {p95:>6.2f}s  "
            f"max {times[-1]:>6.2f}s  {dict(self.statuses)}"
        )


async def login(http: httpx.AsyncClient, project: str, user: int, results: Results) -> int:
    # A new address each time, or the per-address limit would hide what we measure.
    # The server believes this header because the request comes from localhost.
    address = ".".join(str(random.randint(1, 254)) for _ in range(4))  # noqa: S311
    start = time.perf_counter()
    try:
        response = await http.post(
            f"/t/{project}/v1/login",
            json={"email": f"user{user}@example.com", "password": PASSWORD},
            headers={"X-Forwarded-For": address},
        )
        status = response.status_code
    except httpx.TransportError:
        status = 0  # timed out or was cut off
    results.seconds.append(time.perf_counter() - start)
    results.statuses[status] += 1
    return status


async def trickle(http: httpx.AsyncClient, results: Results) -> None:
    """Logins at a fixed rate, whether or not earlier ones have finished."""
    async with asyncio.TaskGroup() as tasks:
        for user in range(PHASE_SECONDS * QUIET_PER_SECOND):
            tasks.create_task(login(http, "quiet", user, results))
            await asyncio.sleep(1 / QUIET_PER_SECOND)


async def flood(http: httpx.AsyncClient, results: Results) -> None:
    """Clients that each log in again as soon as they get an answer."""
    users = itertools.cycle(range(USERS))

    async def client() -> None:
        while True:
            if await login(http, "noisy", next(users), results) != 200:
                await asyncio.sleep(0.1)  # or the client itself would use up the CPU

    async with asyncio.TaskGroup() as tasks:
        for _ in range(NOISY_CLIENTS):
            tasks.create_task(client())


async def phase(title: str, with_flood: bool) -> None:
    quiet, noisy = Results(), Results()
    limits = httpx.Limits(max_connections=None)
    url = f"http://127.0.0.1:{PORT}"
    async with (
        httpx.AsyncClient(base_url=url, timeout=60, limits=limits) as quiet_http,
        httpx.AsyncClient(base_url=url, timeout=60, limits=limits) as noisy_http,
    ):
        flooding = asyncio.create_task(flood(noisy_http, noisy)) if with_flood else None
        await asyncio.sleep(1)  # let the flood build up first
        await trickle(quiet_http, quiet)
        if flooding:
            flooding.cancel()
            await asyncio.gather(flooding, return_exceptions=True)
    print(title)
    print(quiet.line("quiet"))
    if with_flood:
        print(noisy.line("noisy"))
    await asyncio.sleep(3)  # let leftover work drain before the next phase


@asynccontextmanager
async def databases() -> AsyncIterator[dict[str, str]]:
    prefix = f"load_{uuid.uuid4().hex[:8]}"
    urls = {name: f"{POSTGRES}/{prefix}_{name}" for name in ("control", "quiet", "noisy")}
    admin = await asyncpg.connect(f"{POSTGRES}/postgres")
    try:
        for name in urls:
            await admin.execute(f"CREATE DATABASE {prefix}_{name}")
        password_hash = PasswordHasher().hash(PASSWORD)
        for name in ("quiet", "noisy"):
            conn = await asyncpg.connect(urls[name])
            await conn.execute(
                "CREATE TABLE users (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, "
                "email text UNIQUE NOT NULL, password_hash text NOT NULL)"
            )
            await conn.execute(
                "INSERT INTO users (email, password_hash) "
                "SELECT 'user' || n || '@example.com', $1 FROM generate_series(0, $2::int - 1) n",
                password_hash,
                USERS,
            )
            await migrate(conn)
            await conn.close()
        yield urls
    finally:
        for name in urls:
            await admin.execute(f"DROP DATABASE IF EXISTS {prefix}_{name} WITH (FORCE)")
        await admin.close()


@asynccontextmanager
async def server(urls: dict[str, str]) -> AsyncIterator[None]:
    key = new_encryption_key()
    async with asyncpg.create_pool(urls["control"], min_size=1, max_size=1) as pool:
        async with pool.acquire() as conn:
            await migrate(conn, MIGRATIONS, SCHEMA)
        registry = Registry(pool, Encryption(key))
        for project in ("quiet", "noisy"):
            await registry.add(parse_config(CONFIG.format(project=project)), urls[project])

    environment = os.environ | {
        "MYAUTH_CONTROL_DATABASE_URL": urls["control"],
        "MYAUTH_ENCRYPTION_KEY": key,
        "REDIS_URL": REDIS,
    }
    code = f"from myauth_server.main import main; main(['run-hosted', '--port', '{PORT}'])"
    process = subprocess.Popen(  # noqa: ASYNC220, S603
        [sys.executable, "-c", code],
        env=environment,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{PORT}") as http:
            for _ in range(60):
                try:
                    await http.get("/health")
                    break
                except httpx.TransportError:
                    await asyncio.sleep(0.5)
            else:
                raise SystemExit("the server did not start")
        yield
    finally:
        if sys.platform == "win32":
            # A virtual environment's python.exe starts the real one as a child.
            subprocess.run(  # noqa: ASYNC221, S603
                ["taskkill", "/T", "/F", "/PID", str(process.pid)],  # noqa: S607
                capture_output=True,
            )
        else:
            process.terminate()
        process.wait()


async def main() -> None:
    async with databases() as urls, server(urls):
        await phase("warm-up (ignore)", with_flood=False)
        await phase("1. quiet project alone", with_flood=False)
        await phase("2. noisy project flooded with logins", with_flood=True)

        conn = await asyncpg.connect(urls["noisy"])
        async with conn.transaction():
            # Every query on the noisy project's users now hangs until it times out.
            await conn.execute("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
            await phase("3. noisy project's database frozen, still flooded", with_flood=True)
        await conn.close()


if __name__ == "__main__":
    asyncio.run(main())
