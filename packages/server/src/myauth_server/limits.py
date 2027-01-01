import hashlib
import ipaddress
import logging
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import RedisError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Limit:
    name: str
    attempts: int
    seconds: int


# Hashing a password is expensive, so one address may only ask for so many.
PER_ADDRESS = Limit("address", attempts=30, seconds=60)
# Account lockout. Keyed on the email typed in, whether or not it has an account,
# so being locked out does not reveal which emails are registered.
PER_EMAIL = Limit("email", attempts=10, seconds=15 * 60)
# So that nobody can fill a person's inbox through us.
PER_INBOX = Limit("inbox", attempts=5, seconds=60 * 60)


class TooManyAttempts(Exception):
    def __init__(self, retry_after: int, first: bool) -> None:
        self.retry_after = retry_after
        self.first = first  # the attempt that went over the limit, not a later one


class Limiter:
    """Counts attempts in Redis. A count starts at the first attempt, then expires."""

    def __init__(self, redis: Redis, project: str) -> None:
        self._redis = redis
        self._project = project

    async def count(self, limit: Limit, who: str) -> None:
        """Record an attempt. Raises TooManyAttempts when over the limit."""
        key = self._key(limit, who)
        try:
            # A transaction, so a counter can never be left without an expiry.
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.set(key, 0, ex=limit.seconds, nx=True)
                pipe.incr(key)
                pipe.ttl(key)
                _, attempts, seconds_left = await pipe.execute()
        except (RedisError, OSError) as exc:
            # Losing Redis should not stop everyone from logging in.
            logger.error("rate limits are OFF, Redis failed: %s", type(exc).__name__)
            return
        if attempts > limit.attempts:
            raise TooManyAttempts(max(1, seconds_left), first=attempts == limit.attempts + 1)

    async def clear(self, limit: Limit, who: str) -> None:
        try:
            await self._redis.delete(self._key(limit, who))
        except (RedisError, OSError) as exc:
            logger.error("could not clear a rate limit: %s", type(exc).__name__)

    def _key(self, limit: Limit, who: str) -> str:
        # Hashed so that Redis never holds email addresses.
        digest = hashlib.sha256(who.lower().encode()).hexdigest()
        return f"myauth:{self._project}:{limit.name}:{digest}"


def address_group(host: str) -> str:
    """One IPv6 customer controls a whole /64, so count that as a single address."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host
    if address.version == 6:
        return str(ipaddress.ip_network((address, 64), strict=False))
    return host
