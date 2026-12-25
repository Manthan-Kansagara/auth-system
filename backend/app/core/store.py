"""Short-lived data in Redis: rate limits, failed login counters and one-time challenges."""

import json
import secrets
from typing import Any

import redis

from app.core.config import settings
from app.core.errors import AppError

client: "redis.Redis" = redis.Redis.from_url(
    settings.redis_url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2
)

# INCR and EXPIRE in one step. Separately, a crash in between would leave a counter for ever.
_COUNT = client.register_script(
    """
    local n = redis.call('INCR', KEYS[1])
    if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
    return {n, redis.call('TTL', KEYS[1])}
    """
)


def too_many(wait: int) -> AppError:
    minutes = max(1, round(wait / 60))
    return AppError(
        429,
        "rate_limited",
        f"Too many attempts. Try again in about {minutes} minute{'s' if minutes > 1 else ''}",
        {"Retry-After": str(max(wait, 1))},
    )


def rate_limit(name: str, key: str, limit: int, seconds: int) -> None:
    """Count this call and refuse it when `key` made more than `limit` calls in the window."""
    count, ttl = _COUNT(keys=[f"rl:{name}:{key.lower()}"], args=[seconds])
    if count > limit:
        raise too_many(int(ttl))


def reset_limit(name: str, key: str) -> None:
    client.delete(f"rl:{name}:{key.lower()}")


def save_challenge(kind: str, data: dict[str, Any], seconds: int = 300) -> str:
    key = secrets.token_urlsafe(32)
    client.set(f"{kind}:{key}", json.dumps(data), ex=seconds)
    return key


def read_challenge(kind: str, key: str) -> dict[str, Any] | None:
    raw = client.get(f"{kind}:{key}")
    return json.loads(str(raw)) if raw else None


def take_challenge(kind: str, key: str) -> dict[str, Any] | None:
    """Read and delete together, so that two requests cannot both use it."""
    raw = client.getdel(f"{kind}:{key}")
    return json.loads(str(raw)) if raw else None
