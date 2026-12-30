"""Bounded in-memory sliding-window rate limiter with optional Redis support.

Limitations:
- In-memory fallback is per Python process and resets on restart.
- Shared NAT / office IPs share the IP bucket; configure thresholds carefully.
- For multi-worker or multi-container deployments, set `REDIS_URL` and install
  the optional `redis` package.
"""

from __future__ import annotations

import hashlib
import logging
import math
import threading
import time
from collections import deque
from typing import Protocol

logger = logging.getLogger("zoro_sentinel.rate_limit")


class RateLimiterProtocol(Protocol):
    def check(self, client_ip: str, identifier: str) -> tuple[bool, int]: ...
    def record_failure(self, client_ip: str, identifier: str) -> None: ...
    def clear_pair(self, client_ip: str, identifier: str) -> None: ...
    def reset_all(self) -> None: ...


class LoginRateLimiter:
    """Thread-safe bounded sliding-window rate limiter (IP + hashed identifier)."""

    def __init__(
        self,
        *,
        max_attempts: int = 5,
        window_seconds: int = 60,
        max_buckets: int = 10000,
    ) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.max_buckets = max_buckets
        self._lock = threading.Lock()
        self._attempts: dict[str, deque[float]] = {}

    @staticmethod
    def _build_key(client_ip: str, normalized_identifier: str) -> str:
        digest = hashlib.sha256(normalized_identifier.encode("utf-8")).hexdigest()[:16]
        return f"pair:{client_ip}:{digest}"

    def _prune_bucket(self, key: str, now: float) -> deque[float]:
        bucket = self._attempts.get(key)
        if bucket is None:
            return deque()
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if not bucket:
            self._attempts.pop(key, None)
        return bucket

    def _enforce_capacity(self, now: float, *, needed: int = 1) -> None:
        if len(self._attempts) + needed <= self.max_buckets:
            return
        # Evict expired buckets first; if still full, drop oldest keys.
        for key in list(self._attempts.keys()):
            self._prune_bucket(key, now)
            if len(self._attempts) + needed <= self.max_buckets:
                return
        while len(self._attempts) + needed > self.max_buckets and self._attempts:
            oldest_key = next(iter(self._attempts))
            self._attempts.pop(oldest_key, None)

    def check(self, client_ip: str, identifier: str) -> tuple[bool, int]:
        now = time.monotonic()
        ip_key = f"ip:{client_ip}"
        pair_key = self._build_key(client_ip, identifier)

        with self._lock:
            pair_bucket = self._prune_bucket(pair_key, now)
            ip_bucket = self._prune_bucket(ip_key, now)

            if len(pair_bucket) >= self.max_attempts:
                retry_after = max(1, math.ceil(self.window_seconds - (now - pair_bucket[0])))
                return False, retry_after

            ip_limit = max(self.max_attempts * 4, 20)
            if len(ip_bucket) >= ip_limit:
                retry_after = max(1, math.ceil(self.window_seconds - (now - ip_bucket[0])))
                return False, retry_after

            return True, 0

    def record_failure(self, client_ip: str, identifier: str) -> None:
        now = time.monotonic()
        ip_key = f"ip:{client_ip}"
        pair_key = self._build_key(client_ip, identifier)
        with self._lock:
            pair_bucket = self._prune_bucket(pair_key, now)
            ip_bucket = self._prune_bucket(ip_key, now)
            needed = (0 if pair_key in self._attempts else 1) + (
                0 if ip_key in self._attempts else 1
            )
            if needed > 0:
                self._enforce_capacity(now, needed=needed)
                pair_bucket = self._attempts.get(pair_key, pair_bucket)
                ip_bucket = self._attempts.get(ip_key, ip_bucket)
            pair_bucket.append(now)
            ip_bucket.append(now)
            self._attempts[pair_key] = pair_bucket
            self._attempts[ip_key] = ip_bucket

    def clear_pair(self, client_ip: str, identifier: str) -> None:
        pair_key = self._build_key(client_ip, identifier)
        with self._lock:
            self._attempts.pop(pair_key, None)

    def reset_all(self) -> None:
        with self._lock:
            self._attempts.clear()


class RedisLoginRateLimiter:
    """Optional Redis-backed sliding-window limiter with automatic in-memory fallback."""

    def __init__(
        self,
        *,
        redis_url: str,
        max_attempts: int = 5,
        window_seconds: int = 60,
        fallback: LoginRateLimiter,
    ) -> None:
        import redis  # type: ignore[import-not-found]

        self._client = redis.from_url(redis_url, decode_responses=True, socket_timeout=1.5)
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._fallback = fallback

    @staticmethod
    def _pair_key(client_ip: str, identifier: str) -> str:
        digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:16]
        return f"zs:rl:pair:{client_ip}:{digest}"

    def check(self, client_ip: str, identifier: str) -> tuple[bool, int]:
        try:
            now = time.time()
            cutoff = now - self.window_seconds
            pair_key = self._pair_key(client_ip, identifier)
            ip_key = f"zs:rl:ip:{client_ip}"
            pipe = self._client.pipeline()
            pipe.zremrangebyscore(pair_key, 0, cutoff)
            pipe.zcard(pair_key)
            pipe.zremrangebyscore(ip_key, 0, cutoff)
            pipe.zcard(ip_key)
            _, pair_count, _, ip_count = pipe.execute()
            if pair_count >= self.max_attempts:
                return False, self.window_seconds
            if ip_count >= max(self.max_attempts * 4, 20):
                return False, self.window_seconds
            return True, 0
        except Exception as exc:
            logger.warning("Redis rate limiter unreachable (%s); using fallback.", exc.__class__.__name__)
            return self._fallback.check(client_ip, identifier)

    def record_failure(self, client_ip: str, identifier: str) -> None:
        try:
            now = time.time()
            member = f"{now}:{time.monotonic_ns()}"
            pair_key = self._pair_key(client_ip, identifier)
            ip_key = f"zs:rl:ip:{client_ip}"
            pipe = self._client.pipeline()
            pipe.zadd(pair_key, {member: now})
            pipe.expire(pair_key, self.window_seconds + 5)
            pipe.zadd(ip_key, {member: now})
            pipe.expire(ip_key, self.window_seconds + 5)
            pipe.execute()
        except Exception:
            self._fallback.record_failure(client_ip, identifier)

    def clear_pair(self, client_ip: str, identifier: str) -> None:
        try:
            self._client.delete(self._pair_key(client_ip, identifier))
        except Exception:
            self._fallback.clear_pair(client_ip, identifier)

    def reset_all(self) -> None:
        self._fallback.reset_all()


def create_rate_limiter(
    *,
    redis_url: str = "",
    max_attempts: int = 5,
    window_seconds: int = 60,
    max_buckets: int = 10000,
) -> LoginRateLimiter | RedisLoginRateLimiter:
    fallback = LoginRateLimiter(
        max_attempts=max_attempts,
        window_seconds=window_seconds,
        max_buckets=max_buckets,
    )
    if redis_url.strip():
        try:
            limiter = RedisLoginRateLimiter(
                redis_url=redis_url.strip(),
                max_attempts=max_attempts,
                window_seconds=window_seconds,
                fallback=fallback,
            )
            logger.info("Initialized optional Redis-backed rate limiter.")
            return limiter
        except Exception as exc:
            logger.warning(
                "Could not enable Redis rate limiter (%s); using in-memory fallback.",
                exc.__class__.__name__,
            )
    return fallback
