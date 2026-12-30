"""Optional Redis Pub/Sub event bus for cross-worker WebSocket & revocation fanout.

Single-process limitation:
- When REDIS_URL is empty or the optional `redis` package is unavailable, this bus
  operates as a safe no-op and local in-memory dispatch handles single-worker dev.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger("zoro_sentinel.redis_bus")

REDIS_CHANNEL = "zoro_sentinel:security_events"


class RedisEventBus:
    """Publishes and subscribes to security envelopes across multiple FastAPI workers."""

    def __init__(self, *, redis_url: str) -> None:
        self.redis_url = redis_url.strip()
        self.worker_id = uuid.uuid4().hex[:12]
        self._client: Any = None
        self._pubsub: Any = None
        self._task: asyncio.Task[None] | None = None
        self._seen: deque[str] = deque(maxlen=500)
        self.available = False

    def connect(self) -> bool:
        if not self.redis_url:
            return False
        try:
            import redis  # type: ignore[import-not-found]

            client = redis.from_url(
                self.redis_url,
                decode_responses=True,
                socket_timeout=1.5,
                socket_connect_timeout=1.5,
            )
            client.ping()
            self._client = client
            self.available = True
            logger.info("Connected optional Redis event bus (worker=%s).", self.worker_id)
            return True
        except Exception as exc:
            logger.warning(
                "Optional Redis event bus unavailable (%s); continuing in single-worker mode.",
                exc.__class__.__name__,
            )
            self._client = None
            self.available = False
            return False

    def publish(
        self,
        *,
        envelope: dict[str, Any],
        target_user_id: uuid.UUID | None = None,
        notify_admins: bool = False,
        disconnect_session_id: uuid.UUID | None = None,
        disconnect_user_id: uuid.UUID | None = None,
    ) -> bool:
        if not self.available or self._client is None:
            return False
        message = {
            "origin_worker": self.worker_id,
            "envelope": envelope,
            "target_user_id": str(target_user_id) if target_user_id else None,
            "notify_admins": notify_admins,
            "disconnect_session_id": str(disconnect_session_id) if disconnect_session_id else None,
            "disconnect_user_id": str(disconnect_user_id) if disconnect_user_id else None,
        }
        try:
            self._client.publish(REDIS_CHANNEL, json.dumps(message, ensure_ascii=True))
            return True
        except Exception as exc:
            logger.warning("Redis publish failed (%s).", exc.__class__.__name__)
            return False

    def should_process(self, event_id: str | None) -> bool:
        if not event_id or event_id in self._seen:
            return False
        self._seen.append(event_id)
        return True

    async def start_listener(
        self,
        handler: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if not self.available or self._client is None:
            return
        try:
            self._pubsub = self._client.pubsub(ignore_subscribe_messages=True)
            self._pubsub.subscribe(REDIS_CHANNEL)
        except Exception as exc:
            logger.warning("Redis pubsub subscribe failed (%s).", exc.__class__.__name__)
            return

        async def _poll() -> None:
            while self.available and self._pubsub is not None:
                try:
                    msg = await asyncio.to_thread(self._pubsub.get_message, timeout=1.0)
                    if msg and msg.get("type") == "message":
                        data = json.loads(str(msg.get("data", "{}")))
                        if data.get("origin_worker") == self.worker_id:
                            continue
                        env = data.get("envelope") or {}
                        if not self.should_process(env.get("event_id")):
                            continue
                        await handler(data)
                except asyncio.CancelledError:
                    return
                except Exception as exc:
                    logger.warning("Redis listener error (%s).", exc.__class__.__name__)
                    await asyncio.sleep(1.0)

        self._task = asyncio.create_task(_poll())

    async def close(self) -> None:
        self.available = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        if self._pubsub is not None:
            try:
                self._pubsub.close()
            except Exception:
                pass
            self._pubsub = None
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
