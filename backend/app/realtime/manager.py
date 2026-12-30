"""Thread-safe authenticated WebSocket connection manager with bounded queues.

Single-process limitation:
- Active socket registries live in process memory. Multi-worker production
  deployments should pair this manager with Redis pub/sub fanout.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("zoro_sentinel.realtime")


def build_event_envelope(
    *,
    event_type: str,
    severity: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Create standardized WebSocket event envelope (never include secrets)."""
    return {
        "event_id": str(uuid.uuid4()),
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "severity": severity,
        "payload": payload,
    }


@dataclass
class ManagedConnection:
    websocket: WebSocket
    user_id: uuid.UUID
    session_id: uuid.UUID
    is_admin: bool
    queue: asyncio.Queue[dict[str, Any]] = field(
        default_factory=lambda: asyncio.Queue(maxsize=50)
    )


class SecurityWebSocketManager:
    """Tracks authenticated user/admin sockets with connection limits and revocation."""

    def __init__(self, *, max_connections_per_user: int = 5) -> None:
        self.max_connections_per_user = max_connections_per_user
        self._connections: dict[uuid.UUID, list[ManagedConnection]] = {}
        self._lock = asyncio.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def register(
        self,
        *,
        websocket: WebSocket,
        user_id: uuid.UUID,
        session_id: uuid.UUID,
        is_admin: bool,
    ) -> ManagedConnection | None:
        async with self._lock:
            existing = self._connections.setdefault(user_id, [])
            if len(existing) >= self.max_connections_per_user:
                return None
            conn = ManagedConnection(
                websocket=websocket,
                user_id=user_id,
                session_id=session_id,
                is_admin=is_admin,
            )
            existing.append(conn)
            return conn

    async def unregister(self, conn: ManagedConnection) -> None:
        async with self._lock:
            group = self._connections.get(conn.user_id)
            if not group:
                return
            self._connections[conn.user_id] = [c for c in group if c is not conn]
            if not self._connections[conn.user_id]:
                self._connections.pop(conn.user_id, None)

    def _enqueue_safe(self, conn: ManagedConnection, envelope: dict[str, Any]) -> None:
        try:
            conn.queue.put_nowait(envelope)
        except asyncio.QueueFull:
            # Drop oldest queued message to keep bounded memory & prioritize latest signal.
            try:
                _ = conn.queue.get_nowait()
                conn.queue.put_nowait(envelope)
            except (asyncio.QueueEmpty, asyncio.QueueFull):
                pass

    async def send_to_user(self, user_id: uuid.UUID, envelope: dict[str, Any]) -> int:
        async with self._lock:
            targets = list(self._connections.get(user_id, ()))
        for conn in targets:
            self._enqueue_safe(conn, envelope)
        return len(targets)

    async def broadcast_to_admins(self, envelope: dict[str, Any]) -> int:
        async with self._lock:
            targets = [
                conn
                for conns in self._connections.values()
                for conn in conns
                if conn.is_admin
            ]
        for conn in targets:
            self._enqueue_safe(conn, envelope)
        return len(targets)

    def emit_from_sync(
        self,
        *,
        envelope: dict[str, Any],
        target_user_id: uuid.UUID | None = None,
        notify_admins: bool = False,
    ) -> None:
        """Schedule event dispatch safely from synchronous service code."""
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        if target_user_id is not None:
            loop.call_soon_threadsafe(
                lambda: asyncio.create_task(self.send_to_user(target_user_id, envelope))
            )
        if notify_admins:
            loop.call_soon_threadsafe(
                lambda: asyncio.create_task(self.broadcast_to_admins(envelope))
            )
        if getattr(self, "redis_bus", None) is not None:
            self.redis_bus.publish(
                envelope=envelope,
                target_user_id=target_user_id,
                notify_admins=notify_admins,
            )

    def attach_redis_bus(self, bus: Any) -> None:
        self.redis_bus = bus

    async def handle_remote_event(self, message: dict[str, Any]) -> None:
        """Deliver Redis-relayed events enforcing local per-user/admin socket ownership."""
        env = message.get("envelope") or {}
        disc_sid = message.get("disconnect_session_id")
        disc_uid = message.get("disconnect_user_id")
        if disc_sid:
            await self.disconnect_session(uuid.UUID(disc_sid), reason="remote_session_revoked", publish_remote=False)
            return
        if disc_uid:
            await self.disconnect_user(uuid.UUID(disc_uid), reason="remote_account_disabled", publish_remote=False)
            return
        target_uid = message.get("target_user_id")
        if target_uid:
            await self.send_to_user(uuid.UUID(target_uid), env)
        if message.get("notify_admins"):
            await self.broadcast_to_admins(env)

    async def disconnect_session(
        self,
        session_id: uuid.UUID,
        *,
        reason: str = "session_revoked",
        publish_remote: bool = True,
    ) -> int:
        """Close all live WebSocket connections belonging to a revoked session."""
        async with self._lock:
            targets = [
                conn
                for conns in self._connections.values()
                for conn in conns
                if conn.session_id == session_id
            ]
        envelope = build_event_envelope(
            event_type="session_revoked",
            severity="warning",
            payload={"session_id": str(session_id), "reason": reason},
        )
        for conn in targets:
            self._enqueue_safe(conn, envelope)
            try:
                await conn.websocket.close(code=4401, reason="Session revoked")
            except Exception:
                pass
            await self.unregister(conn)
        if publish_remote and getattr(self, "redis_bus", None) is not None:
            self.redis_bus.publish(envelope=envelope, disconnect_session_id=session_id)
        return len(targets)

    async def disconnect_user(
        self,
        user_id: uuid.UUID,
        *,
        reason: str = "account_disabled",
        publish_remote: bool = True,
    ) -> int:
        async with self._lock:
            targets = list(self._connections.get(user_id, ()))
        for conn in targets:
            try:
                await conn.websocket.close(code=4401, reason=reason)
            except Exception:
                pass
            await self.unregister(conn)
        if publish_remote and getattr(self, "redis_bus", None) is not None:
            envelope = build_event_envelope(
                event_type="session_revoked",
                severity="warning",
                payload={"reason": reason},
            )
            self.redis_bus.publish(envelope=envelope, disconnect_user_id=user_id)
        return len(targets)
