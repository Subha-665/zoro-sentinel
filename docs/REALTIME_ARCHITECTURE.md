# ZORO SENTINEL — Real-Time WebSocket & Alert Architecture

## 1. Overview
Phase 6 introduces persistent security alerts, per-recipient notifications, and an authenticated WebSocket stream at `/api/v1/ws/security`. Persistent SQLite/PostgreSQL records remain the **source of truth**; WebSockets deliver low-latency advisory updates while REST synchronization recovers missed notifications after reconnects.

```text
Login / Auth / Admin Event
        │
        ▼
Independent DB Transaction (activity_service / auth_service / admin)
        │
        ├──▶ AnomalyAssessment (Phase 4, unchanged)
        ├──▶ SecurityAlert + per-recipient Notification (dedup + cooldown)
        └──▶ SecurityWebSocketManager.emit_from_sync(...)
                    │
                    ├──▶ Target User Sockets (bounded asyncio.Queue, max 50)
                    └──▶ Active Admin Sockets (role == "admin")
```

## 2. WebSocket Security Controls
- **Authentication:** Strictly via existing `HttpOnly` JWT access cookie (`zs_access_token`) validated against active, non-revoked, non-expired `AuthSession` rows in the database.
- **No query-string tokens:** Connections carrying `?token=`, `?access_token=`, or `?jwt=` are rejected with close code `4401`.
- **Origin verification:** The `Origin` header is validated against `CORS_ORIGINS`; disallowed origins close with `4403`.
- **Connection limits:** Per-user cap defaults to `WS_MAX_CONNECTIONS_PER_USER=5` (close code `4429` if exceeded).
- **Bounded memory:** Each connection uses `asyncio.Queue(maxsize=50)`; on overflow, the oldest message is dropped to prioritize current signals.
- **Heartbeat & live session check:** Every `WS_HEARTBEAT_SECONDS=25` seconds, the server re-checks `AuthSession.revoked_at` and `expires_at`, closing invalidated sessions with `4401`.
- **Immediate revocation:** Logout, `DELETE /sessions/{id}`, `DELETE /sessions/other`, `DELETE /sessions/all`, and admin account deactivation actively disconnect matching WebSockets.
- **Cross-user isolation:** User-scoped events target only `user_id`; admin broadcasts require `is_admin == True`.

## 3. Event Envelope
All WebSocket frames follow a safe JSON envelope without secrets, cookies, passwords, or raw tokens:
```json
{
  "event_id": "uuid",
  "event_type": "notification_created",
  "timestamp": "2026-12-30T08:00:00+00:00",
  "severity": "medium",
  "payload": {
    "notification_id": "...",
    "alert_id": "...",
    "title": "...",
    "message": "...",
    "severity": "medium",
    "is_read": false
  }
}
```

Supported event types:
- `connection_established`
- `heartbeat` / `pong`
- `security_alert_created`
- `security_alert_updated`
- `notification_created`
- `notification_read`
- `login_activity_updated`
- `anomaly_assessment_created`
- `session_revoked`

## 4. Client Reconnect & Deduplication
`WebSocketProvider` (`frontend/src/contexts/WebSocketContext.tsx`):
- Uses same-origin `ws://` / `wss://` `/api/v1/ws/security` (proxied by Vite during dev with `ws: true`).
- Reconnects with exponential backoff (`1s` to `30s`) plus random jitter (`0–499ms`).
- Stops reconnecting permanently on explicit auth/origin rejections (`4401` / `4403`) or logout.
- Deduplicates incoming frames by `event_id` (bounded 300-item ring set).
- Calls `GET /api/v1/notifications/unread-count` upon open/reconnect to reconcile missed notifications.
- Displays a `Live` indicator strictly when `connectionState === 'connected'`.

## 5. Alert Deduplication & Cooldown
`alert_service.py` hashes `(alert_type, user_id, scope, floor(epoch / cooldown_seconds))` with SHA-256 into `security_alerts.deduplication_key` (unique DB index). Repeated signals inside `ALERT_COOLDOWN_MINUTES` (default `10`) are suppressed cleanly without notification flooding.

## 6. Single-Process Limitation & Multi-Worker Guidance
- The default `SecurityWebSocketManager` tracks sockets in process memory, which works cleanly for single-worker local deployments.
- For multi-worker or multi-container production deployments, add a Redis pub/sub fanout bridge (`REDIS_URL`) so events emitted on worker A reach clients connected to worker B.
