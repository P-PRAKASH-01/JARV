"""Versioned protocol helpers, replay protection, and per-device rate limiting."""

from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Optional, Tuple

PROTOCOL_VERSION = 1
MAX_CLOCK_SKEW_SECONDS = 30.0
NONCE_TTL_SECONDS = 60.0
DEFAULT_RATE_LIMIT_PER_MIN = 30


class ReplayCache:
    """Rejects stale timestamps and duplicate nonces per device."""

    def __init__(
        self,
        max_skew_seconds: float = MAX_CLOCK_SKEW_SECONDS,
        nonce_ttl_seconds: float = NONCE_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_skew_seconds = max_skew_seconds
        self.nonce_ttl_seconds = nonce_ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._seen: Dict[str, Dict[str, float]] = {}

    def check_and_record(self, device_id: str, ts: float, nonce: str) -> Tuple[bool, Optional[str]]:
        if not nonce or not isinstance(nonce, str) or len(nonce) < 8:
            return False, "invalid_nonce"
        now = self._clock()
        if abs(now - ts) > self.max_skew_seconds:
            return False, "stale_timestamp"

        with self._lock:
            bucket = self._seen.setdefault(device_id, {})
            # Prune expired entries
            expired = [k for k, exp in bucket.items() if now >= exp]
            for k in expired:
                bucket.pop(k, None)
            if nonce in bucket:
                return False, "replayed_nonce"
            bucket[nonce] = now + self.nonce_ttl_seconds
        return True, None


class TokenBucketLimiter:
    """Per-device sliding token bucket for command rate limiting."""

    def __init__(
        self,
        rate_per_minute: int = DEFAULT_RATE_LIMIT_PER_MIN,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.capacity = float(max(1, rate_per_minute))
        self.refill_per_sec = self.capacity / 60.0
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, device_id: str) -> bool:
        now = self._clock()
        with self._lock:
            tokens, last = self._buckets.get(device_id, (self.capacity, now))
            elapsed = max(0.0, now - last)
            tokens = min(self.capacity, tokens + elapsed * self.refill_per_sec)
            if tokens < 1.0:
                self._buckets[device_id] = (tokens, now)
                return False
            self._buckets[device_id] = (tokens - 1.0, now)
            return True


def validate_ws_command(payload: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate an incoming WSS command envelope."""
    if not isinstance(payload, dict):
        return None, "payload_must_be_object"
    if payload.get("v") != PROTOCOL_VERSION:
        return None, "unsupported_version"
    msg_type = payload.get("type")
    if msg_type == "ping":
        return {"type": "ping", "id": str(payload.get("id", ""))}, None
    if msg_type != "command":
        return None, "unsupported_message_type"
    text = payload.get("text")
    ts = payload.get("ts")
    nonce = payload.get("nonce")
    msg_id = payload.get("id", "")
    if not isinstance(text, str) or not text.strip():
        return None, "invalid_command_text"
    if not isinstance(ts, (int, float)):
        return None, "invalid_timestamp"
    if not isinstance(nonce, str):
        return None, "invalid_nonce"
    return {
        "type": "command",
        "id": str(msg_id),
        "text": text,
        "ts": float(ts),
        "nonce": nonce,
    }, None
