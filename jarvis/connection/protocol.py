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


def validate_ws_message(payload: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate an incoming WSS envelope (ping, command, or push-to-talk audio)."""
    if not isinstance(payload, dict):
        return None, "payload_must_be_object"
    if payload.get("v") != PROTOCOL_VERSION:
        return None, "unsupported_version"
    msg_type = payload.get("type")
    msg_id = str(payload.get("id", ""))

    if msg_type == "ping":
        return {"type": "ping", "id": msg_id}, None

    if msg_type == "command":
        text = payload.get("text")
        ts = payload.get("ts")
        nonce = payload.get("nonce")
        if not isinstance(text, str) or not text.strip():
            return None, "invalid_command_text"
        if not isinstance(ts, (int, float)):
            return None, "invalid_timestamp"
        if not isinstance(nonce, str):
            return None, "invalid_nonce"
        return {
            "type": "command",
            "id": msg_id,
            "text": text,
            "ts": float(ts),
            "nonce": nonce,
        }, None

    if msg_type == "audio_start":
        stream_id = payload.get("stream_id")
        ts = payload.get("ts")
        nonce = payload.get("nonce")
        sample_rate = payload.get("sample_rate", 16000)
        channels = payload.get("channels", 1)
        audio_format = payload.get("format", "pcm_s16le")
        if not isinstance(stream_id, str) or not stream_id.strip():
            return None, "invalid_stream_id"
        if not isinstance(ts, (int, float)):
            return None, "invalid_timestamp"
        if not isinstance(nonce, str):
            return None, "invalid_nonce"
        if not isinstance(sample_rate, int) or isinstance(sample_rate, bool):
            return None, "invalid_sample_rate"
        if not isinstance(channels, int) or isinstance(channels, bool):
            return None, "invalid_channels"
        if not isinstance(audio_format, str):
            return None, "invalid_format"
        return {
            "type": "audio_start",
            "id": msg_id,
            "stream_id": stream_id.strip(),
            "ts": float(ts),
            "nonce": nonce,
            "sample_rate": sample_rate,
            "channels": channels,
            "format": audio_format,
        }, None

    if msg_type == "audio_chunk":
        stream_id = payload.get("stream_id")
        seq = payload.get("seq")
        data = payload.get("data")
        if not isinstance(stream_id, str) or not stream_id.strip():
            return None, "invalid_stream_id"
        if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
            return None, "invalid_seq"
        if not isinstance(data, str) or not data:
            return None, "invalid_audio_data"
        return {
            "type": "audio_chunk",
            "id": msg_id,
            "stream_id": stream_id.strip(),
            "seq": seq,
            "data": data,
        }, None

    if msg_type == "audio_end":
        stream_id = payload.get("stream_id")
        ts = payload.get("ts")
        nonce = payload.get("nonce")
        speak = payload.get("speak", False)
        if not isinstance(stream_id, str) or not stream_id.strip():
            return None, "invalid_stream_id"
        if not isinstance(ts, (int, float)):
            return None, "invalid_timestamp"
        if not isinstance(nonce, str):
            return None, "invalid_nonce"
        if not isinstance(speak, bool):
            return None, "invalid_speak_flag"
        return {
            "type": "audio_end",
            "id": msg_id,
            "stream_id": stream_id.strip(),
            "ts": float(ts),
            "nonce": nonce,
            "speak": speak,
        }, None

    if msg_type == "audio_cancel":
        stream_id = payload.get("stream_id")
        if not isinstance(stream_id, str) or not stream_id.strip():
            return None, "invalid_stream_id"
        return {
            "type": "audio_cancel",
            "id": msg_id,
            "stream_id": stream_id.strip(),
        }, None

    return None, "unsupported_message_type"


def validate_ws_command(payload: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Backward-compatible wrapper around validate_ws_message."""
    return validate_ws_message(payload)
