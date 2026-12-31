"""In-memory audio utterance buffering and validation for streamed mobile microphone input."""

from __future__ import annotations

import base64
import binascii
import io
import threading
import time
import wave
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional, Tuple

SUPPORTED_SAMPLE_RATE = 16000
SUPPORTED_CHANNELS = 1
SUPPORTED_SAMPLE_WIDTH = 2  # 16-bit signed little-endian PCM (pcm_s16le)
SUPPORTED_FORMAT = "pcm_s16le"

MAX_DURATION_SECONDS = 20.0
MAX_UTTERANCE_BYTES = int(SUPPORTED_SAMPLE_RATE * SUPPORTED_SAMPLE_WIDTH * MAX_DURATION_SECONDS)
MAX_CHUNK_BYTES = 32768
SESSION_IDLE_TIMEOUT_SECONDS = 15.0


def pcm_to_wav_bytes(
    pcm_bytes: bytes,
    sample_rate: int = SUPPORTED_SAMPLE_RATE,
    channels: int = SUPPORTED_CHANNELS,
    sample_width: int = SUPPORTED_SAMPLE_WIDTH,
) -> bytes:
    """Wrap raw PCM bytes in an in-memory WAV container (no temporary files)."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(channels)
        wf.setsampwidth(sample_width)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm_bytes)
    return buf.getvalue()


@dataclass
class AudioStreamSession:
    """Tracks one active push-to-talk utterance for a paired device."""

    device_id: str
    stream_id: str
    sample_rate: int
    created_at: float
    last_chunk_at: float
    next_seq: int = 0
    buffer: bytearray = field(default_factory=bytearray)

    @property
    def byte_length(self) -> int:
        return len(self.buffer)

    @property
    def duration_seconds(self) -> float:
        bytes_per_sec = float(self.sample_rate * SUPPORTED_CHANNELS * SUPPORTED_SAMPLE_WIDTH)
        return len(self.buffer) / bytes_per_sec if bytes_per_sec > 0 else 0.0


class AudioStreamManager:
    """Thread-safe per-device buffer manager with strict size and timeout caps."""

    def __init__(
        self,
        *,
        max_utterance_bytes: int = MAX_UTTERANCE_BYTES,
        max_chunk_bytes: int = MAX_CHUNK_BYTES,
        idle_timeout_seconds: float = SESSION_IDLE_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_utterance_bytes = max_utterance_bytes
        self.max_chunk_bytes = max_chunk_bytes
        self.idle_timeout_seconds = idle_timeout_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: Dict[str, AudioStreamSession] = {}

    def start_stream(
        self,
        device_id: str,
        stream_id: str,
        *,
        sample_rate: int = SUPPORTED_SAMPLE_RATE,
        channels: int = SUPPORTED_CHANNELS,
        audio_format: str = SUPPORTED_FORMAT,
    ) -> Tuple[bool, Optional[str]]:
        if not stream_id or len(stream_id) > 64:
            return False, "invalid_stream_id"
        if sample_rate != SUPPORTED_SAMPLE_RATE:
            return False, "unsupported_sample_rate"
        if channels != SUPPORTED_CHANNELS:
            return False, "unsupported_channels"
        if audio_format != SUPPORTED_FORMAT:
            return False, "unsupported_format"

        now = self._clock()
        with self._lock:
            self._sessions[device_id] = AudioStreamSession(
                device_id=device_id,
                stream_id=stream_id,
                sample_rate=sample_rate,
                created_at=now,
                last_chunk_at=now,
            )
        return True, None

    def append_chunk(
        self,
        device_id: str,
        stream_id: str,
        seq: int,
        data_b64: str,
    ) -> Tuple[bool, Optional[str]]:
        try:
            raw = base64.b64decode(data_b64, validate=True)
        except (binascii.Error, ValueError):
            return False, "invalid_base64_audio"

        if not raw:
            return False, "empty_audio_chunk"
        if len(raw) > self.max_chunk_bytes:
            return False, "audio_chunk_too_large"
        if len(raw) % SUPPORTED_SAMPLE_WIDTH != 0:
            return False, "misaligned_pcm_chunk"

        now = self._clock()
        with self._lock:
            session = self._sessions.get(device_id)
            if session is None or session.stream_id != stream_id:
                return False, "unknown_stream"
            if (now - session.last_chunk_at) > self.idle_timeout_seconds:
                self._sessions.pop(device_id, None)
                return False, "stream_timed_out"
            if seq != session.next_seq:
                return False, "out_of_order_chunk"
            if session.byte_length + len(raw) > self.max_utterance_bytes:
                self._sessions.pop(device_id, None)
                return False, "audio_too_long"
            session.buffer.extend(raw)
            session.next_seq += 1
            session.last_chunk_at = now
        return True, None

    def finish_stream(
        self,
        device_id: str,
        stream_id: str,
    ) -> Tuple[Optional[bytes], int, Optional[str]]:
        now = self._clock()
        with self._lock:
            session = self._sessions.get(device_id)
            if session is None or session.stream_id != stream_id:
                return None, SUPPORTED_SAMPLE_RATE, "unknown_stream"
            self._sessions.pop(device_id, None)
            if (now - session.last_chunk_at) > self.idle_timeout_seconds:
                return None, session.sample_rate, "stream_timed_out"
            if not session.buffer:
                return None, session.sample_rate, "empty_utterance"
            return bytes(session.buffer), session.sample_rate, None

    def cancel_stream(self, device_id: str, stream_id: Optional[str] = None) -> bool:
        with self._lock:
            session = self._sessions.get(device_id)
            if session is None:
                return False
            if stream_id is not None and session.stream_id != stream_id:
                return False
            self._sessions.pop(device_id, None)
            return True

    def active_stream_count(self) -> int:
        with self._lock:
            return len(self._sessions)
