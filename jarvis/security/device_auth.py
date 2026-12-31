"""Device identity, salted PIN hashing, rate limiting, and permission tiers for Jarvis."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, FrozenSet, List, Optional, Set, Tuple

DEFAULT_DEVICES_FILE = Path.home() / ".jarvis" / "devices.json"

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SALT_BYTES = 16

DEFAULT_MAX_UNLOCK_ATTEMPTS = 5
DEFAULT_LOCKOUT_SECONDS = 30.0
LAST_SEEN_PERSIST_INTERVAL_SECONDS = 60.0

HIGH_RISK_SHELL_APPS: FrozenSet[str] = frozenset({"cmd", "command prompt", "powershell"})


class PermissionTier(str, Enum):
    """Risk-based authorization tiers for Jarvis commands."""

    READ_ONLY = "read_only"
    SAFE_ACTION = "safe_action"
    INPUT_AUTOMATION = "input_automation"
    HIGH_RISK_SHELL = "high_risk_shell"


ALL_TIERS: FrozenSet[PermissionTier] = frozenset(PermissionTier)

# Default granted tiers per command source when no device record overrides them.
DEFAULT_SOURCE_TIERS: Dict[str, FrozenSet[PermissionTier]] = {
    "cli": ALL_TIERS,
    "voice": ALL_TIERS,
    # Local HTTP HUD excludes high-risk shell apps by default.
    "local_hud": frozenset(
        {
            PermissionTier.READ_ONLY,
            PermissionTier.SAFE_ACTION,
            PermissionTier.INPUT_AUTOMATION,
        }
    ),
    # Remote/paired devices default to least privilege until explicitly granted more.
    "remote": frozenset({PermissionTier.READ_ONLY}),
}


def hash_pin_scrypt(pin: str) -> str:
    """Hash a PIN/passphrase with a random salt using scrypt."""
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.scrypt(
        pin.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def is_legacy_sha256_hash(stored_hash: str) -> bool:
    """Return True if stored_hash is a legacy unsalted 64-char hex SHA-256 digest."""
    return bool(re.fullmatch(r"[0-9a-f]{64}", stored_hash.strip().lower()))


def verify_pin_hash(candidate: str, stored_hash: str) -> Tuple[bool, bool]:
    """Verify candidate PIN against stored scrypt or legacy SHA-256 hash.

    Returns (is_valid, needs_rehash).
    """
    if not stored_hash:
        return False, False

    if stored_hash.startswith("scrypt$"):
        parts = stored_hash.split("$")
        if len(parts) != 6:
            return False, False
        try:
            n = int(parts[1])
            r = int(parts[2])
            p = int(parts[3])
            salt = bytes.fromhex(parts[4])
            expected = bytes.fromhex(parts[5])
        except ValueError:
            return False, False
        try:
            actual = hashlib.scrypt(
                candidate.encode("utf-8"),
                salt=salt,
                n=n,
                r=r,
                p=p,
                dklen=len(expected),
            )
        except ValueError:
            return False, False
        return hmac.compare_digest(actual, expected), False

    if is_legacy_sha256_hash(stored_hash):
        legacy = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
        matched = hmac.compare_digest(legacy, stored_hash.strip().lower())
        return matched, matched

    return False, False


def _hash_token(token: str) -> str:
    """Hash a high-entropy random bearer token using scrypt."""
    return hash_pin_scrypt(token)


class UnlockRateLimiter:
    """Tracks consecutive failed unlock attempts and enforces a temporary cooldown."""

    def __init__(
        self,
        max_attempts: int = DEFAULT_MAX_UNLOCK_ATTEMPTS,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
        clock=time.monotonic,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        if lockout_seconds <= 0:
            raise ValueError("lockout_seconds must be > 0")
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._failures = 0
        self._blocked_until = 0.0
        self._lock = threading.Lock()

    def retry_after(self) -> float:
        """Seconds remaining in lockout window (0.0 if attempts are allowed)."""
        with self._lock:
            now = self._clock()
            if now >= self._blocked_until:
                if self._blocked_until > 0.0:
                    self._blocked_until = 0.0
                    self._failures = 0
                return 0.0
            return self._blocked_until - now

    def record_failure(self) -> float:
        """Record a failed attempt. Returns lockout duration in seconds if triggered."""
        with self._lock:
            self._failures += 1
            if self._failures >= self.max_attempts:
                self._blocked_until = self._clock() + self.lockout_seconds
                return self.lockout_seconds
            return 0.0

    def record_success(self) -> None:
        """Reset failure tracking after a successful unlock."""
        with self._lock:
            self._failures = 0
            self._blocked_until = 0.0

    @property
    def failure_count(self) -> int:
        with self._lock:
            return self._failures


def classify_command(text: str, dictation_mode: bool = False) -> Tuple[PermissionTier, Optional[str]]:
    """Classify a user command into a PermissionTier and optional reason detail.

    This does not duplicate RuleBrain execution; it only determines authorization risk.
    """
    stripped = text.strip()
    if not stripped:
        return PermissionTier.READ_ONLY, None

    lower = stripped.lower()

    if lower in {"exit", "quit", "bye", "goodbye", "stop", "shutdown", "lock"}:
        return PermissionTier.READ_ONLY, None

    if lower == "unlock" or lower.startswith("unlock "):
        return PermissionTier.READ_ONLY, None

    if dictation_mode:
        if lower in {"stop dictation", "end dictation", "exit dictation", "stop typing"}:
            return PermissionTier.READ_ONLY, None
        return PermissionTier.INPUT_AUTOMATION, "dictation active"

    if lower in {"yes", "y", "confirm", "proceed", "no", "n", "cancel", "abort"}:
        return PermissionTier.SAFE_ACTION, "confirmation response"

    if any(
        greet == lower or lower.startswith(greet + " ")
        for greet in ("hello", "hi", "hey", "good morning", "good evening")
    ):
        return PermissionTier.READ_ONLY, None

    if "help" in lower or "what can you do" in lower:
        return PermissionTier.READ_ONLY, None

    if "time" in lower and ("what" in lower or lower == "time"):
        return PermissionTier.READ_ONLY, None

    if "date" in lower and ("what" in lower or "today" in lower or lower == "date"):
        return PermissionTier.READ_ONLY, None

    if "undo" in lower and ("organize" in lower or "last" in lower or lower == "undo"):
        return PermissionTier.SAFE_ACTION, "undo organize"

    if lower in {"start dictation", "dictate", "dictation mode", "start typing"}:
        return PermissionTier.INPUT_AUTOMATION, "dictation"

    open_and_type = re.match(
        r"^(?:open|launch|start)\s+(.+?)\s+and\s+(?:type|write)\s+(.+)$",
        stripped,
        flags=re.IGNORECASE,
    )
    if open_and_type:
        app_name = open_and_type.group(1).strip().lower()
        if app_name in HIGH_RISK_SHELL_APPS:
            return PermissionTier.HIGH_RISK_SHELL, f"shell app '{app_name}' with typing"
        return PermissionTier.INPUT_AUTOMATION, f"open '{app_name}' and type"

    if re.match(r"^(?:type|write)\s+(.+)$", stripped, flags=re.IGNORECASE):
        return PermissionTier.INPUT_AUTOMATION, "keyboard typing"

    if lower in {"new line", "newline", "select all", "copy", "paste", "save"}:
        return PermissionTier.INPUT_AUTOMATION, "keyboard shortcut"

    if re.match(r"^press\s+(.+)$", stripped, flags=re.IGNORECASE):
        return PermissionTier.INPUT_AUTOMATION, "key press"

    organize_match = re.match(
        r"^(?:(preview|dry[\s-]?run)\s+)?(?:organize|sort|clean\s*up)\s+(?:my\s+)?(.+)$",
        stripped,
        flags=re.IGNORECASE,
    )
    if organize_match:
        if organize_match.group(1) is not None:
            return PermissionTier.READ_ONLY, "organize preview"
        return PermissionTier.SAFE_ACTION, "organize folder"

    open_match = re.match(r"^(?:open|launch|start)\s+(.+)$", stripped, flags=re.IGNORECASE)
    if open_match:
        target = open_match.group(1).strip().lower()
        if target in HIGH_RISK_SHELL_APPS:
            return PermissionTier.HIGH_RISK_SHELL, f"shell app '{target}'"
        return PermissionTier.SAFE_ACTION, f"open '{target}'"

    return PermissionTier.READ_ONLY, None


@dataclass
class DeviceRecord:
    """Persisted metadata for a paired client device (foundation for future pairing)."""

    device_id: str
    label: str
    token_hash: str
    tiers: List[str] = field(default_factory=lambda: [PermissionTier.READ_ONLY.value])
    created_at: str = ""
    last_seen_at: Optional[str] = None
    revoked: bool = False

    def allowed_tiers(self) -> FrozenSet[PermissionTier]:
        result: Set[PermissionTier] = set()
        for raw in self.tiers:
            try:
                result.add(PermissionTier(raw))
            except ValueError:
                continue
        return frozenset(result)

    def to_public_dict(self) -> Dict[str, object]:
        return {
            "device_id": self.device_id,
            "label": self.label,
            "tiers": list(self.tiers),
            "created_at": self.created_at,
            "last_seen_at": self.last_seen_at,
            "revoked": self.revoked,
        }


class DeviceAuthManager:
    """Manages device records, revocable bearer tokens, and tier-based authorization."""

    def __init__(
        self,
        devices_file: Optional[Path] = None,
        *,
        last_seen_persist_interval: float = LAST_SEEN_PERSIST_INTERVAL_SECONDS,
        clock=time.monotonic,
    ) -> None:
        self.devices_file = devices_file or DEFAULT_DEVICES_FILE
        self.last_seen_persist_interval = max(0.0, float(last_seen_persist_interval))
        self._clock = clock
        self._last_saved_monotonic: Dict[str, float] = {}
        self._lock = threading.Lock()
        self._devices: Dict[str, DeviceRecord] = {}
        self._load()

    def _load(self) -> None:
        if not self.devices_file.exists():
            return
        try:
            raw = json.loads(self.devices_file.read_text(encoding="utf-8"))
            items = raw.get("devices", []) if isinstance(raw, dict) else []
            loaded: Dict[str, DeviceRecord] = {}
            for item in items:
                if not isinstance(item, dict) or not item.get("device_id") or not item.get("token_hash"):
                    continue
                rec = DeviceRecord(
                    device_id=str(item["device_id"]),
                    label=str(item.get("label", "unnamed")),
                    token_hash=str(item["token_hash"]),
                    tiers=[str(t) for t in item.get("tiers", [PermissionTier.READ_ONLY.value])],
                    created_at=str(item.get("created_at", "")),
                    last_seen_at=item.get("last_seen_at"),
                    revoked=bool(item.get("revoked", False)),
                )
                loaded[rec.device_id] = rec
            self._devices = loaded
        except (OSError, json.JSONDecodeError):
            self._devices = {}

    def _save(self) -> None:
        self.devices_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "devices": [
                {
                    "device_id": d.device_id,
                    "label": d.label,
                    "token_hash": d.token_hash,
                    "tiers": d.tiers,
                    "created_at": d.created_at,
                    "last_seen_at": d.last_seen_at,
                    "revoked": d.revoked,
                }
                for d in self._devices.values()
            ],
        }
        tmp_path = self.devices_file.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(str(tmp_path), str(self.devices_file))

    def register_device(
        self,
        label: str,
        tiers: Optional[FrozenSet[PermissionTier]] = None,
    ) -> Tuple[DeviceRecord, str]:
        """Register a device and return (record, plaintext_token_once).

        Token uses the format `jrv_<device_id>.<secret>` for O(1) lookup.
        Only the scrypt hash of the full token is stored on disk.
        """
        device_id = f"dev_{secrets.token_hex(8)}"
        secret = secrets.token_urlsafe(32)
        token = f"jrv_{device_id}.{secret}"
        allowed = tiers if tiers is not None else frozenset({PermissionTier.READ_ONLY})
        record = DeviceRecord(
            device_id=device_id,
            label=label.strip() or "device",
            token_hash=_hash_token(token),
            tiers=sorted(t.value for t in allowed),
            created_at=datetime.now(timezone.utc).isoformat(),
            revoked=False,
        )
        with self._lock:
            self._devices[device_id] = record
            self._save()
        return record, token

    def _record_last_seen_locked(self, record: DeviceRecord) -> None:
        record.last_seen_at = datetime.now(timezone.utc).isoformat()
        now = self._clock()
        last_saved = self._last_saved_monotonic.get(record.device_id)
        if last_saved is None or (now - last_saved) >= self.last_seen_persist_interval:
            self._save()
            self._last_saved_monotonic[record.device_id] = now

    def authenticate_token(self, token: str) -> Optional[DeviceRecord]:
        """Verify a bearer token against active (non-revoked) devices."""
        if not token or not token.strip():
            return None
        candidate = token.strip()
        with self._lock:
            # Fast O(1) lookup for prefixed tokens (`jrv_<device_id>.<secret>`)
            if candidate.startswith("jrv_") and "." in candidate:
                prefix, _ = candidate.split(".", 1)
                device_id = prefix[4:]
                record = self._devices.get(device_id)
                if record is None or record.revoked:
                    return None
                ok, _ = verify_pin_hash(candidate, record.token_hash)
                if ok:
                    self._record_last_seen_locked(record)
                    return record
                return None

            # Fallback scan for legacy Phase 1 unprefixed tokens
            for record in self._devices.values():
                if record.revoked:
                    continue
                ok, _ = verify_pin_hash(candidate, record.token_hash)
                if ok:
                    self._record_last_seen_locked(record)
                    return record
        return None

    def update_device_tiers(
        self,
        device_id: str,
        tiers: FrozenSet[PermissionTier],
    ) -> Optional[DeviceRecord]:
        """Explicitly update allowed permission tiers for a paired device.

        HIGH_RISK_SHELL is never permitted for remote paired devices.
        """
        if PermissionTier.HIGH_RISK_SHELL in tiers:
            raise ValueError("HIGH_RISK_SHELL cannot be granted to paired remote devices.")
        with self._lock:
            record = self._devices.get(device_id)
            if record is None or record.revoked:
                return None
            record.tiers = sorted(t.value for t in tiers)
            self._save()
            return record

    def revoke_device(self, device_id: str) -> bool:
        """Revoke a paired device so its token can no longer authenticate."""
        with self._lock:
            record = self._devices.get(device_id)
            if record is None:
                return False
            record.revoked = True
            self._save()
            return True

    def get_device(self, device_id: str) -> Optional[DeviceRecord]:
        with self._lock:
            return self._devices.get(device_id)

    def list_devices(self) -> List[Dict[str, object]]:
        with self._lock:
            return [d.to_public_dict() for d in self._devices.values()]

    @staticmethod
    def resolve_tiers_for_source(
        source: str,
        device: Optional[DeviceRecord] = None,
        override_tiers: Optional[FrozenSet[PermissionTier]] = None,
    ) -> FrozenSet[PermissionTier]:
        """Determine effective permission tiers for a request."""
        if override_tiers is not None:
            return override_tiers
        if device is not None:
            if device.revoked:
                return frozenset()
            return device.allowed_tiers()
        return DEFAULT_SOURCE_TIERS.get(source, frozenset({PermissionTier.READ_ONLY}))

    @staticmethod
    def is_tier_allowed(required: PermissionTier, granted: FrozenSet[PermissionTier]) -> bool:
        return required in granted
