"""Security guardrails, path validation, audit logging, and lock state for Jarvis."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Set

from jarvis.security.device_auth import (
    UnlockRateLimiter,
    hash_pin_scrypt,
    verify_pin_hash,
)

DEFAULT_AUDIT_LOG = Path.home() / ".jarvis" / "audit.log"

PROTECTED_DIR_NAMES: Set[str] = {
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".jarvis",
}


class SecurityError(PermissionError):
    """Raised when an action violates Jarvis security policy."""


class SecurityGuard:
    """Enforces path restrictions, confirmation/lock state, and audit logging."""

    def __init__(
        self,
        audit_log: Optional[Path] = None,
        pin: Optional[str] = None,
        project_root: Optional[Path] = None,
        pin_hash: Optional[str] = None,
        rate_limiter: Optional[UnlockRateLimiter] = None,
    ) -> None:
        self.audit_log = audit_log or DEFAULT_AUDIT_LOG
        self.project_root = (project_root or Path(__file__).resolve().parents[2]).resolve()
        if pin:
            self._pin_hash: Optional[str] = self._hash_pin(pin)
        elif pin_hash:
            self._pin_hash = pin_hash.strip()
        else:
            self._pin_hash = None
        self.locked = bool(self._pin_hash)
        self.rate_limiter = rate_limiter or UnlockRateLimiter()
        self.last_unlock_retry_after: float = 0.0

    @staticmethod
    def _hash_pin(pin: str) -> str:
        return hash_pin_scrypt(pin)

    def has_pin(self) -> bool:
        return self._pin_hash is not None

    def set_pin(self, pin: str) -> None:
        """Set or update the lock PIN/passphrase."""
        cleaned = pin.strip()
        if len(cleaned) < 4:
            raise ValueError("PIN must be at least 4 characters.")
        self._pin_hash = self._hash_pin(cleaned)
        self.rate_limiter.record_success()
        self.last_unlock_retry_after = 0.0

    def lock(self) -> None:
        """Lock sensitive Jarvis actions until unlocked."""
        self.locked = True
        self.log_event("security.lock", "Jarvis locked", allowed=True)

    def unlock(self, candidate_pin: str) -> bool:
        """Attempt to unlock Jarvis using the configured PIN with rate limiting."""
        if self._pin_hash is None:
            self.locked = False
            self.last_unlock_retry_after = 0.0
            self.log_event("security.unlock", "Unlocked (no PIN configured)", allowed=True)
            return True

        wait = self.rate_limiter.retry_after()
        if wait > 0:
            self.last_unlock_retry_after = wait
            self.log_event(
                "security.unlock_rate_limited",
                f"Unlock temporarily blocked ({wait:.1f}s remaining)",
                allowed=False,
            )
            return False

        cleaned = candidate_pin.strip()
        ok, needs_rehash = verify_pin_hash(cleaned, self._pin_hash)
        if ok:
            if needs_rehash:
                self._pin_hash = self._hash_pin(cleaned)
                self.log_event(
                    "security.pin_migrated",
                    "Upgraded legacy SHA-256 PIN hash to salted scrypt",
                    allowed=True,
                )
            self.locked = False
            self.last_unlock_retry_after = 0.0
            self.rate_limiter.record_success()
        else:
            cooldown = self.rate_limiter.record_failure()
            self.last_unlock_retry_after = cooldown
        self.log_event("security.unlock", "Unlock attempt", allowed=ok)
        return ok

    def validate_organize_target(self, target: Path) -> Path:
        """Ensure target is a safe user directory and not a protected system/root path."""
        resolved = target.expanduser().resolve()

        # Block filesystem roots like C:\ or /
        if resolved.parent == resolved:
            self.log_event("path.check", f"Blocked root directory: {resolved}", allowed=False)
            raise SecurityError(f"Refusing to organize root directory: {resolved}")

        # Block user home root itself (C:\Users\<name>) to avoid breaking dotfiles/AppData
        if resolved == Path.home().resolve():
            self.log_event("path.check", f"Blocked home root: {resolved}", allowed=False)
            raise SecurityError(
                f"Refusing to organize your entire home folder ({resolved}). "
                "Specify a subfolder like Downloads or Desktop."
            )

        # Block Jarvis's own project directory
        if resolved == self.project_root or self.project_root in resolved.parents:
            self.log_event("path.check", f"Blocked project directory: {resolved}", allowed=False)
            raise SecurityError(f"Refusing to organize Jarvis project directory: {resolved}")

        # Block protected system or credential directories
        lowered_parts = {part.lower() for part in resolved.parts}
        matched = lowered_parts & PROTECTED_DIR_NAMES
        if matched:
            self.log_event(
                "path.check",
                f"Blocked protected directory {resolved} ({sorted(matched)})",
                allowed=False,
            )
            raise SecurityError(
                f"Refusing to organize protected directory '{resolved}'."
            )

        self.log_event("path.check", f"Validated target: {resolved}", allowed=True)
        return resolved

    def log_event(
        self,
        action: str,
        detail: str,
        allowed: bool = True,
        *,
        source: Optional[str] = None,
        device_id: Optional[str] = None,
        tier: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> None:
        """Append a structured JSON-lines security audit record."""
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "allowed": allowed,
                "detail": detail,
            }
            if source:
                entry["source"] = source
            if device_id:
                entry["device_id"] = device_id
            if tier:
                entry["tier"] = tier
            if request_id:
                entry["request_id"] = request_id
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError as exc:
            print(f"[Audit warning] Failed to write audit log: {exc}", file=sys.stderr)
