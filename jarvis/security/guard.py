"""Security guardrails, path validation, audit logging, and lock state for Jarvis."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Set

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
    ) -> None:
        self.audit_log = audit_log or DEFAULT_AUDIT_LOG
        self.project_root = (project_root or Path(__file__).resolve().parents[2]).resolve()
        self._pin_hash = self._hash_pin(pin) if pin else None
        self.locked = bool(self._pin_hash)

    @staticmethod
    def _hash_pin(pin: str) -> str:
        return hashlib.sha256(pin.encode("utf-8")).hexdigest()

    def set_pin(self, pin: str) -> None:
        """Set or update the lock PIN/passphrase."""
        if len(pin.strip()) < 4:
            raise ValueError("PIN must be at least 4 characters.")
        self._pin_hash = self._hash_pin(pin.strip())

    def lock(self) -> None:
        """Lock sensitive Jarvis actions until unlocked."""
        self.locked = True
        self.log_event("security.lock", "Jarvis locked", allowed=True)

    def unlock(self, candidate_pin: str) -> bool:
        """Attempt to unlock Jarvis using the configured PIN."""
        if self._pin_hash is None:
            self.locked = False
            self.log_event("security.unlock", "Unlocked (no PIN configured)", allowed=True)
            return True

        ok = hmac.compare_digest(self._hash_pin(candidate_pin.strip()), self._pin_hash)
        if ok:
            self.locked = False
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

    def log_event(self, action: str, detail: str, allowed: bool = True) -> None:
        """Append a structured JSON-lines security audit record."""
        try:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "allowed": allowed,
                "detail": detail,
            }
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass
