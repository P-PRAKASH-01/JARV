"""Transport-independent centralized command execution service for J.A.R.V.I.S."""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional

from jarvis.brain.rule_brain import RuleBrain
from jarvis.security.device_auth import (
    DeviceAuthManager,
    DeviceRecord,
    PermissionTier,
    classify_command,
)
from jarvis.security.guard import SecurityGuard

MAX_COMMAND_LENGTH = 4096


@dataclass
class CommandRequest:
    """Structured command request accepted by CommandService."""

    text: str
    source: str = "cli"
    device_id: Optional[str] = None
    granted_tiers: Optional[FrozenSet[PermissionTier]] = None
    speak: bool = False
    request_id: str = field(default_factory=lambda: f"req_{uuid.uuid4().hex[:12]}")


@dataclass
class CommandResult:
    """Structured response returned by CommandService."""

    reply: str
    should_exit: bool = False
    allowed: bool = True
    denied_reason: Optional[str] = None
    tier: str = PermissionTier.READ_ONLY.value
    source: str = "cli"
    request_id: str = ""
    duration_ms: float = 0.0
    rate_limited: bool = False
    retry_after: float = 0.0
    status: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "reply": self.reply,
            "should_exit": self.should_exit,
            "allowed": self.allowed,
            "tier": self.tier,
            "source": self.source,
            "request_id": self.request_id,
            "duration_ms": round(self.duration_ms, 2),
            "status": self.status,
        }
        if self.denied_reason:
            payload["denied_reason"] = self.denied_reason
        if self.rate_limited:
            payload["rate_limited"] = True
            payload["retry_after"] = round(self.retry_after, 1)
        return payload


def _mask_sensitive_text(text: str) -> str:
    lower = text.strip().lower()
    if lower.startswith("unlock "):
        return "unlock ****"
    return text


class CommandService:
    """Single source of truth for executing J.A.R.V.I.S. commands across transports."""

    def __init__(
        self,
        brain: Optional[RuleBrain] = None,
        guard: Optional[SecurityGuard] = None,
        device_auth: Optional[DeviceAuthManager] = None,
        max_command_length: int = MAX_COMMAND_LENGTH,
    ) -> None:
        if brain is not None:
            self.brain = brain
            self.guard = brain.guard
        else:
            self.guard = guard or SecurityGuard()
            self.brain = RuleBrain(guard=self.guard)
        self.device_auth = device_auth or DeviceAuthManager()
        self.max_command_length = max_command_length
        self._lock = threading.RLock()

    def execute(
        self,
        request: CommandRequest,
        *,
        device: Optional[DeviceRecord] = None,
    ) -> CommandResult:
        """Authorize, route through RuleBrain, audit, and return a structured result."""
        start = time.perf_counter()
        raw_text = request.text if isinstance(request.text, str) else ""
        cleaned = raw_text.strip()
        source = (request.source or "unknown").strip().lower()
        device_id = device.device_id if device is not None else request.device_id

        if len(raw_text) > self.max_command_length:
            self.guard.log_event(
                "command.denied",
                f"Command exceeded max length ({len(raw_text)} > {self.max_command_length})",
                allowed=False,
                source=source,
                device_id=device_id,
                tier=PermissionTier.READ_ONLY.value,
                request_id=request.request_id,
            )
            return CommandResult(
                reply=f"Command too long (max {self.max_command_length} characters).",
                allowed=False,
                denied_reason="command_too_long",
                tier=PermissionTier.READ_ONLY.value,
                source=source,
                request_id=request.request_id,
                duration_ms=(time.perf_counter() - start) * 1000.0,
                status=self.status_snapshot(),
            )

        with self._lock:
            tier, detail = classify_command(cleaned, dictation_mode=self.brain.dictation_mode)
            granted = self.device_auth.resolve_tiers_for_source(
                source,
                device=device,
                override_tiers=request.granted_tiers,
            )

            if not self.device_auth.is_tier_allowed(tier, granted):
                reason = "insufficient_permission"
                detail_msg = detail or tier.value
                self.guard.log_event(
                    "command.denied",
                    f"Blocked '{_mask_sensitive_text(cleaned)}' ({detail_msg}) for source '{source}'",
                    allowed=False,
                    source=source,
                    device_id=device_id,
                    tier=tier.value,
                    request_id=request.request_id,
                )
                return CommandResult(
                    reply=(
                        f"Permission denied: '{tier.value}' actions ({detail_msg}) "
                        f"are not permitted from source '{source}'."
                    ),
                    allowed=False,
                    denied_reason=reason,
                    tier=tier.value,
                    source=source,
                    request_id=request.request_id,
                    duration_ms=(time.perf_counter() - start) * 1000.0,
                    status=self.status_snapshot(),
                )

            lower = cleaned.lower()
            is_unlock = lower == "unlock" or lower.startswith("unlock ")

            if is_unlock and self.guard.has_pin():
                wait = self.guard.rate_limiter.retry_after()
                if wait > 0:
                    self.guard.last_unlock_retry_after = wait
                    self.guard.log_event(
                        "command.rate_limited",
                        f"Unlock blocked by rate limit ({wait:.1f}s remaining)",
                        allowed=False,
                        source=source,
                        device_id=device_id,
                        tier=tier.value,
                        request_id=request.request_id,
                    )
                    return CommandResult(
                        reply=f"Too many failed unlock attempts. Try again in {wait:.0f}s.",
                        allowed=False,
                        denied_reason="rate_limited",
                        tier=tier.value,
                        source=source,
                        request_id=request.request_id,
                        duration_ms=(time.perf_counter() - start) * 1000.0,
                        rate_limited=True,
                        retry_after=wait,
                        status=self.status_snapshot(),
                    )

            brain_response = self.brain.process(cleaned)
            duration_ms = (time.perf_counter() - start) * 1000.0

            rate_limited = False
            retry_after = 0.0
            allowed = True
            denied_reason: Optional[str] = None
            reply = brain_response.reply

            if is_unlock and self.guard.locked and self.guard.last_unlock_retry_after > 0:
                rate_limited = True
                retry_after = self.guard.last_unlock_retry_after
                allowed = False
                denied_reason = "rate_limited"
                reply = (
                    f"Invalid PIN. Too many failed attempts; try again in {retry_after:.0f}s."
                )
            elif reply.startswith("Jarvis is locked.") or reply.startswith("Security block:"):
                allowed = False
                denied_reason = "locked_or_blocked"

            masked = _mask_sensitive_text(cleaned)
            summary = masked if len(masked) <= 120 else masked[:117] + "..."
            self.guard.log_event(
                "command.executed",
                f"Executed '{summary}' -> {'ok' if allowed else 'denied'}",
                allowed=allowed,
                source=source,
                device_id=device_id,
                tier=tier.value,
                request_id=request.request_id,
            )

            return CommandResult(
                reply=reply,
                should_exit=brain_response.should_exit,
                allowed=allowed,
                denied_reason=denied_reason,
                tier=tier.value,
                source=source,
                request_id=request.request_id,
                duration_ms=duration_ms,
                rate_limited=rate_limited,
                retry_after=retry_after,
                status=self.status_snapshot(),
            )

    def status_snapshot(self, audit_limit: int = 25) -> Dict[str, Any]:
        """Return a thread-safe snapshot of current agent and security state."""
        with self._lock:
            return {
                "locked": self.guard.locked,
                "dictation_mode": self.brain.dictation_mode,
                "pending_confirmation": self.brain._pending_organize_target is not None,
                "audit": self.recent_audit(limit=audit_limit),
            }

    def recent_audit(self, limit: int = 25) -> List[Dict[str, Any]]:
        log_path: Path = self.guard.audit_log
        if not log_path.exists():
            return []
        try:
            lines = log_path.read_text(encoding="utf-8").splitlines()[-limit:]
            entries = [json.loads(line) for line in lines if line.strip()]
            return list(reversed(entries))
        except Exception:
            return []
