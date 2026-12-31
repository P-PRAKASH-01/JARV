"""Ephemeral, single-use, desktop-approved QR pairing manager for J.A.R.V.I.S."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Optional, Tuple

from jarvis.connection.qr import generate_qr_svg
from jarvis.security.device_auth import DeviceAuthManager, DeviceRecord, PermissionTier

DEFAULT_PAIRING_TTL_SECONDS = 90.0
MAX_CLAIM_FAILURES_PER_IP = 5
CLAIM_LOCKOUT_SECONDS = 60.0


class PairingState(str, Enum):
    PENDING_SCAN = "pending_scan"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class PairingError(Exception):
    """Raised with an HTTP status code when a pairing operation is rejected."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _derive_verify_code(session_id: str, secret: str, cert_fingerprint: str) -> str:
    """Derive a 6-digit visual verification code from session_id, secret, and TLS fingerprint."""
    digest = hashlib.sha256(f"{session_id}|{secret}|{cert_fingerprint}".encode("utf-8")).digest()
    value = int.from_bytes(digest[:4], "big") % 1_000_000
    return f"{value:06d}"


@dataclass
class PairingSession:
    session_id: str
    secret_hash: str
    verify_code: str
    host: str
    port: int
    ws_port: int
    cert_fingerprint: str
    created_at: float
    expires_at: float
    state: PairingState = PairingState.PENDING_SCAN
    claimed_label: Optional[str] = None
    claimed_ip: Optional[str] = None
    issued_device_id: Optional[str] = None
    _pending_token: Optional[str] = None
    token_delivered: bool = False

    def public_dict(self, now: float) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "state": self.state.value,
            "verify_code": self.verify_code,
            "device_label": self.claimed_label,
            "expires_in": max(0, int(round(self.expires_at - now))),
            "device_id": self.issued_device_id,
        }


class _IpAttemptTracker:
    """Simple per-IP failure counter for rate-limiting pairing claim brute force."""

    def __init__(
        self,
        max_failures: int = MAX_CLAIM_FAILURES_PER_IP,
        lockout_seconds: float = CLAIM_LOCKOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self._clock = clock
        self._failures: Dict[str, int] = {}
        self._blocked_until: Dict[str, float] = {}

    def is_blocked(self, ip: str) -> float:
        now = self._clock()
        until = self._blocked_until.get(ip, 0.0)
        if now < until:
            return until - now
        if until > 0.0:
            self._blocked_until.pop(ip, None)
            self._failures.pop(ip, None)
        return 0.0

    def record_failure(self, ip: str) -> float:
        count = self._failures.get(ip, 0) + 1
        self._failures[ip] = count
        if count >= self.max_failures:
            self._blocked_until[ip] = self._clock() + self.lockout_seconds
            return self.lockout_seconds
        return 0.0

    def record_success(self, ip: str) -> None:
        self._failures.pop(ip, None)
        self._blocked_until.pop(ip, None)


class PairingManager:
    """Coordinates ephemeral QR pairing sessions with mandatory desktop approval."""

    def __init__(
        self,
        device_auth: DeviceAuthManager,
        *,
        desktop_name: str = "J.A.R.V.I.S. Desktop",
        ttl_seconds: float = DEFAULT_PAIRING_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.device_auth = device_auth
        self.desktop_name = desktop_name
        self.ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._session: Optional[PairingSession] = None
        self._claim_tracker = _IpAttemptTracker(clock=clock)
        self._auth_tracker = _IpAttemptTracker(clock=clock)

    def _expire_if_needed(self, now: float) -> None:
        if (
            self._session is not None
            and self._session.state in {PairingState.PENDING_SCAN, PairingState.AWAITING_APPROVAL}
            and now >= self._session.expires_at
        ):
            self._session.state = PairingState.EXPIRED
            self._session._pending_token = None

    def start_session(
        self,
        *,
        host: str,
        port: int,
        ws_port: int,
        cert_fingerprint: str,
    ) -> Dict[str, Any]:
        """Create a new ephemeral pairing session and replace any previous one."""
        now = self._clock()
        session_id = f"pair_{secrets.token_urlsafe(12)}"
        secret = secrets.token_urlsafe(32)
        verify_code = _derive_verify_code(session_id, secret, cert_fingerprint)

        session = PairingSession(
            session_id=session_id,
            secret_hash=_hash_secret(secret),
            verify_code=verify_code,
            host=host,
            port=port,
            ws_port=ws_port,
            cert_fingerprint=cert_fingerprint,
            created_at=now,
            expires_at=now + self.ttl_seconds,
        )
        qr_payload = {
            "v": 1,
            "host": host,
            "port": port,
            "ws_port": ws_port,
            "sid": session_id,
            "sec": secret,
            "fp": cert_fingerprint,
        }
        qr_svg = generate_qr_svg(qr_payload)

        with self._lock:
            if self._session is not None:
                self._session._pending_token = None
            self._session = session

        # Return QR SVG and ephemeral verify code for the loopback-only desktop HUD.
        # Permanent device tokens NEVER exist yet and NEVER appear in the QR payload.
        return {
            "session_id": session_id,
            "verify_code": verify_code,
            "expires_in": int(self.ttl_seconds),
            "host": host,
            "port": port,
            "ws_port": ws_port,
            "cert_fingerprint": cert_fingerprint,
            "qr_svg": qr_svg,
        }

    def get_status(self) -> Dict[str, Any]:
        """Return safe, non-secret status of the active pairing session for the desktop HUD."""
        with self._lock:
            now = self._clock()
            self._expire_if_needed(now)
            if self._session is None:
                return {"active": False, "state": "idle"}
            data = self._session.public_dict(now)
            data["active"] = self._session.state in {
                PairingState.PENDING_SCAN,
                PairingState.AWAITING_APPROVAL,
            }
            return data

    def claim_session(
        self,
        *,
        session_id: str,
        secret: str,
        device_label: str,
        client_ip: str,
    ) -> Dict[str, Any]:
        """Claim a pending pairing session from the Android companion (single-use)."""
        with self._lock:
            wait = self._claim_tracker.is_blocked(client_ip)
            if wait > 0:
                raise PairingError(429, f"Too many pairing attempts. Retry in {wait:.0f}s.")

            now = self._clock()
            self._expire_if_needed(now)
            session = self._session

            if session is None or not hmac.compare_digest(session.session_id, session_id):
                self._claim_tracker.record_failure(client_ip)
                raise PairingError(403, "Invalid pairing session.")

            if session.state == PairingState.EXPIRED:
                raise PairingError(410, "Pairing session has expired.")

            if session.state == PairingState.CANCELLED or session.state == PairingState.REJECTED:
                raise PairingError(410, "Pairing session is no longer active.")

            if session.state != PairingState.PENDING_SCAN:
                self._claim_tracker.record_failure(client_ip)
                raise PairingError(409, "Pairing session has already been claimed.")

            if not hmac.compare_digest(session.secret_hash, _hash_secret(secret)):
                self._claim_tracker.record_failure(client_ip)
                raise PairingError(403, "Invalid pairing credentials.")

            clean_label = (device_label or "Android Companion").strip()[:64]
            session.state = PairingState.AWAITING_APPROVAL
            session.claimed_label = clean_label
            session.claimed_ip = client_ip
            self._claim_tracker.record_success(client_ip)

            return {
                "status": PairingState.AWAITING_APPROVAL.value,
                "verify_code": session.verify_code,
                "desktop_name": self.desktop_name,
                "expires_in": max(0, int(round(session.expires_at - now))),
            }

    def poll_claim_status(
        self,
        *,
        session_id: str,
        secret: str,
        client_ip: str,
    ) -> Dict[str, Any]:
        """Allow the claiming phone to poll approval status and receive its token ONCE."""
        with self._lock:
            wait = self._auth_tracker.is_blocked(client_ip)
            if wait > 0:
                raise PairingError(429, f"Too many requests. Retry in {wait:.0f}s.")

            now = self._clock()
            self._expire_if_needed(now)
            session = self._session

            if session is None or not hmac.compare_digest(session.session_id, session_id):
                self._auth_tracker.record_failure(client_ip)
                raise PairingError(403, "Invalid pairing session.")

            if not hmac.compare_digest(session.secret_hash, _hash_secret(secret)):
                self._auth_tracker.record_failure(client_ip)
                raise PairingError(403, "Invalid pairing credentials.")

            if session.state == PairingState.EXPIRED:
                raise PairingError(410, "Pairing session expired.")

            if session.state in {PairingState.REJECTED, PairingState.CANCELLED}:
                return {"status": session.state.value}

            if session.state == PairingState.AWAITING_APPROVAL:
                return {
                    "status": PairingState.AWAITING_APPROVAL.value,
                    "verify_code": session.verify_code,
                    "expires_in": max(0, int(round(session.expires_at - now))),
                }

            if session.state == PairingState.APPROVED:
                if session.token_delivered or session._pending_token is None:
                    raise PairingError(409, "Pairing token was already delivered.")
                token = session._pending_token
                device_id = session.issued_device_id
                ws_port = session.ws_port
                # Destroy ephemeral secret and pending token immediately after single delivery.
                session._pending_token = None
                session.token_delivered = True
                self._session = None
                return {
                    "status": PairingState.APPROVED.value,
                    "device_id": device_id,
                    "token": token,
                    "tiers": [PermissionTier.READ_ONLY.value],
                    "desktop_name": self.desktop_name,
                    "ws_port": ws_port,
                }

            return {"status": session.state.value}

    def approve_session(self, session_id: str) -> DeviceRecord:
        """Approve a claimed session from the desktop HUD (grants READ_ONLY by default)."""
        with self._lock:
            now = self._clock()
            self._expire_if_needed(now)
            session = self._session
            if session is None or session.session_id != session_id:
                raise PairingError(404, "No matching pairing session.")
            if session.state == PairingState.EXPIRED:
                raise PairingError(410, "Pairing session has expired.")
            if session.state != PairingState.AWAITING_APPROVAL:
                raise PairingError(409, "Pairing session is not awaiting approval.")

            label = session.claimed_label or "Android Companion"
            record, token = self.device_auth.register_device(
                label=label,
                tiers=frozenset({PermissionTier.READ_ONLY}),
            )
            session.state = PairingState.APPROVED
            session.issued_device_id = record.device_id
            session._pending_token = token
            return record

    def reject_session(self, session_id: str) -> None:
        with self._lock:
            if self._session is None or self._session.session_id != session_id:
                raise PairingError(404, "No matching pairing session.")
            self._session.state = PairingState.REJECTED
            self._session._pending_token = None

    def cancel_active_session(self) -> None:
        """Cancel and wipe any active pairing session (also called on shutdown)."""
        with self._lock:
            if self._session is not None:
                self._session.state = PairingState.CANCELLED
                self._session._pending_token = None
                self._session = None

    def check_auth_rate_limit(self, client_ip: str) -> float:
        with self._lock:
            return self._auth_tracker.is_blocked(client_ip)

    def record_auth_failure(self, client_ip: str) -> float:
        with self._lock:
            return self._auth_tracker.record_failure(client_ip)

    def record_auth_success(self, client_ip: str) -> None:
        with self._lock:
            self._auth_tracker.record_success(client_ip)

    def cleanup_all(self) -> None:
        self.cancel_active_session()
