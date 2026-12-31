"""Local HTTP server for the J.A.R.V.I.S. Tactical HUD frontend."""

from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from jarvis.agent.service import CommandRequest, CommandService
from jarvis.brain.rule_brain import RuleBrain
from jarvis.connection.pairing import PairingError, PairingManager
from jarvis.security.device_auth import DeviceAuthManager, PermissionTier
from jarvis.security.guard import SecurityGuard
from jarvis.voice.listener import Listener
from jarvis.voice.speaker import Speaker

UI_DIR = Path(__file__).resolve().parent / "jarvis" / "ui"
MAX_BODY_BYTES = 65536
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

STATIC_ROUTES: Dict[str, Tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json; charset=utf-8"),
    "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
    "/icon.svg": ("icon.svg", "image/svg+xml; charset=utf-8"),
    "/icon-192.png": ("icon-192.png", "image/png"),
    "/icon-512.png": ("icon-512.png", "image/png"),
    "/pairing": ("pairing/index.html", "text/html; charset=utf-8"),
    "/pairing/": ("pairing/index.html", "text/html; charset=utf-8"),
    "/pairing/index.html": ("pairing/index.html", "text/html; charset=utf-8"),
    "/pairing/pairing.css": ("pairing/pairing.css", "text/css; charset=utf-8"),
    "/pairing/pairing.js": ("pairing/pairing.js", "application/javascript; charset=utf-8"),
}


class _BadRequestError(ValueError):
    """Raised on malformed HTTP request headers or JSON payloads."""


class _PayloadTooLargeError(ValueError):
    """Raised when request body exceeds MAX_BODY_BYTES."""


class JarvisHub:
    """Thread-safe adapter connecting the local HUD HTTP server to CommandService."""

    def __init__(
        self,
        brain: Optional[RuleBrain] = None,
        listener: Optional[Listener] = None,
        speaker: Optional[Speaker] = None,
        service: Optional[CommandService] = None,
        device_auth: Optional[DeviceAuthManager] = None,
        pairing_manager: Optional[PairingManager] = None,
        lan_server: Any = None,
    ) -> None:
        if service is not None:
            self.service = service
            self.brain = service.brain
        else:
            self.brain = brain or RuleBrain()
            self.service = CommandService(brain=self.brain, device_auth=device_auth)
        self.pairing = pairing_manager or PairingManager(device_auth=self.service.device_auth)
        self.lan_server = lan_server
        self.listener = listener or Listener(voice_mode=True)
        self.speaker = speaker or Speaker(enabled=True)
        self._mic_lock = threading.Lock()
        self._tts_lock = threading.Lock()

    def _speak_async(self, text: str) -> None:
        def _runner() -> None:
            with self._tts_lock:
                self.speaker.speak(text)

        threading.Thread(target=_runner, daemon=True).start()

    def status_payload(self) -> Dict[str, Any]:
        snap = self.service.status_snapshot(audit_limit=25)
        snap["voice_available"] = self.listener.voice_mode
        return snap

    def run_command(self, text: str, speak: bool = False) -> Tuple[HTTPStatus, Dict[str, Any]]:
        result = self.service.execute(
            CommandRequest(text=text, source="local_hud", speak=speak)
        )
        if speak and result.reply:
            self._speak_async(result.reply)
        payload = result.to_dict()
        payload["status"] = self.status_payload()
        http_status = HTTPStatus.OK
        if result.rate_limited:
            http_status = HTTPStatus.TOO_MANY_REQUESTS
        elif result.denied_reason == "insufficient_permission":
            http_status = HTTPStatus.FORBIDDEN
        elif result.denied_reason == "command_too_long":
            http_status = HTTPStatus.BAD_REQUEST
        return http_status, payload

    def listen_once(self, speak: bool = False) -> Tuple[HTTPStatus, Dict[str, Any]]:
        if not self.listener.voice_mode:
            return HTTPStatus.OK, {
                "heard": "",
                "reply": "Microphone voice input is not available on this device.",
                "status": self.status_payload(),
            }
        # Hold only the dedicated mic lock during audio capture so /api/status and /api/command stay responsive.
        with self._mic_lock:
            heard = self.listener.listen(require_wake_word=False) or ""
        if not heard:
            return HTTPStatus.OK, {
                "heard": "",
                "reply": "Didn't catch that. Please try speaking again.",
                "status": self.status_payload(),
            }
        result = self.service.execute(
            CommandRequest(text=heard, source="local_hud", speak=speak)
        )
        if speak and result.reply:
            self._speak_async(result.reply)
        payload = result.to_dict()
        payload["heard"] = heard
        payload["status"] = self.status_payload()
        http_status = HTTPStatus.OK
        if result.rate_limited:
            http_status = HTTPStatus.TOO_MANY_REQUESTS
        elif result.denied_reason == "insufficient_permission":
            http_status = HTTPStatus.FORBIDDEN
        return http_status, payload

    def _read_recent_audit(self, limit: int = 25) -> List[Dict[str, Any]]:
        return self.service.recent_audit(limit=limit)


def _extract_hostname(host_value: str) -> Optional[str]:
    if not host_value:
        return None
    parsed = urlsplit(f"http://{host_value.strip()}")
    return parsed.hostname.lower() if parsed.hostname else None


def _is_loopback_origin(origin: str) -> bool:
    parsed = urlsplit(origin.strip())
    if parsed.scheme not in {"http", "https"}:
        return False
    return bool(parsed.hostname and parsed.hostname.lower() in LOOPBACK_HOSTS)


def make_handler(hub: JarvisHub) -> type[BaseHTTPRequestHandler]:
    class HudHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _check_local_api_access(self) -> bool:
            host_header = self.headers.get("Host", "")
            hostname = _extract_hostname(host_header) if host_header else "127.0.0.1"
            if hostname not in LOOPBACK_HOSTS:
                self._send_json(
                    {"error": "Forbidden host header."},
                    status=HTTPStatus.FORBIDDEN,
                )
                return False

            origin = self.headers.get("Origin")
            if origin is not None and not _is_loopback_origin(origin):
                self._send_json(
                    {"error": "Cross-origin requests are not allowed."},
                    status=HTTPStatus.FORBIDDEN,
                )
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            static_entry = STATIC_ROUTES.get(path)
            if static_entry is not None:
                filename, content_type = static_entry
                self._serve_file(UI_DIR / filename, content_type)
                return

            if path == "/api/status":
                if not self._check_local_api_access():
                    return
                self._send_json(hub.status_payload())
                return

            if path == "/api/pair/status":
                if not self._check_local_api_access():
                    return
                self._send_json(hub.pairing.get_status())
                return

            if path == "/api/devices":
                if not self._check_local_api_access():
                    return
                connected = (
                    hub.lan_server.connected_device_ids()
                    if hub.lan_server is not None
                    else []
                )
                devices = hub.service.device_auth.list_devices()
                for d in devices:
                    d["connected"] = d["device_id"] in connected
                self._send_json({"devices": devices})
                return

            self._send_json({"error": "Not Found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            allowed_post = {
                "/api/command",
                "/api/listen",
                "/api/pair/start",
                "/api/pair/approve",
                "/api/pair/reject",
                "/api/pair/cancel",
                "/api/devices/revoke",
                "/api/devices/tiers",
            }
            if path not in allowed_post:
                self._send_json({"error": "Not Found"}, status=HTTPStatus.NOT_FOUND)
                return

            if not self._check_local_api_access():
                return

            try:
                body = self._read_json_body()
            except _PayloadTooLargeError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            except _BadRequestError as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/pair/start":
                if hub.lan_server is None or not hub.lan_server.is_running:
                    self._send_json(
                        {"error": "LAN companion server is not running. Start with --lan."},
                        status=HTTPStatus.SERVICE_UNAVAILABLE,
                    )
                    return
                data = hub.pairing.start_session(
                    host=hub.lan_server.lan_ip,
                    port=hub.lan_server.https_port,
                    ws_port=hub.lan_server.ws_port,
                    cert_fingerprint=hub.lan_server.cert_fingerprint,
                )
                self._send_json(data, status=HTTPStatus.OK)
                return

            if path == "/api/pair/approve":
                sid = str(body.get("session_id", ""))
                try:
                    record = hub.pairing.approve_session(sid)
                except PairingError as exc:
                    self._send_json({"error": exc.message}, status=HTTPStatus(exc.status_code))
                    return
                hub.service.guard.log_event(
                    "pairing.approved",
                    f"Approved device '{record.label}' ({record.device_id}) with READ_ONLY tier",
                    allowed=True,
                    source="local_hud",
                    device_id=record.device_id,
                )
                self._send_json({"ok": True, "device": record.to_public_dict()})
                return

            if path == "/api/pair/reject":
                sid = str(body.get("session_id", ""))
                try:
                    hub.pairing.reject_session(sid)
                except PairingError as exc:
                    self._send_json({"error": exc.message}, status=HTTPStatus(exc.status_code))
                    return
                self._send_json({"ok": True})
                return

            if path == "/api/pair/cancel":
                hub.pairing.cancel_active_session()
                self._send_json({"ok": True})
                return

            if path == "/api/devices/revoke":
                device_id = str(body.get("device_id", "")).strip()
                if not device_id or not hub.service.device_auth.revoke_device(device_id):
                    self._send_json({"error": "Device not found."}, status=HTTPStatus.NOT_FOUND)
                    return
                if hub.lan_server is not None:
                    hub.lan_server.disconnect_device(device_id, reason="Revoked by desktop")
                hub.service.guard.log_event(
                    "device.revoked",
                    f"Revoked device {device_id}",
                    allowed=True,
                    source="local_hud",
                    device_id=device_id,
                )
                self._send_json({"ok": True, "device_id": device_id})
                return

            if path == "/api/devices/tiers":
                device_id = str(body.get("device_id", "")).strip()
                raw_tiers = body.get("tiers")
                if not device_id or not isinstance(raw_tiers, list):
                    self._send_json(
                        {"error": "Fields 'device_id' and 'tiers' (list) are required."},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                try:
                    tiers = frozenset(PermissionTier(str(t)) for t in raw_tiers)
                    record = hub.service.device_auth.update_device_tiers(device_id, tiers)
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                if record is None:
                    self._send_json({"error": "Active device not found."}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"ok": True, "device": record.to_public_dict()})
                return

            if path == "/api/command":
                text = body.get("text", "")
                speak = body.get("speak", False)
                if not isinstance(text, str):
                    self._send_json(
                        {"error": "Field 'text' must be a string."},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                if not isinstance(speak, bool):
                    self._send_json(
                        {"error": "Field 'speak' must be a boolean."},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                try:
                    status_code, payload = hub.run_command(text, speak=speak)
                except Exception:
                    self._send_json(
                        {"error": "Internal command execution error."},
                        status=HTTPStatus.INTERNAL_SERVER_ERROR,
                    )
                    return
                self._send_json(payload, status=status_code)
                return

            speak = body.get("speak", False)
            if not isinstance(speak, bool):
                self._send_json(
                    {"error": "Field 'speak' must be a boolean."},
                    status=HTTPStatus.BAD_REQUEST,
                )
                return
            try:
                status_code, payload = hub.listen_once(speak=speak)
            except Exception:
                self._send_json(
                    {"error": "Internal voice capture error."},
                    status=HTTPStatus.INTERNAL_SERVER_ERROR,
                )
                return
            self._send_json(payload, status=status_code)

        def _read_json_body(self) -> Dict[str, Any]:
            raw_len = self.headers.get("Content-Length")
            if raw_len is None or raw_len.strip() == "":
                return {}
            try:
                length = int(raw_len.strip())
            except ValueError as exc:
                raise _BadRequestError("Invalid Content-Length header.") from exc
            if length < 0:
                raise _BadRequestError("Invalid negative Content-Length header.")
            if length > MAX_BODY_BYTES:
                raise _PayloadTooLargeError(
                    f"Request body exceeds maximum size of {MAX_BODY_BYTES} bytes."
                )
            if length == 0:
                return {}

            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise _BadRequestError("Request body must be valid JSON.") from exc
            if not isinstance(data, dict):
                raise _BadRequestError("JSON payload must be an object.")
            return data

        def _serve_file(self, path: Path, content_type: str) -> None:
            if not path.exists():
                self._send_json({"error": "File Not Found"}, status=HTTPStatus.NOT_FOUND)
                return
            data = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _send_json(
            self,
            payload: Dict[str, Any],
            status: HTTPStatus = HTTPStatus.OK,
        ) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

    return HudHandler


def serve_ui(
    host: str = "127.0.0.1",
    port: int = 8765,
    pin: Optional[str] = None,
    auto_open: bool = True,
    enable_lan: bool = False,
    lan_port: int = 8766,
    ws_port: int = 8767,
) -> None:
    guard = SecurityGuard(pin=pin)
    device_auth = DeviceAuthManager()
    brain = RuleBrain(guard=guard)
    service = CommandService(brain=brain, device_auth=device_auth)
    pairing_manager = PairingManager(device_auth=device_auth)
    hub = JarvisHub(service=service, pairing_manager=pairing_manager)
    lan_server = None
    if enable_lan:
        from jarvis.connection.lan_server import LanCompanionServer

        lan_server = LanCompanionServer(
            service=service,
            pairing_manager=pairing_manager,
            https_port=lan_port,
            ws_port=ws_port,
            transcriber=lambda pcm, sr: hub.listener.transcribe_pcm_bytes(pcm, sample_rate=sr),
            on_speak=hub._speak_async,
        )
        lan_server.start()
        hub.lan_server = lan_server
        print(
            f"J.A.R.V.I.S. LAN Companion TLS active at "
            f"https://{lan_server.lan_ip}:{lan_server.https_port} (WSS :{lan_server.ws_port})"
        )
        print(f"TLS SHA-256 Fingerprint: {lan_server.cert_fingerprint}")

    server = ThreadingHTTPServer((host, port), make_handler(hub))
    url = f"http://{host}:{port}"
    print(f"J.A.R.V.I.S. HUD running at {url} (Ctrl+C to stop)")
    if enable_lan:
        print(f"J.A.R.V.I.S. Pairing & Devices console: {url}/pairing")
    if auto_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down J.A.R.V.I.S. HUD.")
    finally:
        pairing_manager.cleanup_all()
        if lan_server is not None:
            lan_server.stop()
        server.server_close()


if __name__ == "__main__":
    serve_ui()
