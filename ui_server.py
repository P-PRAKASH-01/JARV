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
from jarvis.security.device_auth import DeviceAuthManager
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
    ) -> None:
        if service is not None:
            self.service = service
            self.brain = service.brain
        else:
            self.brain = brain or RuleBrain()
            self.service = CommandService(brain=self.brain, device_auth=device_auth)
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

            self._send_json({"error": "Not Found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path not in {"/api/command", "/api/listen"}:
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
) -> None:
    guard = SecurityGuard(pin=pin)
    device_auth = DeviceAuthManager()
    brain = RuleBrain(guard=guard)
    service = CommandService(brain=brain, device_auth=device_auth)
    hub = JarvisHub(service=service)
    server = ThreadingHTTPServer((host, port), make_handler(hub))
    url = f"http://{host}:{port}"
    print(f"J.A.R.V.I.S. HUD running at {url} (Ctrl+C to stop)")
    if auto_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down J.A.R.V.I.S. HUD.")
    finally:
        server.server_close()


if __name__ == "__main__":
    serve_ui()
