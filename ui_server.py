"""Local HTTP server for the J.A.R.V.I.S. Tactical HUD frontend."""

from __future__ import annotations

import json
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

from jarvis.brain.rule_brain import RuleBrain
from jarvis.security.guard import SecurityGuard
from jarvis.voice.listener import Listener
from jarvis.voice.speaker import Speaker

UI_DIR = Path(__file__).resolve().parent / "jarvis" / "ui"


class JarvisHub:
    """Thread-safe state container shared by the UI HTTP handlers."""

    def __init__(
        self,
        brain: Optional[RuleBrain] = None,
        listener: Optional[Listener] = None,
        speaker: Optional[Speaker] = None,
    ) -> None:
        self.brain = brain or RuleBrain()
        self.listener = listener or Listener(voice_mode=True)
        self.speaker = speaker or Speaker(enabled=True)
        self._lock = threading.Lock()

    def status_payload(self) -> Dict[str, Any]:
        return {
            "locked": self.brain.guard.locked,
            "dictation_mode": self.brain.dictation_mode,
            "voice_available": self.listener.voice_mode,
            "audit": self._read_recent_audit(limit=25),
        }

    def run_command(self, text: str, speak: bool = False) -> Dict[str, Any]:
        with self._lock:
            resp = self.brain.process(text)
            if speak:
                threading.Thread(target=self.speaker.speak, args=(resp.reply,), daemon=True).start()
            return {
                "reply": resp.reply,
                "should_exit": resp.should_exit,
                "status": self.status_payload(),
            }

    def listen_once(self, speak: bool = False) -> Dict[str, Any]:
        if not self.listener.voice_mode:
            return {
                "heard": "",
                "reply": "Microphone voice input is not available on this device.",
                "status": self.status_payload(),
            }
        with self._lock:
            heard = self.listener.listen(require_wake_word=False) or ""
            if not heard:
                return {
                    "heard": "",
                    "reply": "Didn't catch that. Please try speaking again.",
                    "status": self.status_payload(),
                }
            resp = self.brain.process(heard)
            if speak:
                threading.Thread(target=self.speaker.speak, args=(resp.reply,), daemon=True).start()
            return {
                "heard": heard,
                "reply": resp.reply,
                "should_exit": resp.should_exit,
                "status": self.status_payload(),
            }

    def _read_recent_audit(self, limit: int = 25) -> List[Dict[str, Any]]:
        log_path = self.brain.guard.audit_log
        if not log_path.exists():
            return []
        try:
            lines = log_path.read_text(encoding="utf-8").splitlines()[-limit:]
            entries = [json.loads(line) for line in lines if line.strip()]
            return list(reversed(entries))
        except Exception:
            return []


def make_handler(hub: JarvisHub) -> type[BaseHTTPRequestHandler]:
    class HudHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/" or self.path == "/index.html":
                self._serve_file(UI_DIR / "index.html", "text/html; charset=utf-8")
            elif self.path == "/styles.css":
                self._serve_file(UI_DIR / "styles.css", "text/css; charset=utf-8")
            elif self.path == "/app.js":
                self._serve_file(UI_DIR / "app.js", "application/javascript; charset=utf-8")
            elif self.path == "/manifest.webmanifest":
                self._serve_file(UI_DIR / "manifest.webmanifest", "application/manifest+json; charset=utf-8")
            elif self.path == "/sw.js":
                self._serve_file(UI_DIR / "sw.js", "application/javascript; charset=utf-8")
            elif self.path == "/icon.svg":
                self._serve_file(UI_DIR / "icon.svg", "image/svg+xml; charset=utf-8")
            elif self.path == "/icon-192.png":
                self._serve_file(UI_DIR / "icon-192.png", "image/png")
            elif self.path == "/icon-512.png":
                self._serve_file(UI_DIR / "icon-512.png", "image/png")
            elif self.path == "/api/status":
                self._send_json(hub.status_payload())
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_json_body()
            if self.path == "/api/command":
                text = str(body.get("text", ""))
                speak = bool(body.get("speak", False))
                self._send_json(hub.run_command(text, speak=speak))
            elif self.path == "/api/listen":
                speak = bool(body.get("speak", False))
                self._send_json(hub.listen_once(speak=speak))
            else:
                self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {}

        def _serve_file(self, path: Path, content_type: str) -> None:
            if not path.exists():
                self.send_error(HTTPStatus.NOT_FOUND, "File Not Found")
                return
            data = path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, payload: Dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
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
    hub = JarvisHub(brain=RuleBrain(guard=guard))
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
