"""Opt-in TLS-only LAN HTTPS + WSS companion server for paired Android devices."""

from __future__ import annotations

import asyncio
import json
import ssl
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set
from urllib.parse import urlsplit

from jarvis.agent.service import CommandRequest, CommandService
from jarvis.connection.pairing import PairingError, PairingManager
from jarvis.connection.protocol import (
    PROTOCOL_VERSION,
    ReplayCache,
    TokenBucketLimiter,
    validate_ws_message,
)
from jarvis.connection.tls import TlsMaterial, build_server_ssl_context, ensure_local_tls_material
from jarvis.security.device_auth import DeviceRecord
from jarvis.voice.audio_receiver import AudioStreamManager

COMPANION_DIR = Path(__file__).resolve().parents[1] / "ui" / "companion"
MAX_LAN_BODY_BYTES = 16384
MAX_WS_MESSAGE_BYTES = 65536
TLS_HANDSHAKE_TIMEOUT_SECONDS = 10.0
WS_CLOSE_UNAUTHORIZED = 4001
WS_CLOSE_REVOKED = 4001


class _TlsThreadingHTTPServer(ThreadingHTTPServer):
    """Wraps each accepted TCP socket in TLS on its worker thread, never on the accept thread."""

    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[BaseHTTPRequestHandler],
        ssl_context: ssl.SSLContext,
        handshake_timeout: float = TLS_HANDSHAKE_TIMEOUT_SECONDS,
    ) -> None:
        self._ssl_context = ssl_context
        self._handshake_timeout = handshake_timeout
        super().__init__(server_address, RequestHandlerClass)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        tls_sock = None
        try:
            request.settimeout(self._handshake_timeout)
            tls_sock = self._ssl_context.wrap_socket(request, server_side=True)
            tls_sock.settimeout(30.0)
            self.finish_request(tls_sock, client_address)
        except (ssl.SSLError, OSError, TimeoutError):
            pass
        except Exception:
            self.handle_error(tls_sock if tls_sock is not None else request, client_address)
        finally:
            self.shutdown_request(tls_sock if tls_sock is not None else request)

COMPANION_STATIC: Dict[str, tuple[str, str]] = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/companion": ("index.html", "text/html; charset=utf-8"),
    "/companion/": ("index.html", "text/html; charset=utf-8"),
    "/companion/index.html": ("index.html", "text/html; charset=utf-8"),
    "/companion/companion.css": ("companion.css", "text/css; charset=utf-8"),
    "/companion/companion.js": ("companion.js", "application/javascript; charset=utf-8"),
    "/companion.css": ("companion.css", "text/css; charset=utf-8"),
    "/companion.js": ("companion.js", "application/javascript; charset=utf-8"),
}


class LanCompanionServer:
    """Runs HTTPS REST (pairing/health/command) and WSS (live commands) behind TLS 1.2+."""

    def __init__(
        self,
        service: CommandService,
        pairing_manager: PairingManager,
        *,
        bind_host: str = "0.0.0.0",
        https_port: int = 8766,
        ws_port: int = 8767,
        tls_material: Optional[TlsMaterial] = None,
        rate_per_minute: int = 30,
        transcriber: Optional[Callable[[bytes, int], str]] = None,
        on_speak: Optional[Callable[[str], None]] = None,
        audio_manager: Optional[AudioStreamManager] = None,
    ) -> None:
        self.service = service
        self.pairing = pairing_manager
        self.bind_host = bind_host
        self.https_port = https_port
        self.ws_port = ws_port
        self.tls_material = tls_material or ensure_local_tls_material()
        self.ssl_context: ssl.SSLContext = build_server_ssl_context(self.tls_material)
        self.replay_cache = ReplayCache()
        self.rate_limiter = TokenBucketLimiter(rate_per_minute=rate_per_minute)
        self.transcriber = transcriber
        self.on_speak = on_speak
        self.audio_manager = audio_manager or AudioStreamManager()

        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None
        self._ws_loop: Optional[asyncio.AbstractEventLoop] = None
        self._ws_thread: Optional[threading.Thread] = None
        self._ws_stop_event: Optional[asyncio.Event] = None
        self._ws_clients_lock = threading.Lock()
        self._ws_clients: Dict[str, Set[Any]] = {}
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def lan_ip(self) -> str:
        return self.tls_material.lan_ip

    @property
    def cert_fingerprint(self) -> str:
        return self.tls_material.sha256_fingerprint

    def _extract_bearer(self, auth_header: Optional[str]) -> Optional[str]:
        if not auth_header:
            return None
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        return parts[1].strip() or None

    def _authenticate_http(self, auth_header: Optional[str], client_ip: str) -> tuple[Optional[DeviceRecord], int, str]:
        wait = self.pairing.check_auth_rate_limit(client_ip)
        if wait > 0:
            return None, 429, f"Too many authentication failures. Retry in {wait:.0f}s."
        token = self._extract_bearer(auth_header)
        if not token:
            self.pairing.record_auth_failure(client_ip)
            return None, 401, "Missing Bearer device token."
        device = self.service.device_auth.authenticate_token(token)
        if device is None:
            self.pairing.record_auth_failure(client_ip)
            return None, 401, "Invalid or revoked device token."
        self.pairing.record_auth_success(client_ip)
        return device, 200, ""

    def _make_https_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class LanHttpsHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, payload: Dict[str, Any], status: int = 200) -> None:
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)

            def _serve_file(self, path: Path, content_type: str) -> None:
                if not path.exists():
                    self._send_json({"error": "Not Found"}, status=404)
                    return
                data = path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Permissions-Policy", "microphone=(self), camera=(self)")
                self.end_headers()
                self.wfile.write(data)

            def _read_json(self) -> tuple[Optional[Dict[str, Any]], int, str]:
                raw_len = self.headers.get("Content-Length")
                if raw_len is None or raw_len.strip() == "":
                    return {}, 200, ""
                try:
                    length = int(raw_len.strip())
                except ValueError:
                    return None, 400, "Invalid Content-Length."
                if length < 0:
                    return None, 400, "Invalid Content-Length."
                if length > MAX_LAN_BODY_BYTES:
                    return None, 413, "Payload too large."
                if length == 0:
                    return {}, 200, ""
                try:
                    data = json.loads(self.rfile.read(length).decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    return None, 400, "Invalid JSON."
                if not isinstance(data, dict):
                    return None, 400, "JSON body must be an object."
                return data, 200, ""

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path in COMPANION_STATIC:
                    filename, ctype = COMPANION_STATIC[path]
                    self._serve_file(COMPANION_DIR / filename, ctype)
                    return
                if path == "/v1/health":
                    self._send_json(
                        {
                            "ok": True,
                            "v": PROTOCOL_VERSION,
                            "desktop_name": parent.pairing.desktop_name,
                            "ws_port": parent.ws_port,
                        }
                    )
                    return
                if path == "/v1/ca.crt":
                    data = parent.tls_material.ca_cert_path.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-x509-ca-cert")
                    self.send_header("Content-Disposition", 'attachment; filename="jarvis_ca.crt"')
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                if path == "/v1/device/status":
                    client_ip = self.client_address[0]
                    device, err_code, err_msg = parent._authenticate_http(
                        self.headers.get("Authorization"), client_ip
                    )
                    if device is None:
                        self._send_json({"error": err_msg}, status=err_code)
                        return
                    self._send_json(
                        {
                            "device_id": device.device_id,
                            "label": device.label,
                            "tiers": device.tiers,
                            "desktop_name": parent.pairing.desktop_name,
                            "ws_port": parent.ws_port,
                            "locked": parent.service.guard.locked,
                        }
                    )
                    return
                self._send_json({"error": "Not Found"}, status=404)

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                client_ip = self.client_address[0]
                body, err_code, err_msg = self._read_json()
                if body is None:
                    self._send_json({"error": err_msg}, status=err_code)
                    return

                if path == "/v1/pair/claim":
                    sid = str(body.get("sid", ""))
                    sec = str(body.get("sec", ""))
                    label = str(body.get("device_label", "Android Companion"))
                    try:
                        resp = parent.pairing.claim_session(
                            session_id=sid,
                            secret=sec,
                            device_label=label,
                            client_ip=client_ip,
                        )
                        parent.service.guard.log_event(
                            "pairing.claimed",
                            f"Pairing claimed by '{label}' from {client_ip}",
                            allowed=True,
                            source="remote",
                        )
                        self._send_json(resp, status=200)
                    except PairingError as exc:
                        parent.service.guard.log_event(
                            "pairing.claim_denied",
                            f"Pairing claim rejected from {client_ip}: {exc.message}",
                            allowed=False,
                            source="remote",
                        )
                        self._send_json({"error": exc.message}, status=exc.status_code)
                    return

                if path == "/v1/pair/status":
                    sid = str(body.get("sid", ""))
                    sec = str(body.get("sec", ""))
                    try:
                        resp = parent.pairing.poll_claim_status(
                            session_id=sid,
                            secret=sec,
                            client_ip=client_ip,
                        )
                        self._send_json(resp, status=200)
                    except PairingError as exc:
                        self._send_json({"error": exc.message}, status=exc.status_code)
                    return

                if path == "/v1/command":
                    device, auth_code, auth_msg = parent._authenticate_http(
                        self.headers.get("Authorization"), client_ip
                    )
                    if device is None:
                        self._send_json({"error": auth_msg}, status=auth_code)
                        return
                    if not parent.rate_limiter.allow(device.device_id):
                        self._send_json({"error": "Rate limit exceeded."}, status=429)
                        return
                    text = body.get("text", "")
                    ts = body.get("ts")
                    nonce = body.get("nonce")
                    if not isinstance(text, str):
                        self._send_json({"error": "Field 'text' must be a string."}, status=400)
                        return
                    if isinstance(ts, (int, float)) and isinstance(nonce, str):
                        ok, reason = parent.replay_cache.check_and_record(device.device_id, float(ts), nonce)
                        if not ok:
                            self._send_json({"error": f"Replay check failed: {reason}"}, status=409)
                            return
                    result = parent.service.execute(
                        CommandRequest(text=text, source="remote", device_id=device.device_id),
                        device=device,
                    )
                    status = 200
                    if result.rate_limited:
                        status = 429
                    elif result.denied_reason == "insufficient_permission":
                        status = 403
                    self._send_json(result.to_dict(), status=status)
                    return

                if path == "/v1/disconnect":
                    device, auth_code, auth_msg = parent._authenticate_http(
                        self.headers.get("Authorization"), client_ip
                    )
                    if device is None:
                        self._send_json({"error": auth_msg}, status=auth_code)
                        return
                    parent.disconnect_device(device.device_id, reason="Client disconnected")
                    self._send_json({"ok": True})
                    return

                self._send_json({"error": "Not Found"}, status=404)

        return LanHttpsHandler

    async def _ws_handler(self, websocket: Any) -> None:
        client_ip = websocket.remote_address[0] if websocket.remote_address else "unknown"
        device: Optional[DeviceRecord] = None
        try:
            # Authenticate via Authorization header or first JSON auth message within 10s.
            auth_header = None
            try:
                auth_header = websocket.request.headers.get("Authorization")
            except Exception:
                auth_header = None

            if auth_header:
                device, err_code, err_msg = self._authenticate_http(auth_header, client_ip)
                if device is None:
                    await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason=err_msg)
                    return
            else:
                raw_auth = await asyncio.wait_for(websocket.recv(), timeout=10.0)
                auth_msg = json.loads(raw_auth)
                token = auth_msg.get("token", "") if isinstance(auth_msg, dict) else ""
                device, err_code, err_msg = self._authenticate_http(f"Bearer {token}", client_ip)
                if device is None:
                    await websocket.send(json.dumps({"v": 1, "type": "auth_error", "error": err_msg}))
                    await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason=err_msg)
                    return

            with self._ws_clients_lock:
                self._ws_clients.setdefault(device.device_id, set()).add(websocket)

            await websocket.send(
                json.dumps(
                    {
                        "v": PROTOCOL_VERSION,
                        "type": "auth_ok",
                        "device_id": device.device_id,
                        "tiers": device.tiers,
                        "desktop_name": self.pairing.desktop_name,
                    }
                )
            )

            async for raw_msg in websocket:
                # Re-check revocation on every message so revoked devices drop immediately.
                live_record = self.service.device_auth.get_device(device.device_id)
                if live_record is None or live_record.revoked:
                    await websocket.close(code=WS_CLOSE_REVOKED, reason="Device revoked")
                    return

                try:
                    payload = json.loads(raw_msg)
                except json.JSONDecodeError:
                    await websocket.send(json.dumps({"v": 1, "type": "error", "error": "invalid_json"}))
                    continue

                parsed, err = validate_ws_message(payload)
                if parsed is None:
                    await websocket.send(json.dumps({"v": 1, "type": "error", "error": err}))
                    continue

                if parsed["type"] == "ping":
                    await websocket.send(
                        json.dumps({"v": 1, "type": "pong", "id": parsed["id"], "ts": int(time.time())})
                    )
                    continue

                if parsed["type"] == "audio_start":
                    if self.transcriber is None:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "error",
                                    "id": parsed["id"],
                                    "error": "stt_unavailable",
                                }
                            )
                        )
                        continue
                    ok, reason = self.replay_cache.check_and_record(
                        live_record.device_id, parsed["ts"], parsed["nonce"]
                    )
                    if not ok:
                        await websocket.send(
                            json.dumps({"v": PROTOCOL_VERSION, "type": "error", "id": parsed["id"], "error": reason})
                        )
                        continue
                    if not self.rate_limiter.allow(live_record.device_id):
                        await websocket.send(
                            json.dumps(
                                {"v": PROTOCOL_VERSION, "type": "error", "id": parsed["id"], "error": "rate_limited"}
                            )
                        )
                        continue
                    started, start_err = self.audio_manager.start_stream(
                        live_record.device_id,
                        parsed["stream_id"],
                        sample_rate=parsed["sample_rate"],
                        channels=parsed["channels"],
                        audio_format=parsed["format"],
                    )
                    if not started:
                        await websocket.send(
                            json.dumps({"v": PROTOCOL_VERSION, "type": "error", "id": parsed["id"], "error": start_err})
                        )
                        continue
                    await websocket.send(
                        json.dumps(
                            {
                                "v": PROTOCOL_VERSION,
                                "type": "audio_ack",
                                "id": parsed["id"],
                                "stream_id": parsed["stream_id"],
                                "status": "recording",
                            }
                        )
                    )
                    continue

                if parsed["type"] == "audio_chunk":
                    appended, chunk_err = self.audio_manager.append_chunk(
                        live_record.device_id,
                        parsed["stream_id"],
                        parsed["seq"],
                        parsed["data"],
                    )
                    if not appended:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "error",
                                    "id": parsed["id"],
                                    "stream_id": parsed["stream_id"],
                                    "error": chunk_err,
                                }
                            )
                        )
                    continue

                if parsed["type"] == "audio_cancel":
                    self.audio_manager.cancel_stream(live_record.device_id, parsed["stream_id"])
                    await websocket.send(
                        json.dumps(
                            {
                                "v": PROTOCOL_VERSION,
                                "type": "audio_ack",
                                "id": parsed["id"],
                                "stream_id": parsed["stream_id"],
                                "status": "cancelled",
                            }
                        )
                    )
                    continue

                if parsed["type"] == "audio_end":
                    ok, reason = self.replay_cache.check_and_record(
                        live_record.device_id, parsed["ts"], parsed["nonce"]
                    )
                    if not ok:
                        self.audio_manager.cancel_stream(live_record.device_id, parsed["stream_id"])
                        await websocket.send(
                            json.dumps({"v": PROTOCOL_VERSION, "type": "error", "id": parsed["id"], "error": reason})
                        )
                        continue
                    pcm_bytes, sample_rate, fin_err = self.audio_manager.finish_stream(
                        live_record.device_id, parsed["stream_id"]
                    )
                    if fin_err is not None or pcm_bytes is None:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "error",
                                    "id": parsed["id"],
                                    "stream_id": parsed["stream_id"],
                                    "error": fin_err or "empty_utterance",
                                }
                            )
                        )
                        continue
                    if self.transcriber is None:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "error",
                                    "id": parsed["id"],
                                    "stream_id": parsed["stream_id"],
                                    "error": "stt_unavailable",
                                }
                            )
                        )
                        continue
                    try:
                        heard = await asyncio.to_thread(self.transcriber, pcm_bytes, sample_rate)
                        heard = (heard or "").strip()
                    except Exception:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "error",
                                    "id": parsed["id"],
                                    "stream_id": parsed["stream_id"],
                                    "error": "transcription_failed",
                                }
                            )
                        )
                        continue

                    await websocket.send(
                        json.dumps(
                            {
                                "v": PROTOCOL_VERSION,
                                "type": "transcript",
                                "id": parsed["id"],
                                "stream_id": parsed["stream_id"],
                                "text": heard,
                            }
                        )
                    )
                    if not heard:
                        await websocket.send(
                            json.dumps(
                                {
                                    "v": PROTOCOL_VERSION,
                                    "type": "result",
                                    "id": parsed["id"],
                                    "stream_id": parsed["stream_id"],
                                    "heard": "",
                                    "allowed": False,
                                    "reply": "Didn't catch that. Please try speaking again.",
                                }
                            )
                        )
                        continue

                    result = self.service.execute(
                        CommandRequest(
                            text=heard,
                            source="remote",
                            device_id=live_record.device_id,
                            speak=parsed["speak"],
                        ),
                        device=live_record,
                    )
                    if parsed["speak"] and result.reply and self.on_speak is not None:
                        self.on_speak(result.reply)
                    out = result.to_dict()
                    out["v"] = PROTOCOL_VERSION
                    out["type"] = "result"
                    out["id"] = parsed["id"]
                    out["stream_id"] = parsed["stream_id"]
                    out["heard"] = heard
                    await websocket.send(json.dumps(out))
                    continue

                ok, reason = self.replay_cache.check_and_record(
                    live_record.device_id, parsed["ts"], parsed["nonce"]
                )
                if not ok:
                    await websocket.send(
                        json.dumps({"v": 1, "type": "error", "id": parsed["id"], "error": reason})
                    )
                    continue

                if not self.rate_limiter.allow(live_record.device_id):
                    await websocket.send(
                        json.dumps({"v": 1, "type": "error", "id": parsed["id"], "error": "rate_limited"})
                    )
                    continue

                result = self.service.execute(
                    CommandRequest(
                        text=parsed["text"],
                        source="remote",
                        device_id=live_record.device_id,
                    ),
                    device=live_record,
                )
                out = result.to_dict()
                out["v"] = PROTOCOL_VERSION
                out["type"] = "result"
                out["id"] = parsed["id"]
                await websocket.send(json.dumps(out))
        except asyncio.TimeoutError:
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Auth timeout")
        except Exception:
            pass
        finally:
            if device is not None:
                self.audio_manager.cancel_stream(device.device_id)
                with self._ws_clients_lock:
                    group = self._ws_clients.get(device.device_id)
                    if group is not None:
                        group.discard(websocket)
                        if not group:
                            self._ws_clients.pop(device.device_id, None)

    def connected_device_ids(self) -> list[str]:
        with self._ws_clients_lock:
            return sorted(self._ws_clients.keys())

    def disconnect_device(self, device_id: str, reason: str = "Revoked") -> None:
        """Immediately close all active WSS connections for a device."""
        with self._ws_clients_lock:
            sockets = list(self._ws_clients.pop(device_id, set()))
        loop = self._ws_loop
        if not sockets or loop is None or loop.is_closed():
            return
        for ws in sockets:
            asyncio.run_coroutine_threadsafe(ws.close(code=WS_CLOSE_REVOKED, reason=reason), loop)

    def _run_ws_thread(self) -> None:
        import websockets

        loop = asyncio.new_event_loop()
        self._ws_loop = loop
        asyncio.set_event_loop(loop)
        stop_event = asyncio.Event()
        self._ws_stop_event = stop_event

        async def _serve() -> None:
            async with websockets.serve(
                self._ws_handler,
                self.bind_host,
                self.ws_port,
                ssl=self.ssl_context,
                ping_interval=20,
                ping_timeout=45,
                max_size=MAX_WS_MESSAGE_BYTES,
            ) as srv:
                self.ws_port = srv.sockets[0].getsockname()[1]
                await stop_event.wait()

        try:
            loop.run_until_complete(_serve())
        finally:
            loop.close()

    def start(self) -> None:
        if self._running:
            return
        http_server = _TlsThreadingHTTPServer(
            (self.bind_host, self.https_port),
            self._make_https_handler(),
            ssl_context=self.ssl_context,
        )
        self.https_port = http_server.server_address[1]
        self._http_server = http_server
        self._http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
        self._http_thread.start()

        self._ws_thread = threading.Thread(target=self._run_ws_thread, daemon=True)
        self._ws_thread.start()

        # Wait briefly for WSS loop/socket to bind so ephemeral port 0 is populated
        for _ in range(50):
            if self._ws_stop_event is not None and self.ws_port != 0:
                break
            time.sleep(0.02)

        self._running = True

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self.pairing.cleanup_all()

        for dev_id in self.connected_device_ids():
            self.disconnect_device(dev_id, reason="Server shutting down")

        if self._ws_loop is not None and self._ws_stop_event is not None and not self._ws_loop.is_closed():
            self._ws_loop.call_soon_threadsafe(self._ws_stop_event.set)
        if self._ws_thread is not None:
            self._ws_thread.join(timeout=3.0)

        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
        if self._http_thread is not None:
            self._http_thread.join(timeout=3.0)
