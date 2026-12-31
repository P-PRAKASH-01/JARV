"""Phase 2 tests: TLS provisioning, QR pairing, replay protection, WSS companion server, and revocation."""

from __future__ import annotations

import asyncio
import json
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from jarvis.agent.service import CommandService
from jarvis.brain.rule_brain import RuleBrain
from jarvis.connection.lan_server import LanCompanionServer
from jarvis.connection.pairing import PairingError, PairingManager
from jarvis.connection.protocol import ReplayCache, TokenBucketLimiter, validate_ws_command
from jarvis.connection.qr import generate_qr_svg
from jarvis.connection.tls import ensure_local_tls_material
from jarvis.security.device_auth import DeviceAuthManager, PermissionTier
from jarvis.security.guard import SecurityGuard
from jarvis.skills.organizer import FolderOrganizer
from jarvis.voice.listener import Listener
from jarvis.voice.speaker import Speaker
from ui_server import JarvisHub, make_handler


class FakeAutomation:
    def __init__(self) -> None:
        self.opened_apps: list[str] = []

    def open_folder(self, folder: Path) -> None:
        pass

    def open_app(self, app_name: str):
        self.opened_apps.append(app_name)
        return app_name

    def type_text(self, text: str, delay_before: float = 0.0) -> None:
        pass

    def press_key(self, key_name: str) -> bool:
        return True


class TestTlsAndQr(unittest.TestCase):
    def test_tls_ca_and_leaf_cert_provisioning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mat = ensure_local_tls_material(tls_dir=Path(tmp) / "tls", lan_ip="192.168.1.50")
            self.assertTrue(mat.ca_cert_path.exists())
            self.assertTrue(mat.cert_path.exists())
            self.assertTrue(mat.key_path.exists())
            self.assertEqual(len(mat.sha256_fingerprint), 64)

            # Reuse existing material produces identical fingerprint
            mat2 = ensure_local_tls_material(tls_dir=Path(tmp) / "tls", lan_ip="192.168.1.50")
            self.assertEqual(mat.sha256_fingerprint, mat2.sha256_fingerprint)

    def test_qr_svg_generation_has_svg_markup(self) -> None:
        svg = generate_qr_svg({"v": 1, "host": "192.168.1.50", "port": 8766, "sid": "pair_abc"})
        self.assertIn("<svg", svg)
        self.assertIn("path", svg)


class TestPairingManager(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.now = [1000.0]
        self.device_auth = DeviceAuthManager(devices_file=self.root / "devices.json")
        self.pm = PairingManager(
            device_auth=self.device_auth,
            ttl_seconds=90.0,
            clock=lambda: self.now[0],
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _start(self) -> dict:
        return self.pm.start_session(
            host="192.168.1.50",
            port=8766,
            ws_port=8767,
            cert_fingerprint="a" * 64,
        )

    def test_successful_pairing_single_delivery(self) -> None:
        started = self._start()
        self.assertIn("<svg", started["qr_svg"])
        self.assertNotIn("jrv_", started["qr_svg"])
        self.assertEqual(len(started["verify_code"]), 6)

        # Pull ephemeral secret directly from QR session creation check via wrong claim test not needed;
        # use the real session secret hash check by inspecting the object in test only.
        session = self.pm._session  # noqa: SLF001
        assert session is not None
        # Generate a controlled test secret by starting with mocked secrets
        import unittest.mock as mock

        with mock.patch("jarvis.connection.pairing.secrets.token_urlsafe", side_effect=["sid_1", "sec_1"]):
            started = self._start()

        sid = started["session_id"]
        claim = self.pm.claim_session(
            session_id=sid,
            secret="sec_1",
            device_label="Pixel 8",
            client_ip="192.168.1.90",
        )
        self.assertEqual(claim["status"], "awaiting_approval")
        self.assertEqual(claim["verify_code"], started["verify_code"])

        # Replaying claim is rejected (409)
        with self.assertRaises(PairingError) as ctx:
            self.pm.claim_session(
                session_id=sid,
                secret="sec_1",
                device_label="Evil",
                client_ip="192.168.1.91",
            )
        self.assertEqual(ctx.exception.status_code, 409)

        # Polling before approval does NOT issue a token
        pending = self.pm.poll_claim_status(session_id=sid, secret="sec_1", client_ip="192.168.1.90")
        self.assertEqual(pending["status"], "awaiting_approval")
        self.assertNotIn("token", pending)

        # Desktop approves -> device registered with READ_ONLY only
        record = self.pm.approve_session(sid)
        self.assertEqual(record.tiers, [PermissionTier.READ_ONLY.value])

        # First poll receives token once
        approved = self.pm.poll_claim_status(session_id=sid, secret="sec_1", client_ip="192.168.1.90")
        self.assertEqual(approved["status"], "approved")
        self.assertTrue(approved["token"].startswith(f"jrv_{record.device_id}."))

        # Second poll after delivery fails (session destroyed)
        with self.assertRaises(PairingError) as ctx:
            self.pm.poll_claim_status(session_id=sid, secret="sec_1", client_ip="192.168.1.90")
        self.assertEqual(ctx.exception.status_code, 403)

        # Authenticate using O(1) prefixed token
        authed = self.device_auth.authenticate_token(approved["token"])
        self.assertIsNotNone(authed)
        assert authed is not None
        self.assertEqual(authed.device_id, record.device_id)

    def test_expired_pairing_and_invalid_credentials_rate_limit(self) -> None:
        import unittest.mock as mock

        with mock.patch("jarvis.connection.pairing.secrets.token_urlsafe", side_effect=["sid_exp", "sec_exp"]):
            started = self._start()
        self.now[0] += 95.0
        with self.assertRaises(PairingError) as ctx:
            self.pm.claim_session(
                session_id=started["session_id"],
                secret="sec_exp",
                device_label="Phone",
                client_ip="10.0.0.2",
            )
        self.assertEqual(ctx.exception.status_code, 410)

        with mock.patch("jarvis.connection.pairing.secrets.token_urlsafe", side_effect=["sid_bf", "sec_bf"]):
            started2 = self._start()
        for _ in range(5):
            with self.assertRaises(PairingError) as ctx:
                self.pm.claim_session(
                    session_id=started2["session_id"],
                    secret="wrong",
                    device_label="Attacker",
                    client_ip="10.0.0.9",
                )
            self.assertEqual(ctx.exception.status_code, 403)
        with self.assertRaises(PairingError) as ctx:
            self.pm.claim_session(
                session_id=started2["session_id"],
                secret="sec_bf",
                device_label="Attacker",
                client_ip="10.0.0.9",
            )
        self.assertEqual(ctx.exception.status_code, 429)

    def test_cannot_grant_high_risk_shell_to_remote_device(self) -> None:
        rec, _ = self.device_auth.register_device("Phone", frozenset({PermissionTier.READ_ONLY}))
        with self.assertRaises(ValueError):
            self.device_auth.update_device_tiers(
                rec.device_id,
                frozenset({PermissionTier.READ_ONLY, PermissionTier.HIGH_RISK_SHELL}),
            )


class TestProtocolHelpers(unittest.TestCase):
    def test_replay_cache_and_rate_limiter(self) -> None:
        now = [1000.0]
        cache = ReplayCache(max_skew_seconds=30.0, nonce_ttl_seconds=60.0, clock=lambda: now[0])
        self.assertEqual(cache.check_and_record("dev1", 1000.0, "nonce_123456"), (True, None))
        self.assertEqual(cache.check_and_record("dev1", 1000.0, "nonce_123456"), (False, "replayed_nonce"))
        self.assertEqual(cache.check_and_record("dev1", 900.0, "nonce_999999"), (False, "stale_timestamp"))

        limiter = TokenBucketLimiter(rate_per_minute=2, clock=lambda: now[0])
        self.assertTrue(limiter.allow("dev1"))
        self.assertTrue(limiter.allow("dev1"))
        self.assertFalse(limiter.allow("dev1"))
        now[0] += 31.0
        self.assertTrue(limiter.allow("dev1"))

    def test_validate_ws_command(self) -> None:
        ok, err = validate_ws_command({"v": 1, "type": "command", "id": "1", "ts": 100, "nonce": "abcdefgh", "text": "help"})
        self.assertIsNotNone(ok)
        self.assertIsNone(err)
        bad, berr = validate_ws_command({"v": 99, "type": "command"})
        self.assertIsNone(bad)
        self.assertEqual(berr, "unsupported_version")


class TestLanCompanionServerEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.guard = SecurityGuard(audit_log=self.root / "audit.log")
        self.automation = FakeAutomation()
        self.brain = RuleBrain(
            organizer=FolderOrganizer(history_dir=self.root / "history", guard=self.guard),
            guard=self.guard,
            automation=self.automation,  # type: ignore[arg-type]
        )
        self.device_auth = DeviceAuthManager(devices_file=self.root / "devices.json")
        self.service = CommandService(brain=self.brain, device_auth=self.device_auth)
        self.pm = PairingManager(device_auth=self.device_auth, desktop_name="Test PC")
        self.tls = ensure_local_tls_material(tls_dir=self.root / "tls", lan_ip="127.0.0.1")
        self.lan = LanCompanionServer(
            service=self.service,
            pairing_manager=self.pm,
            bind_host="127.0.0.1",
            https_port=0,
            ws_port=0,
            tls_material=self.tls,
        )
        self.lan.start()

        self.client_ssl = ssl.create_default_context(cafile=str(self.tls.ca_cert_path))

        # Loopback desktop HUD server for admin endpoints
        self.hub = JarvisHub(
            service=self.service,
            pairing_manager=self.pm,
            lan_server=self.lan,
            listener=Listener(voice_mode=False),
            speaker=Speaker(enabled=False),
        )
        self.hud_server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.hub))
        self.hud_port = self.hud_server.server_address[1]
        self.hud_thread = threading.Thread(target=self.hud_server.serve_forever, daemon=True)
        self.hud_thread.start()

    def tearDown(self) -> None:
        self.hud_server.shutdown()
        self.hud_server.server_close()
        self.lan.stop()
        self.tmp.cleanup()

    def _https_get(self, path: str, headers: dict[str, str] | None = None):
        req = urllib.request.Request(
            f"https://127.0.0.1:{self.lan.https_port}{path}",
            headers=headers or {},
        )
        return urllib.request.urlopen(req, context=self.client_ssl)

    def _https_post(self, path: str, body: dict, headers: dict[str, str] | None = None):
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(
            f"https://127.0.0.1:{self.lan.https_port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        return urllib.request.urlopen(req, context=self.client_ssl)

    def test_health_unauthorized_and_wss_permissions_and_revocation(self) -> None:
        # 1. Non-sensitive health & companion UI work over TLS
        with self._https_get("/v1/health") as resp:
            health = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(health["ok"])
        with self._https_get("/") as resp:
            self.assertIn("J.A.R.V.I.S. Companion", resp.read().decode("utf-8"))

        # 2. Unauthenticated command rejected (401)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._https_post("/v1/command", {"text": "what time is it"})
        self.assertEqual(ctx.exception.code, 401)

        # 3. Register two READ_ONLY devices
        dev_a, tok_a = self.device_auth.register_device("Phone A", frozenset({PermissionTier.READ_ONLY}))
        dev_b, tok_b = self.device_auth.register_device("Phone B", frozenset({PermissionTier.READ_ONLY}))

        # 4. Run async WSS checks for both devices
        async def run_ws_flow() -> None:
            import websockets

            uri = f"wss://127.0.0.1:{self.lan.ws_port}/v1/ws"
            async with websockets.connect(uri, ssl=self.client_ssl) as ws_a, websockets.connect(
                uri, ssl=self.client_ssl
            ) as ws_b:
                await ws_a.send(json.dumps({"v": 1, "type": "auth", "token": tok_a}))
                auth_a = json.loads(await ws_a.recv())
                self.assertEqual(auth_a["type"], "auth_ok")

                await ws_b.send(json.dumps({"v": 1, "type": "auth", "token": tok_b}))
                auth_b = json.loads(await ws_b.recv())
                self.assertEqual(auth_b["type"], "auth_ok")

                # Permitted READ_ONLY command succeeds
                ts = time.time()
                await ws_a.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "command",
                            "id": "m1",
                            "ts": ts,
                            "nonce": "nonce_aaa111",
                            "text": "what time is it",
                        }
                    )
                )
                r1 = json.loads(await ws_a.recv())
                self.assertTrue(r1["allowed"])
                self.assertIn("current time", r1["reply"].lower())

                # Replayed nonce rejected
                await ws_a.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "command",
                            "id": "m2",
                            "ts": ts,
                            "nonce": "nonce_aaa111",
                            "text": "what time is it",
                        }
                    )
                )
                r_dup = json.loads(await ws_a.recv())
                self.assertEqual(r_dup["error"], "replayed_nonce")

                # HIGH_RISK_SHELL and SAFE_ACTION denied for READ_ONLY device
                await ws_a.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "command",
                            "id": "m3",
                            "ts": time.time(),
                            "nonce": "nonce_bbb222",
                            "text": "open cmd",
                        }
                    )
                )
                r_cmd = json.loads(await ws_a.recv())
                self.assertFalse(r_cmd["allowed"])
                self.assertEqual(r_cmd["denied_reason"], "insufficient_permission")

                # Revoke Phone A via loopback desktop HUD API
                rev_req = urllib.request.Request(
                    f"http://127.0.0.1:{self.hud_port}/api/devices/revoke",
                    data=json.dumps({"device_id": dev_a.device_id}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(rev_req) as rev_resp:
                    self.assertEqual(rev_resp.status, 200)

                # Phone A closes with 4001
                with self.assertRaises(websockets.ConnectionClosed) as closed:
                    await asyncio.wait_for(ws_a.recv(), timeout=3.0)
                self.assertEqual(closed.exception.code, 4001)

                # Phone B remains connected and working
                await ws_b.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "command",
                            "id": "mb1",
                            "ts": time.time(),
                            "nonce": "nonce_ccc333",
                            "text": "hello",
                        }
                    )
                )
                rb = json.loads(await ws_b.recv())
                self.assertTrue(rb["allowed"])
                self.assertIn("Jarvis", rb["reply"])

        asyncio.run(run_ws_flow())
        self.assertEqual(self.automation.opened_apps, [])

    def test_sw_js_excludes_api_routes(self) -> None:
        sw = (Path(__file__).resolve().parents[1] / "jarvis" / "ui" / "sw.js").read_text(encoding="utf-8")
        self.assertIn("/api/", sw)
        self.assertIn("/v1/", sw)
        self.assertIn("/ws", sw)

    def test_last_seen_disk_write_throttling(self) -> None:
        now = [1000.0]
        save_calls = [0]
        with tempfile.TemporaryDirectory() as tmp:
            mgr = DeviceAuthManager(
                devices_file=Path(tmp) / "devices.json",
                last_seen_persist_interval=60.0,
                clock=lambda: now[0],
            )
            orig_save = mgr._save

            def counted_save() -> None:
                save_calls[0] += 1
                orig_save()

            mgr._save = counted_save  # type: ignore[method-assign]
            record, token = mgr.register_device("PhoneThrottle")
            self.assertEqual(save_calls[0], 1)

            # First auth persists last_seen_at once
            self.assertIsNotNone(mgr.authenticate_token(token))
            self.assertEqual(save_calls[0], 2)

            # Repeated auth within interval updates in memory without rewriting disk
            now[0] += 10.0
            self.assertIsNotNone(mgr.authenticate_token(token))
            self.assertEqual(save_calls[0], 2)

            # After interval elapses, disk write happens again
            now[0] += 55.0
            self.assertIsNotNone(mgr.authenticate_token(token))
            self.assertEqual(save_calls[0], 3)
            self.assertEqual(mgr.get_device(record.device_id).device_id, record.device_id)

    def test_bad_tls_client_does_not_block_https(self) -> None:
        import socket

        # Send plain non-TLS garbage to the HTTPS port; server should drop it cleanly
        with socket.create_connection(("127.0.0.1", self.lan.https_port), timeout=2.0) as raw:
            raw.sendall(b"NOT_TLS_DATA\r\n\r\n")

        # Subsequent valid HTTPS request must still succeed immediately
        with self._https_get("/v1/health") as resp:
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(body["ok"])

    def test_pairing_ui_routes_and_device_tier_endpoints(self) -> None:
        for route, marker in (
            ("/pairing", "PAIR A NEW DEVICE"),
            ("/pairing/pairing.css", ".device-card"),
            ("/pairing/pairing.js", "/api/devices/tiers"),
        ):
            with urllib.request.urlopen(f"http://127.0.0.1:{self.hud_port}{route}") as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn(marker, resp.read().decode("utf-8"))

        # Start pairing via loopback HUD API
        start_req = urllib.request.Request(
            f"http://127.0.0.1:{self.hud_port}/api/pair/start",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(start_req) as resp:
            self.assertEqual(resp.status, 200)
            started = json.loads(resp.read().decode("utf-8"))
            self.assertIn("<svg", started["qr_svg"])
            self.assertEqual(len(started["verify_code"]), 6)

        # Cancel active pairing
        cancel_req = urllib.request.Request(
            f"http://127.0.0.1:{self.hud_port}/api/pair/cancel",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(cancel_req) as resp:
            self.assertEqual(resp.status, 200)

        # Upgrade tiers (allowed) vs HIGH_RISK_SHELL (blocked)
        dev, _ = self.device_auth.register_device("TierTestPhone")
        ok_req = urllib.request.Request(
            f"http://127.0.0.1:{self.hud_port}/api/devices/tiers",
            data=json.dumps(
                {"device_id": dev.device_id, "tiers": ["read_only", "safe_action"]}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(ok_req) as resp:
            self.assertEqual(resp.status, 200)
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(payload["device"]["tiers"], ["read_only", "safe_action"])

        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{self.hud_port}/api/devices/tiers",
            data=json.dumps(
                {"device_id": dev.device_id, "tiers": ["read_only", "high_risk_shell"]}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(bad_req)
        self.assertEqual(err.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
