"""Phase 1 unit and integration tests: CommandService, device_auth, hardened ui_server, and main CLI."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import main as jarvis_main
from jarvis.agent.service import CommandRequest, CommandService
from jarvis.brain.rule_brain import RuleBrain
from jarvis.security.device_auth import (
    DeviceAuthManager,
    PermissionTier,
    UnlockRateLimiter,
    classify_command,
    hash_pin_scrypt,
    is_legacy_sha256_hash,
    verify_pin_hash,
)
from jarvis.security.guard import SecurityGuard
from jarvis.skills.organizer import FolderOrganizer
from jarvis.voice.listener import Listener
from jarvis.voice.speaker import Speaker
from ui_server import MAX_BODY_BYTES, JarvisHub, make_handler


class FakeAutomation:
    """Mock automation backend that never executes real shell commands."""

    def __init__(self) -> None:
        self.opened_apps: list[str] = []
        self.typed: list[str] = []
        self.pressed: list[str] = []

    def open_folder(self, folder: Path) -> None:
        pass

    def open_app(self, app_name: str):
        key = app_name.strip().lower()
        if key in {"notepad", "chrome", "vscode", "cmd", "command prompt", "powershell"}:
            self.opened_apps.append(key)
            return key
        return None

    def type_text(self, text: str, delay_before: float = 0.0) -> None:
        self.typed.append(text)

    def press_key(self, key_name: str) -> bool:
        self.pressed.append(key_name)
        return True


class TestDeviceAuthAndHashing(unittest.TestCase):
    def test_scrypt_pin_hash_is_salted_and_verifies(self) -> None:
        h1 = hash_pin_scrypt("4321")
        h2 = hash_pin_scrypt("4321")
        self.assertTrue(h1.startswith("scrypt$"))
        self.assertNotEqual(h1, h2)
        self.assertFalse(is_legacy_sha256_hash(h1))

        ok, needs_rehash = verify_pin_hash("4321", h1)
        self.assertTrue(ok)
        self.assertFalse(needs_rehash)

        bad, needs_rehash_bad = verify_pin_hash("0000", h1)
        self.assertFalse(bad)
        self.assertFalse(needs_rehash_bad)

    def test_legacy_sha256_migration_in_security_guard(self) -> None:
        legacy_hash = hashlib.sha256(b"7788").hexdigest()
        self.assertTrue(is_legacy_sha256_hash(legacy_hash))
        with tempfile.TemporaryDirectory() as tmp:
            audit_log = Path(tmp) / "audit.log"
            guard = SecurityGuard(audit_log=audit_log, pin_hash=legacy_hash)
            self.assertTrue(guard.locked)
            self.assertFalse(guard.unlock("1111"))
            self.assertTrue(guard.locked)

            self.assertTrue(guard.unlock("7788"))
            self.assertFalse(guard.locked)
            self.assertTrue(guard._pin_hash.startswith("scrypt$"))  # noqa: SLF001

            entries = [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(e["action"] == "security.pin_migrated" and e["allowed"] for e in entries))

    def test_unlock_rate_limiter_cooldown_and_reset(self) -> None:
        now = [100.0]
        limiter = UnlockRateLimiter(max_attempts=3, lockout_seconds=20.0, clock=lambda: now[0])
        self.assertEqual(limiter.retry_after(), 0.0)
        self.assertEqual(limiter.record_failure(), 0.0)
        self.assertEqual(limiter.record_failure(), 0.0)
        self.assertEqual(limiter.record_failure(), 20.0)
        self.assertAlmostEqual(limiter.retry_after(), 20.0)

        now[0] = 110.0
        self.assertAlmostEqual(limiter.retry_after(), 10.0)

        now[0] = 121.0
        self.assertEqual(limiter.retry_after(), 0.0)
        self.assertEqual(limiter.failure_count, 0)

        limiter.record_failure()
        limiter.record_success()
        self.assertEqual(limiter.failure_count, 0)

    def test_classify_command_tiers(self) -> None:
        self.assertEqual(classify_command("what time is it")[0], PermissionTier.READ_ONLY)
        self.assertEqual(classify_command("preview organize downloads")[0], PermissionTier.READ_ONLY)
        self.assertEqual(classify_command("organize downloads")[0], PermissionTier.SAFE_ACTION)
        self.assertEqual(classify_command("undo last organize")[0], PermissionTier.SAFE_ACTION)
        self.assertEqual(classify_command("open notepad")[0], PermissionTier.SAFE_ACTION)
        self.assertEqual(classify_command("type hello")[0], PermissionTier.INPUT_AUTOMATION)
        self.assertEqual(classify_command("open notepad and type hi")[0], PermissionTier.INPUT_AUTOMATION)
        self.assertEqual(classify_command("open cmd")[0], PermissionTier.HIGH_RISK_SHELL)
        self.assertEqual(classify_command("open powershell and type dir")[0], PermissionTier.HIGH_RISK_SHELL)
        self.assertEqual(classify_command("hello", dictation_mode=True)[0], PermissionTier.INPUT_AUTOMATION)
        self.assertEqual(classify_command("stop dictation", dictation_mode=True)[0], PermissionTier.READ_ONLY)

    def test_device_registration_auth_and_revocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            devices_file = Path(tmp) / "devices.json"
            mgr = DeviceAuthManager(devices_file=devices_file)
            record, token = mgr.register_device("Pixel 8", frozenset({PermissionTier.READ_ONLY}))

            # Token is never persisted in plaintext
            raw_text = devices_file.read_text(encoding="utf-8")
            self.assertNotIn(token, raw_text)
            self.assertIn("scrypt$", raw_text)

            authed = mgr.authenticate_token(token)
            self.assertIsNotNone(authed)
            assert authed is not None
            self.assertEqual(authed.device_id, record.device_id)
            self.assertIsNone(mgr.authenticate_token("wrong-token"))

            # Reload from disk and revoke
            mgr2 = DeviceAuthManager(devices_file=devices_file)
            self.assertTrue(mgr2.revoke_device(record.device_id))
            self.assertIsNone(mgr2.authenticate_token(token))
            revoked_record = mgr2.get_device(record.device_id)
            self.assertIsNotNone(revoked_record)
            self.assertEqual(mgr2.resolve_tiers_for_source("remote", device=revoked_record), frozenset())


class TestCommandService(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.audit_log = self.root / "audit.log"
        self.work_dir = self.root / "folder"
        self.work_dir.mkdir()
        (self.work_dir / "doc.txt").write_text("hello", encoding="utf-8")
        self.now = [0.0]
        self.limiter = UnlockRateLimiter(max_attempts=2, lockout_seconds=30.0, clock=lambda: self.now[0])
        self.guard = SecurityGuard(audit_log=self.audit_log, pin="2468", rate_limiter=self.limiter)
        self.automation = FakeAutomation()
        self.organizer = FolderOrganizer(history_dir=self.root / "history", guard=self.guard)
        self.brain = RuleBrain(
            organizer=self.organizer,
            guard=self.guard,
            automation=self.automation,  # type: ignore[arg-type]
            auto_confirm=False,
        )
        self.device_auth = DeviceAuthManager(devices_file=self.root / "devices.json")
        self.service = CommandService(brain=self.brain, device_auth=self.device_auth)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_structured_execution_and_audit_metadata(self) -> None:
        res = self.service.execute(CommandRequest(text="hello", source="local_hud", device_id="dev_test"))
        self.assertTrue(res.allowed)
        self.assertEqual(res.source, "local_hud")
        self.assertEqual(res.tier, PermissionTier.READ_ONLY.value)
        self.assertTrue(res.request_id.startswith("req_"))
        self.assertIn("Jarvis", res.reply)

        audit = self.service.recent_audit(limit=5)
        self.assertEqual(audit[0]["source"], "local_hud")
        self.assertEqual(audit[0]["device_id"], "dev_test")
        self.assertEqual(audit[0]["tier"], PermissionTier.READ_ONLY.value)
        self.assertEqual(audit[0]["request_id"], res.request_id)

    def test_high_risk_shell_blocked_for_local_hud_and_remote(self) -> None:
        self.assertTrue(self.service.execute(CommandRequest(text="unlock 2468", source="cli")).allowed)

        for src in ("local_hud", "remote"):
            blocked = self.service.execute(CommandRequest(text="open powershell", source=src))
            self.assertFalse(blocked.allowed)
            self.assertEqual(blocked.denied_reason, "insufficient_permission")
            self.assertEqual(blocked.tier, PermissionTier.HIGH_RISK_SHELL.value)
        self.assertEqual(self.automation.opened_apps, [])

    def test_rate_limited_unlock_via_command_service(self) -> None:
        bad1 = self.service.execute(CommandRequest(text="unlock 0000", source="local_hud"))
        self.assertTrue(bad1.allowed)
        self.assertIn("Invalid PIN", bad1.reply)

        bad2 = self.service.execute(CommandRequest(text="unlock 1111", source="local_hud"))
        self.assertFalse(bad2.allowed)
        self.assertTrue(bad2.rate_limited)
        self.assertEqual(bad2.denied_reason, "rate_limited")

        # Even the right PIN is blocked while cooldown is active
        blocked_valid = self.service.execute(CommandRequest(text="unlock 2468", source="local_hud"))
        self.assertFalse(blocked_valid.allowed)
        self.assertTrue(blocked_valid.rate_limited)
        self.assertTrue(self.guard.locked)

        # Advance clock past cooldown
        self.now[0] = 31.0
        ok = self.service.execute(CommandRequest(text="unlock 2468", source="local_hud"))
        self.assertTrue(ok.allowed)
        self.assertFalse(self.guard.locked)

    def test_organizer_confirmation_and_undo_through_service(self) -> None:
        self.service.execute(CommandRequest(text="unlock 2468", source="cli"))
        preview = self.service.execute(CommandRequest(text=f"organize {self.work_dir}", source="cli"))
        self.assertIn("confirm", preview.reply.lower())
        self.assertTrue(preview.status["pending_confirmation"])
        self.assertTrue((self.work_dir / "doc.txt").exists())

        confirmed = self.service.execute(CommandRequest(text="confirm", source="cli"))
        self.assertIn("Moved 1 file(s)", confirmed.reply)
        self.assertTrue((self.work_dir / "Documents" / "doc.txt").exists())

        undone = self.service.execute(CommandRequest(text="undo last organize", source="cli"))
        self.assertIn("Restored 1 file(s)", undone.reply)
        self.assertTrue((self.work_dir / "doc.txt").exists())


class TestHardenedUiServer(unittest.TestCase):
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
        self.hub = JarvisHub(
            service=self.service,
            listener=Listener(voice_mode=False),
            speaker=Speaker(enabled=False),
        )
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.hub))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def _post_raw(self, path: str, data: bytes, headers: dict[str, str] | None = None):
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=req_headers,
            method="POST",
        )
        return urllib.request.urlopen(req)

    def test_static_query_string_and_security_headers(self) -> None:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/?source=pwa") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("J.A.R.V.I.S.", resp.read().decode("utf-8"))

        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/status") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            status = json.loads(resp.read().decode("utf-8"))
            self.assertIn("pending_confirmation", status)

    def test_rejects_invalid_json_and_oversized_body_and_bad_types(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_raw("/api/command", b"{not-json")
        self.assertEqual(ctx.exception.code, 400)

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_raw("/api/command", json.dumps({"text": 123}).encode("utf-8"))
        self.assertEqual(ctx.exception.code, 400)

        oversized = json.dumps({"text": "a" * (MAX_BODY_BYTES + 100)}).encode("utf-8")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_raw("/api/command", oversized)
        self.assertEqual(ctx.exception.code, 413)

    def test_rejects_foreign_origin_and_blocks_high_risk_shell(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_raw(
                "/api/command",
                json.dumps({"text": "hello"}).encode("utf-8"),
                headers={"Origin": "https://evil.example.com"},
            )
        self.assertEqual(ctx.exception.code, 403)

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_raw(
                "/api/command",
                json.dumps({"text": "open cmd"}).encode("utf-8"),
            )
        self.assertEqual(ctx.exception.code, 403)
        self.assertEqual(self.automation.opened_apps, [])


class TestMainCliIntegration(unittest.TestCase):
    def test_voice_and_text_flags_are_mutually_exclusive(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = jarvis_main.main(["--voice", "--text"])
        self.assertEqual(code, 2)
        self.assertIn("cannot be used together", stderr.getvalue())

    def test_once_mode_routes_through_command_service(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            code = jarvis_main.main(["--silent", "--once", "hello"])
        self.assertEqual(code, 0)
        self.assertIn("Jarvis", stdout.getvalue())

    def test_voice_flag_passes_voice_mode_true(self) -> None:
        captured: dict[str, object] = {}

        class FakeListener:
            def __init__(self, voice_mode: bool = False, **kwargs) -> None:
                captured["voice_mode"] = voice_mode
                self.voice_mode = False

            def listen(self, require_wake_word: bool = False):
                return None

        with patch.object(jarvis_main, "Listener", FakeListener):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                code = jarvis_main.main(["--voice", "--silent"])
        self.assertEqual(code, 0)
        self.assertTrue(captured["voice_mode"])


if __name__ == "__main__":
    unittest.main()
