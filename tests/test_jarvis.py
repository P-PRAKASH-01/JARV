"""Unit tests for Jarvis folder organizer and rule-based brain."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from jarvis.brain.rule_brain import RuleBrain
from jarvis.security.guard import SecurityError, SecurityGuard
from jarvis.skills.organizer import FolderOrganizer


class TestFolderOrganizer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.work_dir = self.root / "messy"
        self.work_dir.mkdir()
        self.history_dir = self.root / "history"
        self.organizer = FolderOrganizer(history_dir=self.history_dir)

        (self.work_dir / "photo.png").write_text("img", encoding="utf-8")
        (self.work_dir / "notes.pdf").write_text("pdf", encoding="utf-8")
        (self.work_dir / "script.py").write_text("print(1)", encoding="utf-8")
        (self.work_dir / "random.xyz").write_text("other", encoding="utf-8")
        (self.work_dir / ".hidden").write_text("secret", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_dry_run_does_not_move_files(self) -> None:
        result = self.organizer.organize(self.work_dir, dry_run=True)
        self.assertEqual(len(result.moves), 4)
        self.assertTrue((self.work_dir / "photo.png").exists())
        self.assertFalse((self.work_dir / "Images").exists())
        self.assertIn("[Dry Run]", result.summary)

    def test_organize_and_undo(self) -> None:
        result = self.organizer.organize(self.work_dir, dry_run=False)
        self.assertEqual(len(result.moves), 4)
        self.assertTrue((self.work_dir / "Images" / "photo.png").exists())
        self.assertTrue((self.work_dir / "Documents" / "notes.pdf").exists())
        self.assertTrue((self.work_dir / "Code" / "script.py").exists())
        self.assertTrue((self.work_dir / "Others" / "random.xyz").exists())
        self.assertTrue((self.work_dir / ".hidden").exists())

        undo_result = self.organizer.undo_last()
        self.assertEqual(len(undo_result.moves), 4)
        self.assertTrue((self.work_dir / "photo.png").exists())
        self.assertTrue((self.work_dir / "notes.pdf").exists())
        self.assertFalse((self.work_dir / "Images").exists())

    def test_collision_renaming(self) -> None:
        (self.work_dir / "Documents").mkdir()
        (self.work_dir / "Documents" / "notes.pdf").write_text("existing", encoding="utf-8")

        result = self.organizer.organize(self.work_dir, dry_run=False)
        self.assertEqual(len(result.moves), 4)
        self.assertTrue((self.work_dir / "Documents" / "notes (1).pdf").exists())


class TestRuleBrain(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.work_dir = self.root / "target"
        self.work_dir.mkdir()
        (self.work_dir / "song.mp3").write_text("mp3", encoding="utf-8")
        self.organizer = FolderOrganizer(history_dir=self.root / "history")
        self.guard = SecurityGuard(audit_log=self.root / "audit.log")
        self.brain = RuleBrain(organizer=self.organizer, guard=self.guard, auto_confirm=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_greetings_and_help_and_exit(self) -> None:
        self.assertIn("Jarvis", self.brain.process("hello").reply)
        self.assertIn("Organize folders", self.brain.process("help").reply)
        exit_resp = self.brain.process("exit")
        self.assertTrue(exit_resp.should_exit)

    def test_preview_organize_and_undo_commands(self) -> None:
        preview = self.brain.process(f"preview organize {self.work_dir}")
        self.assertIn("[Dry Run]", preview.reply)
        self.assertTrue((self.work_dir / "song.mp3").exists())

        actual = self.brain.process(f"organize {self.work_dir}")
        self.assertIn("Moved 1 file(s)", actual.reply)
        self.assertTrue((self.work_dir / "Audio" / "song.mp3").exists())

        undone = self.brain.process("undo last organize")
        self.assertIn("Restored 1 file(s)", undone.reply)
        self.assertTrue((self.work_dir / "song.mp3").exists())


class TestSecurityGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.audit_log = self.root / "audit.log"
        self.guard = SecurityGuard(audit_log=self.audit_log, pin="1234")
        self.organizer = FolderOrganizer(history_dir=self.root / "history", guard=self.guard)
        self.brain = RuleBrain(organizer=self.organizer, guard=self.guard, auto_confirm=False)
        self.work_dir = self.root / "safe_folder"
        self.work_dir.mkdir()
        (self.work_dir / "doc.txt").write_text("hi", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_blocks_protected_and_home_paths(self) -> None:
        ssh_dir = self.root / ".ssh"
        ssh_dir.mkdir()
        with self.assertRaises(SecurityError):
            self.guard.validate_organize_target(ssh_dir)
        with self.assertRaises(SecurityError):
            self.guard.validate_organize_target(Path.home())

    def test_pin_lock_and_confirmation_flow(self) -> None:
        # Locked on startup because pin="1234"
        blocked = self.brain.process(f"organize {self.work_dir}")
        self.assertIn("locked", blocked.reply.lower())

        bad_unlock = self.brain.process("unlock 0000")
        self.assertIn("Invalid PIN", bad_unlock.reply)

        good_unlock = self.brain.process("unlock 1234")
        self.assertIn("unlocked", good_unlock.reply.lower())

        # Confirmation required when auto_confirm=False
        prompt = self.brain.process(f"organize {self.work_dir}")
        self.assertIn("confirm", prompt.reply.lower())
        self.assertTrue((self.work_dir / "doc.txt").exists())

        confirmed = self.brain.process("confirm")
        self.assertIn("Moved 1 file(s)", confirmed.reply)
        self.assertTrue((self.work_dir / "Documents" / "doc.txt").exists())

        # Audit log recorded structured JSON lines
        lines = [json.loads(line) for line in self.audit_log.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(entry["action"] == "organize.run" and entry["allowed"] for entry in lines))


class FakeAutomation:
    def __init__(self) -> None:
        self.opened_apps: list[str] = []
        self.typed: list[str] = []
        self.pressed: list[str] = []

    def open_folder(self, folder: Path) -> None:
        pass

    def open_app(self, app_name: str):
        key = app_name.strip().lower()
        if key in {"notepad", "chrome", "vscode"}:
            self.opened_apps.append(key)
            return key
        return None

    def type_text(self, text: str, delay_before: float = 0.0) -> None:
        self.typed.append(text)

    def press_key(self, key_name: str) -> bool:
        if key_name in {"enter", "tab", "select all", "copy", "paste", "save"}:
            self.pressed.append(key_name)
            return True
        return False


class TestAutomationAndDictation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.guard = SecurityGuard(audit_log=self.root / "audit.log")
        self.automation = FakeAutomation()
        self.brain = RuleBrain(
            organizer=FolderOrganizer(history_dir=self.root / "history", guard=self.guard),
            guard=self.guard,
            automation=self.automation,  # type: ignore[arg-type]
            auto_confirm=True,
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_open_and_type_command(self) -> None:
        resp = self.brain.process("open notepad and type Hello Jarvis")
        self.assertIn("Opened notepad", resp.reply)
        self.assertEqual(self.automation.opened_apps, ["notepad"])
        self.assertEqual(self.automation.typed, ["Hello Jarvis"])

    def test_dictation_mode_flow(self) -> None:
        start = self.brain.process("start dictation")
        self.assertIn("Dictation mode active", start.reply)
        self.assertTrue(self.brain.dictation_mode)

        self.brain.process("First sentence")
        self.brain.process("new line")
        self.brain.process("Second sentence")
        stop = self.brain.process("stop dictation")

        self.assertIn("Dictation stopped", stop.reply)
        self.assertFalse(self.brain.dictation_mode)
        self.assertEqual(self.automation.typed, ["First sentence ", "Second sentence "])
        self.assertEqual(self.automation.pressed, ["enter"])

    def test_locked_blocks_typing_and_dictation(self) -> None:
        self.guard.set_pin("9999")
        self.guard.lock()
        self.assertIn("locked", self.brain.process("type secret").reply.lower())
        self.assertIn("locked", self.brain.process("start dictation").reply.lower())
        self.assertEqual(self.automation.typed, [])


class TestHudServer(unittest.TestCase):
    def test_hud_routes_and_command_api(self) -> None:
        import threading
        import urllib.request
        from http.server import ThreadingHTTPServer

        from jarvis.voice.listener import Listener
        from jarvis.voice.speaker import Speaker
        from ui_server import JarvisHub, make_handler

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            guard = SecurityGuard(audit_log=root / "audit.log")
            brain = RuleBrain(
                organizer=FolderOrganizer(history_dir=root / "history", guard=guard),
                guard=guard,
                automation=FakeAutomation(),  # type: ignore[arg-type]
            )
            hub = JarvisHub(
                brain=brain,
                listener=Listener(voice_mode=False),
                speaker=Speaker(enabled=False),
            )
            server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub))
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("J.A.R.V.I.S.", resp.read().decode("utf-8"))

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/manifest.webmanifest") as resp:
                    self.assertEqual(resp.status, 200)
                    manifest = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(manifest["display"], "standalone")

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/sw.js") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("CACHE_NAME", resp.read().decode("utf-8"))

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/icon.svg") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("<svg", resp.read().decode("utf-8"))

                for icon_name in ("icon-192.png", "icon-512.png"):
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/{icon_name}") as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertTrue(resp.read().startswith(b"\x89PNG"))

                app_js = (Path(__file__).resolve().parents[1] / "jarvis" / "ui" / "app.js").read_text(encoding="utf-8")
                self.assertNotIn("/api/", app_js)
                self.assertIn("whisper-tiny.en", app_js)

                vercel_cfg = json.loads(
                    (Path(__file__).resolve().parents[1] / "vercel.json").read_text(encoding="utf-8")
                )
                self.assertEqual(vercel_cfg["outputDirectory"], "jarvis/ui")

                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status") as resp:
                    status = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(status["locked"])

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/command",
                    data=json.dumps({"text": "hello", "speak": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertIn("Jarvis", data["reply"])
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
