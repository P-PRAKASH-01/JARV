"""Phase 3 tests for in-memory audio buffering, WSS audio protocol, and Push-to-Talk flow."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import ssl
import tempfile
import time
import unittest
import wave
from pathlib import Path

from jarvis.agent.service import CommandService
from jarvis.brain.rule_brain import RuleBrain
from jarvis.connection.lan_server import LanCompanionServer
from jarvis.connection.pairing import PairingManager
from jarvis.connection.protocol import validate_ws_message
from jarvis.connection.tls import ensure_local_tls_material
from jarvis.security.device_auth import DeviceAuthManager, PermissionTier
from jarvis.security.guard import SecurityGuard
from jarvis.voice.audio_receiver import AudioStreamManager, pcm_to_wav_bytes


class _FakeAutomation:
    def __init__(self) -> None:
        self.opened_apps: list[str] = []

    def open_app(self, app_name: str) -> str:
        self.opened_apps.append(app_name)
        return f"Opening {app_name}."

    def open_folder(self, path: str) -> str:
        return f"Opening folder {path}."


class TestAudioReceiver(unittest.TestCase):
    def test_pcm_to_wav_bytes_round_trip(self) -> None:
        pcm = b"\x00\x01" * 1600
        wav = pcm_to_wav_bytes(pcm, sample_rate=16000)
        with wave.open(io.BytesIO(wav), "rb") as wf:
            self.assertEqual(wf.getnchannels(), 1)
            self.assertEqual(wf.getsampwidth(), 2)
            self.assertEqual(wf.getframerate(), 16000)
            self.assertEqual(wf.readframes(1600), pcm)

    def test_stream_lifecycle_and_validation(self) -> None:
        now = [100.0]
        mgr = AudioStreamManager(
            max_utterance_bytes=16,
            max_chunk_bytes=8,
            idle_timeout_seconds=10.0,
            clock=lambda: now[0],
        )

        ok, err = mgr.start_stream("dev1", "s1", sample_rate=8000)
        self.assertFalse(ok)
        self.assertEqual(err, "unsupported_sample_rate")

        ok, err = mgr.start_stream("dev1", "s1")
        self.assertTrue(ok)
        self.assertIsNone(err)

        # Invalid base64
        ok, err = mgr.append_chunk("dev1", "s1", 0, "!!!not-base64!!!")
        self.assertFalse(ok)
        self.assertEqual(err, "invalid_base64_audio")

        # Misaligned 16-bit PCM (odd byte count)
        ok, err = mgr.append_chunk("dev1", "s1", 0, base64.b64encode(b"\x01\x02\x03").decode())
        self.assertFalse(ok)
        self.assertEqual(err, "misaligned_pcm_chunk")

        # Out-of-order seq
        chunk = base64.b64encode(b"\x00\x01" * 4).decode()
        ok, err = mgr.append_chunk("dev1", "s1", 1, chunk)
        self.assertFalse(ok)
        self.assertEqual(err, "out_of_order_chunk")

        # Valid chunks
        self.assertEqual(mgr.append_chunk("dev1", "s1", 0, chunk), (True, None))
        self.assertEqual(mgr.append_chunk("dev1", "s1", 1, chunk), (True, None))

        # Exceeds max utterance bytes (16) -> drops session
        ok, err = mgr.append_chunk("dev1", "s1", 2, chunk)
        self.assertFalse(ok)
        self.assertEqual(err, "audio_too_long")
        self.assertEqual(mgr.active_stream_count(), 0)

        # Happy finish
        mgr.start_stream("dev1", "s2")
        mgr.append_chunk("dev1", "s2", 0, chunk)
        pcm, sr, err = mgr.finish_stream("dev1", "s2")
        self.assertIsNone(err)
        self.assertEqual(sr, 16000)
        self.assertEqual(pcm, b"\x00\x01" * 4)

        # Idle timeout
        mgr.start_stream("dev1", "s3")
        mgr.append_chunk("dev1", "s3", 0, chunk)
        now[0] += 15.0
        pcm, _, err = mgr.finish_stream("dev1", "s3")
        self.assertIsNone(pcm)
        self.assertEqual(err, "stream_timed_out")

    def test_validate_ws_audio_messages(self) -> None:
        msg, err = validate_ws_message(
            {
                "v": 1,
                "type": "audio_start",
                "id": "a1",
                "stream_id": "s1",
                "ts": time.time(),
                "nonce": "nonce_123456",
                "sample_rate": 16000,
                "channels": 1,
                "format": "pcm_s16le",
            }
        )
        self.assertIsNone(err)
        self.assertEqual(msg["type"], "audio_start")

        msg, err = validate_ws_message(
            {"v": 1, "type": "audio_chunk", "id": "c1", "stream_id": "s1", "seq": 0, "data": "AAAA"}
        )
        self.assertIsNone(err)
        self.assertEqual(msg["seq"], 0)

        msg, err = validate_ws_message(
            {
                "v": 1,
                "type": "audio_end",
                "id": "e1",
                "stream_id": "s1",
                "ts": time.time(),
                "nonce": "nonce_654321",
                "speak": True,
            }
        )
        self.assertIsNone(err)
        self.assertTrue(msg["speak"])

        msg, err = validate_ws_message({"v": 1, "type": "audio_cancel", "id": "x1", "stream_id": "s1"})
        self.assertIsNone(err)
        self.assertEqual(msg["type"], "audio_cancel")

        _, err = validate_ws_message(
            {"v": 1, "type": "audio_chunk", "id": "c2", "stream_id": "s1", "seq": -1, "data": "AAAA"}
        )
        self.assertEqual(err, "invalid_seq")


class TestPushToTalkEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.automation = _FakeAutomation()
        self.spoken: list[str] = []
        self.transcribed_texts: list[str] = []
        self.next_transcript = "open notepad"

        guard = SecurityGuard(audit_log=self.root / "audit.log")
        brain = RuleBrain(guard=guard, automation=self.automation)  # type: ignore[arg-type]
        self.device_auth = DeviceAuthManager(devices_file=self.root / "devices.json")
        self.service = CommandService(brain=brain, device_auth=self.device_auth)
        self.pm = PairingManager(device_auth=self.device_auth, desktop_name="Test PC")
        self.tls = ensure_local_tls_material(tls_dir=self.root / "tls", lan_ip="127.0.0.1")

        def fake_transcriber(pcm: bytes, sr: int) -> str:
            self.assertEqual(sr, 16000)
            self.assertGreater(len(pcm), 0)
            self.transcribed_texts.append(self.next_transcript)
            return self.next_transcript

        self.lan = LanCompanionServer(
            service=self.service,
            pairing_manager=self.pm,
            bind_host="127.0.0.1",
            https_port=0,
            ws_port=0,
            tls_material=self.tls,
            transcriber=fake_transcriber,
            on_speak=self.spoken.append,
        )
        self.lan.start()
        self.client_ssl = ssl.create_default_context(cafile=str(self.tls.ca_cert_path))

    def tearDown(self) -> None:
        self.lan.stop()
        self.tmp.cleanup()

    def test_wss_push_to_talk_transcribes_and_enforces_tiers(self) -> None:
        _, token = self.device_auth.register_device(
            "VoicePhone",
            frozenset({PermissionTier.READ_ONLY, PermissionTier.SAFE_ACTION}),
        )
        chunk_b64 = base64.b64encode(b"\x10\x00" * 512).decode()

        async def run_flow() -> None:
            import websockets

            uri = f"wss://127.0.0.1:{self.lan.ws_port}/v1/ws"
            async with websockets.connect(uri, ssl=self.client_ssl) as ws:
                await ws.send(json.dumps({"v": 1, "type": "auth", "token": token}))
                auth_ok = json.loads(await ws.recv())
                self.assertEqual(auth_ok["type"], "auth_ok")

                # 1. Allowed voice command (open notepad with SAFE_ACTION) + speak on laptop
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_start",
                            "id": "st1",
                            "stream_id": "utt1",
                            "ts": time.time(),
                            "nonce": "nonce_start_001",
                            "sample_rate": 16000,
                            "channels": 1,
                            "format": "pcm_s16le",
                        }
                    )
                )
                ack = json.loads(await ws.recv())
                self.assertEqual(ack["type"], "audio_ack")
                self.assertEqual(ack["status"], "recording")

                await ws.send(
                    json.dumps(
                        {"v": 1, "type": "audio_chunk", "id": "ch0", "stream_id": "utt1", "seq": 0, "data": chunk_b64}
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_end",
                            "id": "en1",
                            "stream_id": "utt1",
                            "ts": time.time(),
                            "nonce": "nonce_end_001",
                            "speak": True,
                        }
                    )
                )
                tr = json.loads(await ws.recv())
                self.assertEqual(tr["type"], "transcript")
                self.assertEqual(tr["text"], "open notepad")
                res = json.loads(await ws.recv())
                self.assertEqual(res["type"], "result")
                self.assertTrue(res["allowed"])
                self.assertEqual(res["heard"], "open notepad")

                # 2. High-risk shell still denied over voice
                self.next_transcript = "open cmd"
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_start",
                            "id": "st2",
                            "stream_id": "utt2",
                            "ts": time.time(),
                            "nonce": "nonce_start_002",
                            "sample_rate": 16000,
                            "channels": 1,
                            "format": "pcm_s16le",
                        }
                    )
                )
                self.assertEqual(json.loads(await ws.recv())["status"], "recording")
                await ws.send(
                    json.dumps(
                        {"v": 1, "type": "audio_chunk", "id": "ch1", "stream_id": "utt2", "seq": 0, "data": chunk_b64}
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_end",
                            "id": "en2",
                            "stream_id": "utt2",
                            "ts": time.time(),
                            "nonce": "nonce_end_002",
                            "speak": False,
                        }
                    )
                )
                self.assertEqual(json.loads(await ws.recv())["text"], "open cmd")
                denied = json.loads(await ws.recv())
                self.assertFalse(denied["allowed"])
                self.assertEqual(denied["denied_reason"], "insufficient_permission")

                # 3. Cancelled utterance does not transcribe
                count_before = len(self.transcribed_texts)
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_start",
                            "id": "st3",
                            "stream_id": "utt3",
                            "ts": time.time(),
                            "nonce": "nonce_start_003",
                        }
                    )
                )
                self.assertEqual(json.loads(await ws.recv())["status"], "recording")
                await ws.send(
                    json.dumps({"v": 1, "type": "audio_cancel", "id": "ca3", "stream_id": "utt3"})
                )
                self.assertEqual(json.loads(await ws.recv())["status"], "cancelled")
                self.assertEqual(len(self.transcribed_texts), count_before)

                # 4. Empty transcript gives friendly message
                self.next_transcript = "   "
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_start",
                            "id": "st4",
                            "stream_id": "utt4",
                            "ts": time.time(),
                            "nonce": "nonce_start_004",
                        }
                    )
                )
                self.assertEqual(json.loads(await ws.recv())["status"], "recording")
                await ws.send(
                    json.dumps(
                        {"v": 1, "type": "audio_chunk", "id": "ch4", "stream_id": "utt4", "seq": 0, "data": chunk_b64}
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "v": 1,
                            "type": "audio_end",
                            "id": "en4",
                            "stream_id": "utt4",
                            "ts": time.time(),
                            "nonce": "nonce_end_004",
                        }
                    )
                )
                self.assertEqual(json.loads(await ws.recv())["text"], "")
                empty_res = json.loads(await ws.recv())
                self.assertIn("Didn't catch that", empty_res["reply"])

        asyncio.run(run_flow())
        self.assertEqual(self.automation.opened_apps, ["notepad"])
        self.assertTrue(self.spoken)

    def test_companion_ui_contains_ptt_controls(self) -> None:
        comp_dir = Path(__file__).resolve().parents[1] / "jarvis" / "ui" / "companion"
        html = (comp_dir / "index.html").read_text(encoding="utf-8")
        js = (comp_dir / "companion.js").read_text(encoding="utf-8")
        self.assertIn('id="pttBtn"', html)
        self.assertIn('id="micMeterFill"', html)
        self.assertIn("audio_start", js)
        self.assertIn("audio_chunk", js)
        self.assertIn("audio_end", js)

    def test_type_text_sends_characters_sequentially(self) -> None:
        from unittest.mock import patch
        from jarvis.skills.automation import DesktopAutomation

        sent_batches: list[int] = []
        with patch("jarvis.skills.automation._send_inputs", side_effect=lambda evs: sent_batches.append(len(evs))):
            DesktopAutomation().type_text("hi\n!", char_delay=0.0)
        # 4 chars -> 4 separate calls, each with key-down + key-up (2 events)
        self.assertEqual(sent_batches, [2, 2, 2, 2])


if __name__ == "__main__":
    unittest.main()
