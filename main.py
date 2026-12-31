"""Entry point for the Jarvis Desktop Voice & System Assistant."""

from __future__ import annotations

import argparse
import os
import sys

from jarvis.agent.service import CommandRequest, CommandService
from jarvis.brain.rule_brain import RuleBrain
from jarvis.security.device_auth import DeviceAuthManager
from jarvis.security.guard import SecurityGuard
from jarvis.voice.listener import Listener
from jarvis.voice.speaker import Speaker


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Jarvis Desktop Voice & System Assistant")
    parser.add_argument(
        "--voice",
        action="store_true",
        help="Enable microphone voice input (default when microphone packages are installed).",
    )
    parser.add_argument(
        "--text",
        action="store_true",
        help="Force keyboard text input instead of microphone voice input.",
    )
    parser.add_argument(
        "--wake-word",
        default="",
        help="Optional wake word required before commands (e.g. 'jarvis').",
    )
    parser.add_argument(
        "--stt",
        choices=["auto", "whisper", "google"],
        default="auto",
        help="Speech-to-text backend ('auto' uses local Whisper if installed, else Google).",
    )
    parser.add_argument(
        "--whisper-model",
        default="base.en",
        help="Whisper model size when using local Whisper (e.g. 'tiny.en', 'base.en', 'small.en').",
    )
    parser.add_argument(
        "--silent",
        action="store_true",
        help="Disable spoken TTS output (print responses only).",
    )
    parser.add_argument(
        "--pin",
        default=os.environ.get("JARVIS_PIN", ""),
        help="Optional PIN/passphrase to lock sensitive actions on startup (or set JARVIS_PIN).",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip interactive confirmation before organizing a folder.",
    )
    parser.add_argument(
        "--ui",
        action="store_true",
        help="Launch the J.A.R.V.I.S. web HUD frontend in your browser.",
    )
    parser.add_argument(
        "--lan",
        action="store_true",
        help="Enable opt-in TLS-only LAN companion server for paired Android devices (off by default).",
    )
    parser.add_argument(
        "--lan-port",
        type=int,
        default=8766,
        help="HTTPS port for the LAN companion server when --lan is enabled (default: 8766).",
    )
    parser.add_argument(
        "--ws-port",
        type=int,
        default=8767,
        help="WSS port for the LAN companion server when --lan is enabled (default: 8767).",
    )
    parser.add_argument(
        "--once",
        type=str,
        default=None,
        help="Run a single command and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.voice and args.text:
        print("Error: --voice and --text cannot be used together.", file=sys.stderr)
        return 2

    if args.ui:
        from ui_server import serve_ui

        serve_ui(
            pin=args.pin or None,
            enable_lan=args.lan,
            lan_port=args.lan_port,
            ws_port=args.ws_port,
        )
        return 0

    guard = SecurityGuard(pin=args.pin or None)
    device_auth = DeviceAuthManager()
    brain = RuleBrain(guard=guard, auto_confirm=args.yes)
    service = CommandService(brain=brain, device_auth=device_auth)
    speaker = Speaker(enabled=not args.silent)

    if args.once is not None:
        result = service.execute(CommandRequest(text=args.once, source="cli", speak=not args.silent))
        speaker.speak(result.reply)
        return 0

    use_voice = True if args.voice else not args.text
    listener = Listener(
        voice_mode=use_voice,
        wake_word=args.wake_word or "jarvis",
        stt_backend=args.stt,
        whisper_model=args.whisper_model,
    )
    require_wake = bool(args.wake_word)

    mode_label = "voice" if listener.voice_mode else "text"
    speaker.speak(f"Jarvis online in {mode_label} mode. Say or type 'help' to see available commands.")

    while True:
        user_text = listener.listen(require_wake_word=require_wake)
        if user_text is None:
            speaker.speak("Goodbye.")
            break
        if not user_text:
            continue

        cmd_source = "voice" if listener.voice_mode else "cli"
        result = service.execute(
            CommandRequest(text=user_text, source=cmd_source, speak=not args.silent)
        )
        speaker.speak(result.reply)
        if result.should_exit:
            break

    return 0


if __name__ == "__main__":
    sys.exit(main())
