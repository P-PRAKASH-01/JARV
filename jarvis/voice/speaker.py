"""Text-to-speech output for Jarvis with pyttsx3 and Windows SAPI fallback."""

from __future__ import annotations

import os
import platform
import subprocess


class Speaker:
    """Speaks text aloud using pyttsx3, Windows SAPI, or silent console fallback."""

    def __init__(self, enabled: bool = True, rate: int = 185) -> None:
        self.enabled = enabled
        self._engine = None
        self._backend = "print"

        if not enabled:
            return

        try:
            import pyttsx3  # type: ignore

            engine = pyttsx3.init()
            engine.setProperty("rate", rate)
            self._engine = engine
            self._backend = "pyttsx3"
        except Exception:
            if platform.system() == "Windows":
                self._backend = "sapi"

    @property
    def backend(self) -> str:
        return self._backend

    def speak(self, text: str) -> None:
        """Print Jarvis's reply and speak it aloud if voice output is enabled."""
        print(f"Jarvis: {text}")
        if not self.enabled or not text.strip():
            return

        if self._backend == "pyttsx3" and self._engine is not None:
            try:
                self._engine.say(text)
                self._engine.runAndWait()
                return
            except Exception:
                pass

        if self._backend == "sapi":
            ps_cmd = (
                "Add-Type -AssemblyName System.Speech; "
                "$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
                "$synth.Speak($env:JARVIS_SPEAK_TEXT)"
            )
            env = os.environ.copy()
            env["JARVIS_SPEAK_TEXT"] = text
            try:
                subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_cmd],
                    check=False,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass
