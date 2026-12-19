"""Voice and text input listener for Jarvis with wake-word support."""

from __future__ import annotations

from typing import Optional


class Listener:
    """Listens via microphone (SpeechRecognition) or falls back to keyboard input."""

    def __init__(
        self,
        voice_mode: bool = False,
        wake_word: str = "jarvis",
        language: str = "en-US",
        listen_timeout: int = 8,
        phrase_time_limit: int = 20,
        pause_threshold: float = 1.0,
    ) -> None:
        self.wake_word = wake_word.lower().strip()
        self.voice_mode = voice_mode
        self.language = language
        self.listen_timeout = listen_timeout
        self.phrase_time_limit = phrase_time_limit
        self._recognizer = None
        self._microphone = None

        if voice_mode:
            try:
                import speech_recognition as sr  # type: ignore

                self._recognizer = sr.Recognizer()
                self._recognizer.dynamic_energy_threshold = True
                self._recognizer.dynamic_energy_adjustment_damping = 0.15
                self._recognizer.dynamic_energy_adjustment_ratio = 1.5
                self._recognizer.pause_threshold = pause_threshold
                self._recognizer.non_speaking_duration = 0.5
                self._recognizer.phrase_threshold = 0.25
                self._microphone = sr.Microphone()
                with self._microphone as source:
                    print("[Voice] Calibrating microphone for ambient noise...")
                    self._recognizer.adjust_for_ambient_noise(source, duration=0.8)
            except Exception as exc:
                print(
                    f"[Notice] Microphone voice input unavailable ({exc}). "
                    "Falling back to text mode."
                )
                self.voice_mode = False

    def listen(self, require_wake_word: bool = False) -> Optional[str]:
        """Capture a command string from mic or stdin. Returns None on EOF/silence."""
        if self.voice_mode and self._recognizer is not None and self._microphone is not None:
            raw = self._listen_mic()
        else:
            raw = self._listen_text()

        if raw is None:
            return None

        cleaned = raw.strip()
        if not cleaned:
            return ""

        if require_wake_word and self.wake_word:
            lowered = cleaned.lower()
            if not lowered.startswith(self.wake_word):
                return ""
            cleaned = cleaned[len(self.wake_word) :].lstrip(" ,:;")

        return cleaned

    def _listen_text(self) -> Optional[str]:
        try:
            return input("You: ")
        except (EOFError, KeyboardInterrupt):
            return None

    def _listen_mic(self) -> Optional[str]:
        import speech_recognition as sr  # type: ignore

        assert self._recognizer is not None and self._microphone is not None
        with self._microphone as source:
            print("Listening...")
            try:
                audio = self._recognizer.listen(
                    source,
                    timeout=self.listen_timeout,
                    phrase_time_limit=self.phrase_time_limit,
                )
                text = self._recognizer.recognize_google(audio, language=self.language)
                print(f"You (voice): {text}")
                return text
            except sr.WaitTimeoutError:
                return ""
            except sr.UnknownValueError:
                print("[Voice] Didn't catch that. Please speak again.")
                return ""
            except sr.RequestError as exc:
                print(f"[Voice error] Speech recognition service unavailable ({exc}).")
                return ""
            except Exception as exc:
                print(f"[Voice error] {exc}")
                return ""
