"""Voice and text input listener for Jarvis with Whisper, Google STT, and wake-word support."""

from __future__ import annotations

import io
import os
import tempfile
import threading
from typing import Optional

from jarvis.voice.audio_receiver import pcm_to_wav_bytes


class Listener:
    """Listens via microphone (faster-whisper or Google STT) or falls back to keyboard input."""

    def __init__(
        self,
        voice_mode: bool = False,
        wake_word: str = "jarvis",
        language: str = "en-US",
        listen_timeout: int = 8,
        phrase_time_limit: int = 20,
        pause_threshold: float = 1.0,
        stt_backend: str = "auto",
        whisper_model: str = "base.en",
    ) -> None:
        self.wake_word = wake_word.lower().strip()
        self.voice_mode = voice_mode
        self.language = language
        self.listen_timeout = listen_timeout
        self.phrase_time_limit = phrase_time_limit
        self.stt_backend = stt_backend
        self.whisper_model_name = whisper_model
        self._recognizer = None
        self._microphone = None
        self._whisper_model = None
        self._active_stt = "none"
        self._stt_lock = threading.Lock()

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

                self._init_stt_backend(stt_backend, whisper_model)
            except Exception as exc:
                print(
                    f"[Notice] Microphone voice input unavailable ({exc}). "
                    "Falling back to text mode."
                )
                self.voice_mode = False

    def _init_stt_backend(self, requested: str, model_name: str) -> None:
        if requested in {"auto", "whisper"}:
            try:
                from faster_whisper import WhisperModel  # type: ignore

                print(f"[Voice] Loading local Whisper model '{model_name}' (offline)...")
                self._whisper_model = WhisperModel(model_name, device="cpu", compute_type="int8")
                self._active_stt = "whisper"
                print("[Voice] Offline Whisper STT ready.")
                return
            except Exception as exc:
                if requested == "whisper":
                    print(f"[Notice] Whisper unavailable ({exc}). Falling back to Google STT.")
        self._active_stt = "google"

    @property
    def active_stt(self) -> str:
        return self._active_stt

    def ensure_stt_ready(self) -> str:
        """Ensure an STT backend is initialized for in-memory audio even without a local mic."""
        with self._stt_lock:
            if self._active_stt != "none":
                return self._active_stt
            self._init_stt_backend(self.stt_backend, self.whisper_model_name)
            return self._active_stt

    def transcribe_pcm_bytes(self, pcm_bytes: bytes, sample_rate: int = 16000) -> str:
        """Transcribe 16-bit signed mono PCM bytes purely in memory (no temp WAV files)."""
        if not pcm_bytes:
            return ""
        self.ensure_stt_ready()
        lang_code = self.language.split("-")[0] if self.language else "en"

        with self._stt_lock:
            if self._active_stt == "whisper" and self._whisper_model is not None:
                wav_stream = io.BytesIO(pcm_to_wav_bytes(pcm_bytes, sample_rate=sample_rate))
                segments, _ = self._whisper_model.transcribe(
                    wav_stream,
                    language=lang_code,
                    beam_size=5,
                    vad_filter=True,
                )
                return " ".join(seg.text.strip() for seg in segments).strip()

            import speech_recognition as sr  # type: ignore

            recognizer = self._recognizer or sr.Recognizer()
            audio_data = sr.AudioData(pcm_bytes, sample_rate, 2)
            try:
                return recognizer.recognize_google(audio_data, language=self.language).strip()
            except (sr.UnknownValueError, sr.RequestError):
                return ""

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

    def _transcribe_whisper(self, audio) -> str:
        assert self._whisper_model is not None
        wav_bytes = audio.get_wav_data(convert_rate=16000, convert_width=2)
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
            tmp.write(wav_bytes)
            tmp_path = tmp.name
        try:
            lang_code = self.language.split("-")[0] if self.language else "en"
            segments, _ = self._whisper_model.transcribe(
                tmp_path,
                language=lang_code,
                beam_size=5,
                vad_filter=True,
            )
            return " ".join(seg.text.strip() for seg in segments).strip()
        finally:
            try:
                os.remove(tmp_path)
            except OSError:
                pass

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
                if self._active_stt == "whisper" and self._whisper_model is not None:
                    text = self._transcribe_whisper(audio)
                    if not text:
                        print("[Voice] Didn't catch that. Please speak again.")
                        return ""
                    print(f"You (whisper): {text}")
                    return text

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
