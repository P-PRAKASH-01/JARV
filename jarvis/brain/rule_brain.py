"""Rule-based command router for Jarvis with security guardrails and desktop automation."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Optional

from jarvis.brain.base import BrainResponse
from jarvis.security.guard import SecurityError, SecurityGuard
from jarvis.skills.automation import DesktopAutomation
from jarvis.skills.organizer import FolderOrganizer, resolve_shortcut_folder


class RuleBrain:
    """Deterministic, zero-API-key command router for Jarvis."""

    def __init__(
        self,
        organizer: Optional[FolderOrganizer] = None,
        guard: Optional[SecurityGuard] = None,
        automation: Optional[DesktopAutomation] = None,
        auto_confirm: bool = False,
    ) -> None:
        self.guard = guard or SecurityGuard()
        self.organizer = organizer or FolderOrganizer(guard=self.guard)
        if self.organizer.guard is None:
            self.organizer.guard = self.guard
        self.automation = automation or DesktopAutomation()
        self.auto_confirm = auto_confirm
        self._pending_organize_target: Optional[Path] = None
        self.dictation_mode: bool = False

    def process(self, user_input: str) -> BrainResponse:
        text = user_input.strip()
        if not text:
            return BrainResponse(reply="I didn't catch that. Say 'help' to see what I can do.")

        lower = text.lower()

        if lower in {"exit", "quit", "bye", "goodbye", "stop", "shutdown"}:
            self._pending_organize_target = None
            self.dictation_mode = False
            return BrainResponse(reply="Goodbye. Call me whenever you need me.", should_exit=True)

        # Dictation mode: type everything spoken into the active window until stopped
        if self.dictation_mode:
            if lower in {"stop dictation", "end dictation", "exit dictation", "stop typing"}:
                self.dictation_mode = False
                self.guard.log_event("dictation.stop", "Exited dictation mode", allowed=True)
                return BrainResponse(reply="Dictation stopped.")
            if lower in {"new line", "newline", "press enter"}:
                self.automation.press_key("enter")
                return BrainResponse(reply="Typed new line.")
            if lower in {"press tab", "press backspace", "select all", "copy", "paste", "save"}:
                key_name = lower.removeprefix("press ").strip()
                self.automation.press_key(key_name)
                return BrainResponse(reply=f"Pressed {key_name}.")
            self.automation.type_text(text + " ")
            self.guard.log_event("dictation.type", f"Typed {len(text)} chars", allowed=True)
            return BrainResponse(reply=f"Typed: {text}")

        # Handle pending confirmation for a real folder organization
        if self._pending_organize_target is not None:
            pending = self._pending_organize_target
            self._pending_organize_target = None
            if lower in {"yes", "y", "confirm", "proceed"}:
                return self._execute_organize(pending, dry_run=False)
            if lower in {"no", "n", "cancel", "abort"}:
                self.guard.log_event("organize.cancelled", f"User cancelled organize for {pending}", allowed=True)
                return BrainResponse(reply=f"Cancelled organizing {pending}.")

        # Lock / Unlock commands
        if lower == "lock":
            self.guard.lock()
            return BrainResponse(reply="Jarvis is now locked. Sensitive actions require 'unlock <pin>'.")

        unlock_match = re.match(r"^unlock(?:\s+(.+))?$", text, flags=re.IGNORECASE)
        if unlock_match:
            candidate = (unlock_match.group(1) or "").strip()
            if self.guard.unlock(candidate):
                return BrainResponse(reply="Jarvis unlocked.")
            return BrainResponse(reply="Invalid PIN. Jarvis remains locked.")

        if any(greet == lower or lower.startswith(greet + " ") for greet in ("hello", "hi", "hey", "good morning", "good evening")):
            return BrainResponse(reply="Hello! Jarvis at your service. How can I help?")

        if "help" in lower or "what can you do" in lower:
            return BrainResponse(
                reply=(
                    "Here is what I can do right now:\n"
                    "  - Open apps & type: 'open notepad and type hello world', 'open chrome', 'open vscode'\n"
                    "  - Type / Dictate: 'type <text>', 'start dictation' (say 'stop dictation' to end)\n"
                    "  - Keys & shortcuts: 'press enter', 'new line', 'select all', 'copy', 'paste', 'save'\n"
                    "  - Organize folders: 'organize downloads', 'preview organize desktop'\n"
                    "  - Undo last organization: 'undo last organize'\n"
                    "  - Security: 'lock', 'unlock <pin>'\n"
                    "  - Check time/date: 'what time is it', 'what is the date'\n"
                    "  - Exit: 'exit' or 'goodbye'"
                )
            )

        if "time" in lower and ("what" in lower or lower == "time"):
            now = datetime.now().strftime("%I:%M %p")
            return BrainResponse(reply=f"The current time is {now}.")

        if "date" in lower and ("what" in lower or "today" in lower or lower == "date"):
            today = datetime.now().strftime("%A, %B %d, %Y")
            return BrainResponse(reply=f"Today is {today}.")

        if "undo" in lower and ("organize" in lower or "last" in lower or lower == "undo"):
            if self.guard.locked:
                self.guard.log_event("undo.blocked", "Blocked undo while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            return self._handle_undo()

        # Start dictation mode
        if lower in {"start dictation", "dictate", "dictation mode", "start typing"}:
            if self.guard.locked:
                self.guard.log_event("dictation.blocked", "Blocked dictation while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            self.dictation_mode = True
            self.guard.log_event("dictation.start", "Entered dictation mode", allowed=True)
            return BrainResponse(
                reply="Dictation mode active. Speak what you want typed, and say 'stop dictation' when done."
            )

        # Open <app> and type <text>
        open_and_type = re.match(
            r"^(?:open|launch|start)\s+(.+?)\s+and\s+(?:type|write)\s+(.+)$",
            text,
            flags=re.IGNORECASE,
        )
        if open_and_type:
            if self.guard.locked:
                self.guard.log_event("open_type.blocked", "Blocked open+type while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            app_name = open_and_type.group(1).strip()
            to_type = open_and_type.group(2)
            return self._handle_open_and_type(app_name, to_type)

        # Type <text> into currently focused window
        type_match = re.match(r"^(?:type|write)\s+(.+)$", text, flags=re.IGNORECASE)
        if type_match:
            if self.guard.locked:
                self.guard.log_event("type.blocked", "Blocked type while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            to_type = type_match.group(1)
            self.automation.type_text(to_type)
            self.guard.log_event("app.type", f"Typed {len(to_type)} chars", allowed=True)
            return BrainResponse(reply=f"Typed: {to_type}")

        # Press special keys or shortcuts
        if lower in {"new line", "newline"}:
            if self.guard.locked:
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            self.automation.press_key("enter")
            return BrainResponse(reply="Pressed enter.")

        press_match = re.match(r"^press\s+(.+)$", text, flags=re.IGNORECASE)
        if press_match:
            if self.guard.locked:
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            key_name = press_match.group(1).strip().lower()
            if self.automation.press_key(key_name):
                self.guard.log_event("app.press", f"Pressed {key_name}", allowed=True)
                return BrainResponse(reply=f"Pressed {key_name}.")
            return BrainResponse(reply=f"Unknown key or shortcut: '{key_name}'.")

        if lower in {"select all", "copy", "paste", "save"}:
            if self.guard.locked:
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            self.automation.press_key(lower)
            self.guard.log_event("app.shortcut", f"Shortcut {lower}", allowed=True)
            return BrainResponse(reply=f"Executed {lower}.")

        organize_match = re.match(
            r"^(?:(preview|dry[\s-]?run)\s+)?(?:organize|sort|clean\s*up)\s+(?:my\s+)?(.+)$",
            text,
            flags=re.IGNORECASE,
        )
        if organize_match:
            dry_run = organize_match.group(1) is not None
            target_arg = organize_match.group(2).strip()
            if not dry_run and self.guard.locked:
                self.guard.log_event("organize.blocked", f"Blocked organize '{target_arg}' while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            return self._handle_organize(target_arg, dry_run=dry_run)

        open_match = re.match(r"^(?:open|launch|start)\s+(.+)$", text, flags=re.IGNORECASE)
        if open_match:
            if self.guard.locked:
                self.guard.log_event("open.blocked", "Blocked open while locked", allowed=False)
                return BrainResponse(reply="Jarvis is locked. Run 'unlock <pin>' first.")
            return self._handle_open(open_match.group(1).strip())

        return BrainResponse(
            reply=(
                f"I don't have an AI model connected yet, so I didn't recognize: '{text}'. "
                "Try 'help' to see supported commands."
            )
        )

    def _handle_open_and_type(self, app_name: str, text_to_type: str) -> BrainResponse:
        launched = self.automation.open_app(app_name)
        if launched is None:
            self.guard.log_event("open.denied", f"Unknown or disallowed app '{app_name}'", allowed=False)
            return BrainResponse(reply=f"I couldn't find an allowed application named '{app_name}'.")
        self.automation.type_text(text_to_type, delay_before=1.0)
        self.guard.log_event("open_type.run", f"Opened {launched} and typed {len(text_to_type)} chars", allowed=True)
        return BrainResponse(reply=f"Opened {launched} and typed: {text_to_type}")

    def _handle_organize(self, target_arg: str, dry_run: bool) -> BrainResponse:
        target_path = resolve_shortcut_folder(target_arg)
        if target_path is None:
            return BrainResponse(reply=f"I couldn't resolve the folder '{target_arg}'.")

        if not dry_run and not self.auto_confirm:
            try:
                preview = self.organizer.organize(target_path, dry_run=True)
            except SecurityError as exc:
                return BrainResponse(reply=f"Security block: {exc}")
            except FileNotFoundError:
                return BrainResponse(reply=f"Folder not found: {target_path}")
            except Exception as exc:
                return BrainResponse(reply=f"Failed to inspect {target_path}: {exc}")

            if not preview.moves:
                return BrainResponse(reply=preview.summary)

            self._pending_organize_target = Path(preview.target_dir)
            return BrainResponse(
                reply=f"{preview.summary}\nReply 'confirm' to proceed or 'cancel' to abort."
            )

        return self._execute_organize(target_path, dry_run=dry_run)

    def _execute_organize(self, target_path: Path, dry_run: bool) -> BrainResponse:
        try:
            result = self.organizer.organize(target_path, dry_run=dry_run)
            self.guard.log_event(
                "organize.preview" if dry_run else "organize.run",
                result.summary,
                allowed=True,
            )
            return BrainResponse(reply=result.summary)
        except SecurityError as exc:
            return BrainResponse(reply=f"Security block: {exc}")
        except FileNotFoundError:
            return BrainResponse(reply=f"Folder not found: {target_path}")
        except Exception as exc:
            return BrainResponse(reply=f"Failed to organize {target_path}: {exc}")

    def _handle_undo(self) -> BrainResponse:
        try:
            result = self.organizer.undo_last()
            if not result.moves:
                return BrainResponse(reply="Nothing left to restore from the last organize run.")
            msg = f"Restored {len(result.moves)} file(s) back to {result.target_dir}."
            self.guard.log_event("organize.undo", msg, allowed=True)
            return BrainResponse(reply=msg)
        except FileNotFoundError:
            return BrainResponse(reply="There is no recent organize operation to undo.")
        except Exception as exc:
            return BrainResponse(reply=f"Could not undo last organize: {exc}")

    def _handle_open(self, target: str) -> BrainResponse:
        folder = resolve_shortcut_folder(target)
        if folder is not None and folder.exists() and folder.is_dir():
            self.automation.open_folder(folder)
            self.guard.log_event("open.folder", f"Opened {folder.resolve()}", allowed=True)
            return BrainResponse(reply=f"Opening {folder.resolve()}.")

        launched = self.automation.open_app(target)
        if launched is not None:
            self.guard.log_event("open.app", f"Opened {launched}", allowed=True)
            return BrainResponse(reply=f"Opening {launched}.")

        self.guard.log_event("open.denied", f"Unknown or disallowed target '{target}'", allowed=False)
        return BrainResponse(reply=f"I couldn't find an allowed folder or app named '{target}'.")
