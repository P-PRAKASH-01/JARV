"""Windows application launcher and keyboard typing automation for Jarvis."""

from __future__ import annotations

import ctypes
import os
import platform
import subprocess
import time
from ctypes import wintypes
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ALLOWED_APPS: Dict[str, List[str]] = {
    "notepad": ["notepad.exe"],
    "calculator": ["calc.exe"],
    "calc": ["calc.exe"],
    "paint": ["mspaint.exe"],
    "cmd": ["cmd.exe"],
    "command prompt": ["cmd.exe"],
    "powershell": ["powershell.exe"],
    "explorer": ["explorer.exe"],
    "file explorer": ["explorer.exe"],
    "edge": ["cmd.exe", "/c", "start", "", "msedge"],
    "microsoft edge": ["cmd.exe", "/c", "start", "", "msedge"],
    "chrome": ["cmd.exe", "/c", "start", "", "chrome"],
    "google chrome": ["cmd.exe", "/c", "start", "", "chrome"],
    "word": ["cmd.exe", "/c", "start", "", "winword"],
    "excel": ["cmd.exe", "/c", "start", "", "excel"],
    "vscode": ["cmd.exe", "/c", "start", "", "code"],
    "vs code": ["cmd.exe", "/c", "start", "", "code"],
    "code": ["cmd.exe", "/c", "start", "", "code"],
    "settings": ["cmd.exe", "/c", "start", "", "ms-settings:"],
}

# Win32 SendInput constants and structures
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_CONTROL = 0x11
VK_ESCAPE = 0x1B
VK_SPACE = 0x20

SPECIAL_KEYS: Dict[str, int] = {
    "enter": VK_RETURN,
    "return": VK_RETURN,
    "tab": VK_TAB,
    "backspace": VK_BACK,
    "space": VK_SPACE,
    "escape": VK_ESCAPE,
    "esc": VK_ESCAPE,
}

SHORTCUTS: Dict[str, Tuple[int, int]] = {
    "select all": (VK_CONTROL, 0x41),  # Ctrl+A
    "copy": (VK_CONTROL, 0x43),        # Ctrl+C
    "paste": (VK_CONTROL, 0x56),       # Ctrl+V
    "cut": (VK_CONTROL, 0x58),         # Ctrl+X
    "undo": (VK_CONTROL, 0x5A),        # Ctrl+Z
    "save": (VK_CONTROL, 0x53),        # Ctrl+S
}

ULONG_PTR = ctypes.c_size_t


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ULONG_PTR),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("ki", KEYBDINPUT),
        ("mi", MOUSEINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _fields_ = [
        ("type", wintypes.DWORD),
        ("union", _INPUT_UNION),
    ]


def _send_inputs(inputs: List[INPUT]) -> None:
    if platform.system() != "Windows":
        raise RuntimeError("Keyboard automation is currently implemented for Windows.")
    arr = (INPUT * len(inputs))(*inputs)
    ctypes.windll.user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))


def _vk_press(vk: int) -> List[INPUT]:
    down = INPUT(type=INPUT_KEYBOARD)
    down.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
    up = INPUT(type=INPUT_KEYBOARD)
    up.union.ki = KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
    return [down, up]


def _unicode_char(ch: str) -> List[INPUT]:
    code = ord(ch)
    down = INPUT(type=INPUT_KEYBOARD)
    down.union.ki = KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)
    up = INPUT(type=INPUT_KEYBOARD)
    up.union.ki = KEYBDINPUT(
        wVk=0,
        wScan=code,
        dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
        time=0,
        dwExtraInfo=0,
    )
    return [down, up]


class DesktopAutomation:
    """Opens allowlisted applications/folders and types into the active window."""

    def open_folder(self, folder: Path) -> None:
        resolved = folder.resolve()
        if platform.system() == "Windows":
            os.startfile(str(resolved))  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(resolved)])

    def open_app(self, app_name: str) -> Optional[str]:
        """Launch an allowlisted app by friendly name. Returns canonical name or None."""
        key = app_name.strip().lower()
        cmd = ALLOWED_APPS.get(key)
        if cmd is None:
            return None
        if platform.system() == "Windows":
            subprocess.Popen(cmd)
        else:
            subprocess.Popen(cmd)
        return key

    def type_text(
        self,
        text: str,
        delay_before: float = 0.0,
        char_delay: float = 0.012,
    ) -> None:
        """Type text into the currently focused application window.

        Sends one character at a time with a small pause so Windows 11 apps
        (such as WinUI Notepad) do not drop or repeat characters under a burst.
        """
        if delay_before > 0:
            time.sleep(delay_before)
        if not text:
            return

        for idx, ch in enumerate(text):
            if ch == "\n":
                _send_inputs(_vk_press(VK_RETURN))
            else:
                _send_inputs(_unicode_char(ch))
            if char_delay > 0 and idx < len(text) - 1:
                time.sleep(char_delay)

    def press_key(self, key_name: str) -> bool:
        """Press a named key or shortcut (e.g., 'enter', 'tab', 'select all')."""
        normalized = key_name.strip().lower()
        if normalized in SPECIAL_KEYS:
            _send_inputs(_vk_press(SPECIAL_KEYS[normalized]))
            return True
        if normalized in SHORTCUTS:
            mod, key = SHORTCUTS[normalized]
            mod_down = INPUT(type=INPUT_KEYBOARD)
            mod_down.union.ki = KEYBDINPUT(wVk=mod, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)
            mod_up = INPUT(type=INPUT_KEYBOARD)
            mod_up.union.ki = KEYBDINPUT(wVk=mod, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)
            _send_inputs([mod_down, *_vk_press(key), mod_up])
            return True
        return False
