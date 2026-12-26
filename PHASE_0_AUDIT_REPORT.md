# J.A.R.V.I.S. — Phase 0: Baseline Audit & Architecture Verification Report

**Audit Date:** 2026-12-26  
**Repository:** `https://github.com/P-PRAKASH-01/JARV.git`  
**Local Workspace:** `c:\Users\Admin\Documents\Extension`  
**Branch / HEAD:** `main` @ `a326d68` (`Voice`) — up to date with `origin/main`  
**Phase Rule:** Audit only. Zero existing source files, configs, dependencies, or git history were modified.

---

## 1. Executive Summary

J.A.R.V.I.S. is currently a **clean, well-structured, deterministic Windows desktop assistant** paired with an **independent, static-only Progressive Web App (PWA)** deployed on Vercel (`vercel.json:5`). Both halves work within their own scopes, and all 11 baseline unit tests in `tests/test_jarvis.py` pass (`0.770s`).

However, **the desktop Python assistant and the PWA are completely disconnected**:
- **Verified Fact:** `jarvis/ui/app.js` contains **zero** `/api/` requests; it re-implements command routing, dictation, PIN lock state, audit logging, and folder organization entirely in the browser. Even `tests/test_jarvis.py:265` explicitly asserts `self.assertNotIn("/api/", app_js)`.
- **Verified Fact:** `ui_server.py` exposes a local, unauthenticated HTTP server (`127.0.0.1:8765`) with no TLS, no WebSocket support, no CORS/Origin/CSRF protections, and no query-string stripping (causing PWA `manifest.webmanifest` launch URLs like `/?source=pwa` and `/?cmd=...` to 404 on the local Python server).
- **Critical Security Gap:** Because `ALLOWED_APPS` (`jarvis/skills/automation.py:16-39`) includes `cmd` and `powershell` and `RuleBrain` supports `open <app> and type <text>`, exposing `ui_server.py` to a LAN or remote tunnel without strong device authentication and command authorization would grant **immediate remote code execution** on the host PC.
- **Voice Readiness:** Local English STT benchmarks exist in the untracked `jarvis_voice_benchmark/` directory (`4 / 60` verified samples, with a documented `dev`/`test` leakage warning). `faster-whisper-small.en` leads provisionally on accuracy (`Avg WER 0.1608`, `Avg RTF 0.4119`, `Peak RAM 566.95 MB`), while `faster-whisper-base.en` offers lower latency (`Median 0.7513 s`, `Avg WER 0.2220`, `Peak RAM 314.92 MB`). **No final production STT winner is declared yet.**

**Bottom line:** The existing Python modules (`RuleBrain`, `SecurityGuard`, `FolderOrganizer`, `DesktopAutomation`, `Speaker`) are solid and reusable. The smallest safe path forward is an **additive** centralized command service and device-authenticated transport layer in subsequent phases, without rewriting existing skills.

---

## 2. Repository Baseline & Commit Information

### Git Status (Verified)
- **Branch:** `main` (tracking `origin/main`, up to date)
- **Remote:** `origin https://github.com/P-PRAKASH-01/JARV.git`
- **Recent Commits:**
  1. `a326d68` — `Voice` (12 files changed, +412/-36: added `faster-whisper` support in `listener.py`/`main.py`/`requirements.txt`, in-browser Whisper & PWA icons/SW update in `jarvis/ui/`)
  2. `decb6ee` — `Configure Vercel static-only PWA deployment` (`.vercelignore`, `vercel.json`)
  3. `074da4f` — `initial Jarv` (26 files, +2711 lines)
- **Uncommitted / Untracked Working Tree Items (left untouched):**
  - `jarvis_voice_benchmark/` (standalone CPU-only English STT benchmark harness + `.venv` + reports + `sherpa-onnx` model)
  - `voice-lab/` (standalone Tkinter audio diagnosis & dataset collector + `.venv` + recordings/transcripts/reports)

### Directory Structure

```text
Extension/
├── .gitignore
├── .vercelignore                  # Excludes Python backend from Vercel deploy
├── README.md
├── main.py                        # CLI / desktop entry point
├── requirements.txt               # Optional voice packages (unpinned lower bounds)
├── ui_server.py                   # Local HTTP server for HUD & REST API
├── vercel.json                    # Static-only PWA deploy -> outputDirectory: jarvis/ui
├── jarvis/
│   ├── __init__.py
│   ├── brain/
│   │   ├── __init__.py
│   │   ├── base.py                # BrainResponse dataclass & Brain Protocol
│   │   └── rule_brain.py          # Deterministic regex/keyword command router
│   ├── security/
│   │   ├── __init__.py
│   │   └── guard.py               # SecurityGuard (PIN hash, path guard, JSONL audit log)
│   ├── skills/
│   │   ├── __init__.py
│   │   ├── automation.py          # DesktopAutomation (app launcher + Win32 SendInput)
│   │   └── organizer.py           # FolderOrganizer (categorize, dry-run, undo history)
│   ├── ui/                        # Static PWA frontend
│   │   ├── __init__.py
│   │   ├── index.html
│   │   ├── styles.css
│   │   ├── app.js                 # Independent browser-side logic + Web Speech + Whisper.js
│   │   ├── manifest.webmanifest
│   │   ├── sw.js                  # Service worker (CACHE_NAME = "jarvis-hud-v4")
│   │   ├── icon.svg
│   │   ├── icon-192.png
│   │   └── icon-512.png
│   └── voice/
│       ├── __init__.py
│       ├── listener.py            # SpeechRecognition mic + faster-whisper/Google STT + text fallback
│       └── speaker.py             # pyttsx3 + Windows SAPI PowerShell fallback + console print
├── tests/
│   └── test_jarvis.py             # 11 unit tests covering organizer, brain, guard, automation, HTTP server
├── jarvis_voice_benchmark/        # [UNTRACKED] Standalone Phase 2.1 STT benchmark
└── voice-lab/                     # [UNTRACKED] Standalone Phase 1 mic/audio diagnostic lab
```

### Dependencies (`requirements.txt`)
- `pyttsx3>=2.90`
- `SpeechRecognition>=3.10.0` (installed: `3.16.0`)
- `PyAudio>=0.2.14` (installed: `0.2.14`)
- `faster-whisper>=1.0.0` (installed: `1.2.1`)
- No lockfile exists. Additional packages present in the host Python 3.11.0 environment (not listed in `requirements.txt`): `websockets 15.0.1`, `fastapi 0.118.1`, `uvicorn 0.37.0`. Missing: `aiohttp`, `qrcode`, `sounddevice`.

---

## 3. Existing Architecture Diagram

```mermaid
flowchart TB
    subgraph Desktop["Python Desktop Process (main.py / ui_server.py)"]
        Mic["PC Microphone"] --> Listener["jarvis/voice/listener.py\n(SpeechRecognition + Whisper/Google)"]
        CLI["CLI stdin (--text / fallback)"] --> Listener
        Listener --> RuleBrain["jarvis/brain/rule_brain.py\n(RuleBrain)"]
        RuleBrain --> Guard["jarvis/security/guard.py\n(SecurityGuard + ~/.jarvis/audit.log)"]
        RuleBrain --> Organizer["jarvis/skills/organizer.py\n(FolderOrganizer + ~/.jarvis/history/)"]
        RuleBrain --> Automation["jarvis/skills/automation.py\n(DesktopAutomation / Win32 SendInput)"]
        RuleBrain --> Speaker["jarvis/voice/speaker.py\n(pyttsx3 / SAPI)"]
        UIServer["ui_server.py\n(127.0.0.1:8765 HTTP)\n/api/status, /api/command, /api/listen"] --> RuleBrain
        UIServer --> Listener
        UIServer --> Speaker
    end

    subgraph PWA["Static PWA (jarvis/ui/ — Vercel or Local Static)"]
        BrowserMic["Browser Microphone"] --> BrowserSTT["Web Speech API or\nTransformers.js whisper-tiny.en"]
        BrowserInput["HUD Text Input / Buttons"] --> AppJS["jarvis/ui/app.js\n(Duplicate JS Command Router)"]
        BrowserSTT --> AppJS
        AppJS --> FSAPI["File System Access API\n(No undo, no collision rename)"]
        AppJS --> LocalStorage["localStorage\n(PIN hash, lock flag, audit log)"]
        AppJS --> WebTTS["window.speechSynthesis"]
        SW["sw.js (jarvis-hud-v4)"] -.-> PWA
    end

    PWA -. "NO CONNECTION TODAY (0 /api/ calls)" .-x UIServer
```

---

## 4. Python Application Execution Flow

**Entry Point:** `main.py:67-113`

1. **CLI Argument Parsing (`main.py:15-64`):**
   - `--voice` (`action="store_true"`): **Observed Discrepancy** — parsed but **never read** in `main()`. Line `86` uses `use_voice = not args.text`, so voice mode is enabled by default whenever `--text` is omitted. Passing both `--voice` and `--text` silently forces text mode.
   - `--text`: Forces stdin keyboard mode (`use_voice = False`).
   - `--wake-word`: Defaults to `""`. When provided, `require_wake = bool(args.wake_word)` (`main.py:93`).
   - `--stt`: `auto | whisper | google` (default `auto`).
   - `--whisper-model`: Default `base.en`.
   - `--silent`: Disables TTS output.
   - `--pin`: Defaults to `os.environ.get("JARVIS_PIN", "")`.
   - `--yes`: Sets `auto_confirm=True` on `RuleBrain` (skips organize confirmation).
   - `--ui`: Calls `ui_server.serve_ui(pin=args.pin or None)` (`main.py:70-74`).
   - `--once`: Executes a single command via `brain.process(args.once)` and speaks/prints reply (`main.py:81-84`).

2. **Desktop Voice Loop (`main.py:95-111`):**
   `Microphone → Listener.listen(require_wake_word) → RuleBrain.process(text) → SecurityGuard / FolderOrganizer / DesktopAutomation → Speaker.speak(reply)`
   - **Wake-Word Behavior (`jarvis/voice/listener.py:94-99`):** **Verified Fact:** Wake-word detection is **phrase-based prefix matching**, not continuous always-on keyword spotting. `_listen_mic()` records an entire utterance (`listen_timeout=8s`, `phrase_time_limit=20s`), runs full STT, and checks `lowered.startswith(self.wake_word)`.
   - **Command Routing (`jarvis/brain/rule_brain.py:35-204`):** Pure deterministic `if`/regex router. Priority order:
     1. Exit keywords (`exit`, `quit`, `bye`, `goodbye`, `stop`, `shutdown`)
     2. `dictation_mode` capture (`stop dictation`, `new line`, shortcuts, else `type_text`)
     3. Pending organize confirmation (`_pending_organize_target`: `yes`/`y`/`confirm`/`proceed` or `no`/`n`/`cancel`/`abort`)
     4. `lock` / `unlock <pin>`
     5. Greetings, `help`, `time`, `date`
     6. `undo` (requires unlocked)
     7. `start dictation` (requires unlocked)
     8. `open <app> and type <text>` (requires unlocked)
     9. `type <text>`, `new line`, `press <key>`, shortcuts (`select all`, `copy`, `paste`, `save`) (all require unlocked)
     10. `[preview] organize <target>` (preview allowed when locked; actual move requires unlocked)
     11. `open <folder|app>` (requires unlocked)
   - **Automation (`jarvis/skills/automation.py`):** Launches allowlisted apps via `subprocess.Popen` (`ALLOWED_APPS`, lines 16–39), folders via `os.startfile`, and injects keystrokes via Win32 `ctypes.windll.user32.SendInput` (`_send_inputs`, lines 107–111).
   - **Organizer (`jarvis/skills/organizer.py`):**
     - Preview (`dry_run=True`) returns `OrganizeResult` without touching disk (`organizer.py:114-154`).
     - Confirmation is handled by `RuleBrain._handle_organize` (`rule_brain.py:216-237`), storing `_pending_organize_target`.
     - Collision renaming uses `_unique_destination` (`name (1).ext`, `organizer.py:86-98`).
     - Undo saves JSON move history to `~/.jarvis/history/organize_<UTC>.json` (`organizer.py:190-208`) and reverses moves (`organizer.py:156-188`), deleting empty category folders.
     - Protected paths are checked via `SecurityGuard.validate_organize_target` (`organizer.py:117-118`).

3. **Documentation vs. Implementation Discrepancies:**
   - `README.md` omits `--ui`, `--stt`, `--whisper-model`, `--pin`, `--yes`, and `--text`.
   - `README.md` states `organize downloads` immediately sorts files; in reality `auto_confirm=False` by default (`main.py:77`), so a second `confirm` turn is required.
   - `jarvis/voice/listener.py:8` docstring states `listen()` returns `None` on silence; `_listen_mic()` actually returns `""` on `WaitTimeoutError`/`UnknownValueError`/`RequestError` (`listener.py:149-158`). Only stdin EOF/KeyboardInterrupt returns `None`.
   - `jarvis/ui/app.js:327` and `331` claim `"Zero API Requests"` / `"100% locally in your browser"`, which is accurate for backend calls, though enabling the `WHISPER` toggle downloads ~40 MB from `cdn.jsdelivr.net` (`app.js:406`).

---

## 5. PWA Execution Flow

**Entry Points:** `jarvis/ui/index.html`, `jarvis/ui/app.js`, `jarvis/ui/sw.js`, `jarvis/ui/manifest.webmanifest`

1. **Input Sources:**
   - **Web Speech API** (`window.SpeechRecognition || window.webkitSpeechRecognition`, `app.js:488-524`), `en-US`, single utterance (`interimResults = false`).
   - **Offline In-Browser Whisper** (`whisperToggle`, `app.js:402-468`): captures mono 16 kHz PCM via deprecated `ScriptProcessorNode(4096, 1, 1)` (`app.js:419`), concatenates `Float32Array`, and transcribes with `onnx-community/whisper-tiny.en` (`dtype: "q8"`) loaded from `cdn.jsdelivr.net/npm/@huggingface/transformers@3.3.3`.
   - **Text Form / Quick Protocol Buttons** (`app.js:378-395`).
2. **Command Execution (`app.js:250-367`):**
   - Purely client-side `processCommand(rawText)`. Supports `lock`, `set pin <pin>`, `unlock <pin>`, `dictation` (buffers text in RAM and copies to clipboard on stop), `clear`, `hello`, `help`, `time`, `date`, `preview organize`, `organize`.
   - Does **not** support `open <app>`, `type <text>` into Windows apps, `press <key>`, or `undo last organize`.
3. **Output:** Appends to `#transcript` DOM and optionally speaks via `window.speechSynthesis` (`app.js:136-143`).
4. **Offline Caching (`sw.js:1-71`):** Pre-caches static app shell (`jarvis-hud-v4`). Network-first for HTML navigations; stale-while-revalidate for same-origin `GET` assets. Skips non-GET and cross-origin requests.

---

## 6. Integration Gaps (PWA vs. Python)

| Dimension | Python Desktop (`jarvis/`) | PWA (`jarvis/ui/`) | Gap |
|---|---|---|---|
| **API Communication** | Exposes `/api/status`, `/api/command`, `/api/listen` on `127.0.0.1:8765` | Zero `/api/` calls; enforced by `tests/test_jarvis.py:265` | Completely decoupled |
| **Command Router** | `RuleBrain` (`jarvis/brain/rule_brain.py`) | `processCommand` (`jarvis/ui/app.js:250`) | Duplicated & diverged |
| **Folder Organizer** | `FolderOrganizer` (`organizer.py`) with preview, confirm, collision rename, undo, `SecurityGuard` | `organizeLocalFolder` (`app.js:206`) via File System Access API: **no confirm, no collision rename, no undo, no path guard** | Duplicated & less safe |
| **PIN & Lock State** | `SecurityGuard` in-memory SHA-256 hash (`guard.py:44-75`) | `localStorage` (`jarvis_pin_hash_v1`, `jarvis_locked_v1`) | Not shared |
| **Audit Logging** | `~/.jarvis/audit.log` JSONL (`guard.py:113-127`) | `localStorage` `jarvis_audit_log_v1` (max 40 entries) | Not shared |
| **Dictation** | Types live into active Windows app (`automation.type_text`) | Buffers strings in JS array, copies to clipboard on stop | Different semantics |
| **Service Worker vs API** | N/A | `sw.js:56-70` caches ALL same-origin `GET` requests | Would mistakenly cache future `GET /api/*` unless excluded |

**Smallest architectural change to centralize execution:** Introduce a transport-agnostic command service (`jarvis/agent/`) wrapping `RuleBrain` + `SecurityGuard`, add an authenticated WebSocket/HTTP adapter (`jarvis/connection/`), and add a thin API client mode in `jarvis/ui/` (keeping static/offline fallback only for non-desktop utilities if desired).

---

## 7. API Endpoint Inventory (`ui_server.py`)

**Host / Port / Protocol:** `127.0.0.1:8765` (`ui_server.py:164-165`), plain HTTP/1.1 (`ThreadingHTTPServer`), no TLS, no WebSockets.

| Method | Path | Handler | Request | Response | Auth | Notes |
|---|---|---|---|---|---|---|
| `GET` | `/`, `/index.html`, `/styles.css`, `/app.js`, `/manifest.webmanifest`, `/sw.js`, `/icon.svg`, `/icon-192.png`, `/icon-512.png` | `do_GET` (`ui_server.py:96-112`) | None | Static file bytes (`200`) or `404` | None | Exact `self.path` match — **query strings like `/?source=pwa` or `/?cmd=...` return `404`**. |
| `GET` | `/api/status` | `do_GET` (`ui_server.py:113-114`) | None | `{locked, dictation_mode, voice_available, audit[<=25]}` | None | Exposes lock state and recent audit details. |
| `POST` | `/api/command` | `do_POST` (`ui_server.py:120-123`) | `{text: str, speak?: bool}` | `{reply, should_exit, status}` | None | Serialized by `self._lock`; mutates shared `RuleBrain` state. |
| `POST` | `/api/listen` | `do_POST` (`ui_server.py:124-126`) | `{speak?: bool}` | `{heard, reply, should_exit?, status}` | None | Holds `self._lock` for up to 28s while blocking on PC mic! |

**Protocol & Networking Findings:**
- **CORS:** None. No `Access-Control-Allow-*` headers and no `OPTIONS` handler (cross-origin browser calls from Vercel to localhost/LAN/tunnel will fail preflight).
- **Error Handling:** `_read_json_body` (`ui_server.py:129-138`) returns `{}` on invalid JSON, has **no max body size limit**, and does not catch `ValueError` on non-integer `Content-Length`.
- **Logging:** `log_message` (`ui_server.py:93-94`) is a no-op (zero HTTP access logs).
- **Readiness Assessment:**
  - *Android-to-PC (LAN):* **Not ready** (localhost-only, HTTP-only, no pairing/auth, no CORS).
  - *WebSockets:* **Not present** in `ui_server.py` (`websockets 15.0.1` is installed in the Python environment, not declared in `requirements.txt`).
  - *Remote Tunnel:* **Unsafe today** (no device auth, no token scoping, no rate limiting).
  - *Recovery / Disconnection:* **Not present** (no session IDs, heartbeats, or reconnection state).

---

## 8. Voice Architecture Assessment (English-Only)

### Current Production Components
- **Python Listener (`jarvis/voice/listener.py`):** `SpeechRecognition` (`Microphone`, ambient calibration `0.8s`, `dynamic_energy_threshold=True`, `pause_threshold=1.0`, `listen_timeout=8s`, `phrase_time_limit=20s`). Converts audio to 16 kHz, 16-bit mono WAV (`listener.py:110`) for `faster-whisper` (`cpu`, `int8`, `beam_size=5`, `vad_filter=True`). Falls back to Google Web Speech API if Whisper fails or is requested.
- **Python Speaker (`jarvis/voice/speaker.py`):** `pyttsx3` (rate `185`) → Windows SAPI via `subprocess.run(["powershell", ...])` using `$env:JARVIS_SPEAK_TEXT` → console print. **Note:** `ui_server.py:47` & `71` invoke `speaker.speak` on daemon background threads without locking `self._engine`; `pyttsx3` on Windows COM is not thread-safe.
- **Browser STT (`jarvis/ui/app.js`):** Web Speech API (`en-US`) or Transformers.js `onnx-community/whisper-tiny.en` (`q8`). Captures mono 16 kHz `Float32Array` via deprecated `ScriptProcessorNode`.

### Verified Local Benchmark Results (`jarvis_voice_benchmark/reports/`)
*Hardware:* Intel64 Family 6 Model 140 Stepping 1 (8 logical CPUs) | Windows 10 (build 26300) | Python 3.11.0  
*Protocol:* 1 warm-up + 2 repeats per sample across **4 verified English WAV files** (`dev=3`, `test=1`).

| Rank | Engine | Load (s) | Dev WER | Test WER | Avg WER | Avg CER | Median Lat (s) | P95 Lat (s) | Avg RTF | Peak RAM (MB) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `faster-whisper-small.en` | 1.3705 | 0.1375 | 0.2308 | 0.1608 | 0.0625 | 3.8141 | 4.1136 | 0.4119 | 566.95 |
| 2 | `faster-whisper-base.en` | 0.4839 | 0.1678 | 0.3846 | 0.2220 | 0.0868 | 0.7513 | 0.9094 | 0.0954 | 314.92 |
| 3 | `faster-whisper-tiny.en` | 0.9979 | 0.2750 | 0.3846 | 0.3024 | 0.1186 | 0.3698 | 0.3935 | 0.0447 | 230.33 |
| 4 | `moonshine-tiny` | 1.4362 | 0.5704 | 0.2308 | 0.4855 | 0.2481 | 1.7925 | 1.9156 | 0.2183 | 847.09 |
| 5 | `sherpa-onnx-en` | 2.2701 | 0.6198 | 0.6923 | 0.6380 | 0.2863 | 0.5101 | 0.6121 | 0.0576 | 545.44 |

**Caveats / Unverified Assumptions:**
- **Dataset Warning (Verified):** Only `4 / 60` English samples exist, and `english_007` (`dev`) and `english_008` (`test`) share an identical reference sentence (`0` unseen test utterances). Therefore **no final STT winner is declared**; `faster-whisper-small.en` is only the provisional accuracy leader, and `base.en` is significantly faster (`~5×` lower median latency).
- **Voice Lab Diagnostic (`voice-lab/reports/voice_lab_report_20261219T160012Z.md`):** Recorded sample showed `16 kHz mono`, low RMS (`0.0191`, warning issued), `63.66%` silence, `0.0%` clipping.
- **Mobile Mic Streaming Readiness:** Not ready. `Listener` is tightly coupled to `sr.Microphone()` and local temp `.wav` files; there is no abstract audio-stream/bytes ingestion interface yet. Note also that `ScriptProcessorNode` in `app.js:419` is deprecated and should eventually be replaced by `AudioWorklet` or `MediaRecorder`.

---

## 9. Security Findings

| ID | Severity | Finding | Evidence |
|---|---|---|---|
| SEC-01 | **Critical** | **Unauthenticated API with RCE path if exposed.** `/api/command` has zero authentication, and `ALLOWED_APPS` includes `cmd`, `command prompt`, and `powershell`. Combined with `open <app> and type <text>` and `press enter`, any client reaching `ui_server.py` (when unlocked or with no PIN) gets arbitrary command execution. | `ui_server.py:118-128`, `jarvis/skills/automation.py:19-21`, `jarvis/brain/rule_brain.py:130-141` |
| SEC-02 | **High** | **Weak PIN hashing & no rate limiting.** Unsalted SHA-256 (`hashlib.sha256` / `crypto.subtle.digest`) with unlimited unlock attempts and no lockout/backoff. Defaults to unlocked when no PIN is configured. | `jarvis/security/guard.py:44-50, 62-75`, `jarvis/ui/app.js:50-59, 307-324` |
| SEC-03 | **High** | **Plaintext PIN fallback in browser on insecure origins.** If `window.crypto.subtle` is absent (e.g., plain HTTP over LAN IP), `hashPin()` returns the raw plaintext PIN and stores it in `localStorage`. | `jarvis/ui/app.js:50-59` |
| SEC-04 | **High** | **Client-controlled `localStorage` security state.** Lock status, PIN hash, and audit log live in `localStorage`, trivially bypassed via DevTools or XSS, and disconnected from Python `SecurityGuard`. | `jarvis/ui/app.js:21-25, 61-65, 295-324` |
| SEC-05 | **Medium** | **No CORS, CSRF, Origin, or body-size controls on `ui_server.py`.** `Content-Length` is parsed without `ValueError` handling or max-size cap. Cross-origin POSTs lack Origin checks. | `ui_server.py:118-138` |
| SEC-06 | **Medium** | **External CDN import without SRI.** `app.js` dynamically imports `@huggingface/transformers@3.3.3` from `cdn.jsdelivr.net` with no integrity hash. | `jarvis/ui/app.js:406` |
| SEC-07 | **Medium** | **Service worker caches all same-origin `GET` responses.** Once PWA and Python API share an origin, `GET /api/status` (or future authenticated endpoints) will be cached unless excluded in `sw.js`. | `jarvis/ui/sw.js:56-70` |
| SEC-08 | **Medium** | **Silent audit-log failure & incomplete coverage.** `SecurityGuard.log_event` silently swallows `OSError`. `open_folder` does not call `validate_organize_target`. | `jarvis/security/guard.py:126-127`, `jarvis/brain/rule_brain.py:270-274` |
| SEC-09 | **Low** | **PWA organizer overwrites colliding filenames & lacks undo/guard.** `getFileHandle(item.name, { create: true })` overwrites existing files inside category folders without renaming or confirmation. | `jarvis/ui/app.js:228-235` |
| SEC-10 | **Low** | **PIN passed via CLI flag (`--pin`).** Visible in process listings and shell history (`JARVIS_PIN` env var is also supported as a safer option). | `main.py:48-52` |
| SEC-11 | **Low** | **Temporary WAV file persistence.** `Listener._transcribe_whisper` writes unencrypted mic audio to OS temp dir before deleting in `finally`. | `jarvis/voice/listener.py:111-127` |
| SEC-12 | **Low** | **Heavy PowerShell subprocess TTS fallback.** Safe from injection via `$env:JARVIS_SPEAK_TEXT`, but slow and unpooled. | `jarvis/voice/speaker.py:49-65` |
| SEC-13 | **Informational** | **Unpinned dependencies & non-thread-safe `pyttsx3`.** `requirements.txt` uses `>=` bounds with no lockfile; `ui_server.py` calls `speaker.speak` from daemon threads without locking `pyttsx3`. | `requirements.txt:1-7`, `ui_server.py:47, 71` |
| SEC-14 | **Informational** | **No device-identity / token / pairing architecture.** No concept of paired device IDs, revocable tokens, TTL pairing codes, or per-command permission tiers (read-only vs. desktop automation vs. shell apps). | Entire codebase |

---

## 10. Baseline Test Results

All tests were executed in read-only mode. No failing tests were fixed or modified.

| Suite | Exact Command | Result | Duration | Notes / Warnings |
|---|---|---|---|---|
| **Main Repo** | `python -m unittest discover -s tests -v` | **11 passed, 0 failed, 0 skipped** | `0.770s` | Covers `FolderOrganizer`, `RuleBrain`, `SecurityGuard`, `FakeAutomation`, and `TestHudServer`. **Note:** `test_jarvis.py:265` asserts `"/api/"` is NOT in `app.js`. |
| **Voice Benchmark** *(untracked)* | `jarvis_voice_benchmark\.venv\Scripts\python.exe -m unittest discover -s jarvis_voice_benchmark\tests -v` | **3 passed, 0 failed, 0 skipped** | `0.172s` | Tests metrics, validator leakage warning, and runner output. |
| **Voice Lab** *(untracked)* | `voice-lab\.venv\Scripts\python.exe -m unittest discover -s voice-lab\tests -v` | **13 passed, 0 failed, 0 skipped** | `0.235s` | Uses synthetic audio signals and mocked Whisper. |
| **CLI Smoke** | `python main.py --silent --once "help"` | **Exit 0** | — | Prints full help menu. |

No runtime or build errors occurred during baseline execution.

---

## 11. Existing Modules Suitable for Reuse

- **Retain As-Is (Core):**
  - `jarvis/brain/base.py` (`BrainResponse`, `Brain` Protocol)
  - `jarvis/brain/rule_brain.py` (`RuleBrain` — deterministic, zero-LLM router)
  - `jarvis/skills/organizer.py` (`FolderOrganizer` — dry-run, collision rename, undo history)
  - `jarvis/skills/automation.py` (`DesktopAutomation` — keep behind stricter authorization tier for `cmd`/`powershell`)
  - `jarvis/security/guard.py` (`SecurityGuard` — extend with stronger PIN hashing + rate limit, do not discard)
  - `jarvis/voice/speaker.py` (`Speaker` — add thread lock for `pyttsx3` in later phase)
- **Refactor Minimally (Later Phases):**
  - `jarvis/voice/listener.py` — extract STT backend so it accepts audio bytes/PCM buffers (not only `sr.Microphone()`).
  - `ui_server.py` — keep as thin local adapter or wrap new transport server; fix query-string stripping and `sw.js` API bypass.
  - `jarvis/ui/app.js` — add optional connected mode communicating with the centralized Python agent.

---

## 12. Recommended Additive Architecture

No existing modules need to be rewritten. Add the following cohesive modules in future phases:

```text
jarvis/
├── agent/                          # Centralized command execution service (single source of truth)
│   └── service.py                  # CommandService: auth check -> SecurityGuard -> RuleBrain -> structured event/reply
├── connection/                     # Transport layer (local LAN + secure tunnel + QR pairing)
│   ├── server.py                   # FastAPI/WebSocket or hardened HTTP+WS server with CORS/Origin/limits
│   ├── pairing.py                  # One-time expiring QR pairing tokens & session registry
│   └── protocol.py                 # Versioned JSON messages (command, audio_chunk, ack, status, ping/pong)
├── security/
│   ├── guard.py                    # [Existing] path validation, lock state, JSONL audit
│   └── device_auth.py              # Paired device registry, revocable bearer tokens, scrypt/PBKDF2 PIN hashing, rate limits, command tiers
└── voice/
    ├── listener.py                 # [Existing] local PC mic capture
    ├── speaker.py                  # [Existing] TTS output
    ├── audio_receiver.py           # Ingest mobile PCM/Opus/WAV chunks, resample/validate 16 kHz mono, VAD/push-to-talk framing
    └── stt_manager.py              # Unified English STT interface (pluggable faster-whisper tiny/base/small, lazy load, warmup)
```

---

## 13. Prioritized Technical Risks

1. **Remote Code Execution via `ALLOWED_APPS` (`cmd`/`powershell`) + `type_text`** — *Critical* if remote access is enabled before device auth + command permission tiers exist.
2. **Service Worker Caching of Future API Calls (`sw.js:56-70`)** — *High* functional/security risk (stale or leaked `/api/` responses) once unified on same origin.
3. **Unauthenticated HTTP/LAN & Plaintext PIN Fallback (`app.js:57`)** — *High* risk on home Wi-Fi when paired from Android without HTTPS/TLS.
4. **Blocking Global Lock on `POST /api/listen` (`ui_server.py:61`)** — *Medium* availability risk; freezes all API requests for up to 28 seconds.
5. **Unseen Test Data Deficit in STT Benchmark** — *Medium* quality risk; premature engine lock-in on `4 / 60` samples with duplicated `dev`/`test` sentence.
6. **Existing Test Assertion (`tests/test_jarvis.py:265`)** — *Low/Process* blocker; Phase 1+ PRs must intentionally update this test once PWA-to-agent connectivity is introduced.

---

## 14. Proposed Phase 1 Implementation Scope (For Approval Only — Not Started)

1. **Centralized Command Service (`jarvis/agent/service.py`):** Wrap existing `RuleBrain` and `SecurityGuard` behind a clean, thread-safe, transport-agnostic interface with structured request/response objects and device metadata in audit logs.
2. **Device Auth & Hardened Security (`jarvis/security/device_auth.py` + minimal `guard.py` hardening):** Strong salted PIN hashing (`hashlib.scrypt`), rate-limited unlock attempts, command risk tiers (restrict `cmd`/`powershell` by default for remote clients), and revocable device token storage.
3. **Local Server Fixes:** Strip query strings in static routing, add strict `Content-Length` validation & limits, exclude `/api/` and `/ws` from `sw.js` caching, and add unit tests covering these invariants.
4. **No QR pairing, no remote tunnel, and no mobile audio streaming yet** until the core command service and auth contract are verified locally.

---

## 15. Explicit Items That Must Not Be Changed Yet

- Do **not** modify `vercel.json` or `.vercelignore` (keep static PWA deployment intact until remote connectivity strategy is finalized).
- Do **not** delete or modify untracked `voice-lab/` or `jarvis_voice_benchmark/` directories (including recordings, models, and reports).
- Do **not** remove `RuleBrain`, `FolderOrganizer`, or `DesktopAutomation` core logic.
- Do **not** bind `ui_server.py` to `0.0.0.0` or expose it to the internet/LAN before `device_auth.py` is implemented and verified.
- Do **not** lock a final production STT engine until the benchmark dataset is expanded with unseen English test utterances.
- Do **not** alter `tests/test_jarvis.py:265` until the PWA client integration phase is explicitly approved.

---

*End of Phase 0 Audit Report. Awaiting user approval before beginning Phase 1.*
