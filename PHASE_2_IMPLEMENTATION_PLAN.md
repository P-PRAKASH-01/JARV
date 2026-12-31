# J.A.R.V.I.S. — Phase 2: Android Device Pairing & Secure Local Connection Plan

**Date:** 2026-12-27  
**Baseline Commit:** `main` @ `e6e1227` (`Phase 1: add centralized CommandService, device_auth hardening, and local API validation`)  
**Status:** **DESIGN / PLAN ONLY — Awaiting explicit user approval before implementation.**  
**Scope Note:** No source code, dependencies, deployment configs, or git commits were modified in producing this plan.

---

## 1. Current Architecture Findings *(Verified Repository Facts)*

All items below were directly inspected against `main` @ `e6e1227`:

- **Git & Working Tree:** Clean on `main`, tracking `origin/main` (`e6e1227`). Untracked `voice-lab/` and `jarvis_voice_benchmark/` are ignored via `.gitignore`.
- **Centralized Command Execution ([jarvis/agent/service.py](file:///C:/Users/Admin/Documents/Extension/jarvis/agent/service.py)):**
  - `CommandService` is transport-independent and thread-safe (`threading.RLock`).
  - Accepts `CommandRequest(text, source, device_id, granted_tiers, speak, request_id)` and returns `CommandResult`.
  - `execute(..., device=DeviceRecord)` already enforces `device.allowed_tiers()`, rejects revoked devices (`frozenset()`), applies `UnlockRateLimiter`, and writes `source`, `device_id`, `tier`, and `request_id` to the JSONL audit log (`~/.jarvis/audit.log`).
- **Device Auth Foundation ([jarvis/security/device_auth.py](file:///C:/Users/Admin/Documents/Extension/jarvis/security/device_auth.py)):**
  - `DeviceAuthManager` persists `DeviceRecord` entries atomically to `~/.jarvis/devices.json`.
  - `register_device(label, tiers)` generates a 256-bit `secrets.token_urlsafe(32)` bearer token, returns it once, and stores **only its salted `scrypt` hash** (`N=16384, r=8, p=1, dklen=32`).
  - `authenticate_token(token)` skips revoked records and updates `last_seen_at` on success.
  - `DEFAULT_SOURCE_TIERS["remote"]` is already strictly `{PermissionTier.READ_ONLY}`.
  - `HIGH_RISK_SHELL` (`cmd`, `command prompt`, `powershell`) is blocked for `local_hud` and `remote` sources by default.
  - **Gap for Phase 2:** `authenticate_token()` currently scans active devices using `scrypt` per record (O(N) latency; fine for <20 devices, should add a `token_id` / `device_id` lookup prefix before scaling).
- **Local Desktop HUD Server ([ui_server.py](file:///C:/Users/Admin/Documents/Extension/ui_server.py)):**
  - Bound strictly to `127.0.0.1:8765`, plain HTTP/1.1 (`ThreadingHTTPServer`).
  - Validates `Host`/`Origin` as loopback-only, caps JSON body at `65536` bytes, strips query strings on static routes, sets `Cache-Control: no-store` on `/api/*`.
  - Routes `/api/command` and `/api/listen` through `CommandService` with `source="local_hud"`.
  - **Gap:** Must remain loopback-only (`127.0.0.1`). A **separate** TLS-enabled LAN listener will be added for paired Android devices rather than exposing `ui_server.py` to `0.0.0.0`.
- **PWA Frontend ([jarvis/ui/](file:///C:/Users/Admin/Documents/Extension/jarvis/ui/)):**
  - Deployed static-only to Vercel (`vercel.json`: `"outputDirectory": "jarvis/ui"`).
  - `jarvis/ui/app.js` contains **zero** `/api/` calls (enforced by `tests/test_jarvis.py:265`).
  - `jarvis/ui/sw.js` (`jarvis-hud-v4`) caches all same-origin `GET` responses using stale-while-revalidate — **must exclude `/api/` and `/ws` before sharing an origin with live APIs**.
- **Dependencies (`requirements.txt` vs. Host Python 3.11.0):**
  - Declared: `pyttsx3>=2.90`, `SpeechRecognition>=3.10.0`, `PyAudio>=0.2.14`, `faster-whisper>=1.0.0`.
  - Installed in host env (undeclared): `websockets 15.0.1`, `fastapi 0.118.1`, `uvicorn 0.37.0`, `PIL 12.3.0`.
  - **Missing:** `cryptography`, `pyOpenSSL`, `qrcode`, `segno`, `aiohttp`.

---

## 2. Recommended Pairing Architecture *(Proposed Design)*

Keep **two strictly separated listeners** inside one Python agent process:

1. **Loopback Admin/HUD Server (`ui_server.py`, `127.0.0.1:8765`):**
   - Only reachable from the desktop itself.
   - Hosts desktop-only pairing controls: **Start Pairing**, **Approve / Reject Device**, **List Paired Devices**, **Adjust Device Tiers**, **Revoke Device**.
   - Never exposed to `0.0.0.0` or the LAN.
2. **Dedicated LAN Companion Server (`jarvis/connection/lan_server.py`, opt-in `--lan`, default OFF):**
   - Binds to the PC's LAN interface (or `0.0.0.0` only when explicitly started with `--lan` **and** TLS is active).
   - Serves **only** authenticated TLS endpoints (`HTTPS` + `WSS`): pairing claim, device status, command execution, and disconnect.
   - **Zero** unauthenticated access to `/api/command`, `status`, or desktop skills.
   - All commands execute through the existing `CommandService` with `source="remote"` and the authenticated `DeviceRecord` (`READ_ONLY` by default).

### Pairing Session Lifecycle
- Desktop user clicks **Pair Android Device** (loopback only).
- `PairingManager` creates a temporary `PairingSession`:
  - `session_id`: `secrets.token_urlsafe(16)` (128-bit)
  - `secret`: `secrets.token_urlsafe(32)` (256-bit, stored in RAM as SHA-256/scrypt hash)
  - `expires_at`: `now + 90 seconds` (configurable 60–120s)
  - `state`: `PENDING_SCAN → CLAIMED_AWAITING_APPROVAL → APPROVED | REJECTED | EXPIRED | CANCELLED`
  - **One-time use:** First valid claim transitions to `CLAIMED_AWAITING_APPROVAL`; any second claim with the same `session_id` is rejected (`409` / audit logged).
- **QR Payload (NO permanent device token, NO PIN):**
  ```json
  {
    "v": 1,
    "host": "192.168.1.x",
    "port": 8766,
    "sid": "<ephemeral_session_id>",
    "sec": "<ephemeral_pairing_secret>",
    "fp": "<sha256_tls_cert_fingerprint>"
  }
  ```
- **Desktop Approval Gate:** Even after Android scans and submits `{sid, sec, device_label}`, **no token is issued until the user explicitly clicks Approve on the desktop HUD** (showing the device label and confirming a short 6-digit visual verification code derived from `SHA256(session_id || secret || cert_fp)`).
- Upon approval: `DeviceAuthManager.register_device(label, tiers={READ_ONLY})` generates the permanent bearer token, delivers it **once** over the encrypted TLS channel in the pairing completion response, and immediately destroys the pairing session.

---

## 3. Sequence Diagram *(Proposed Design)*

```mermaid
sequenceDiagram
    actor User
    participant PC as Desktop HUD (127.0.0.1:8765)
    participant PM as PairingManager + LAN TLS Server (:8766)
    participant Auth as DeviceAuthManager
    participant Phone as Android Companion (PWA)
    participant Agent as CommandService -> RuleBrain

    User->>PC: Click "Pair Device"
    PC->>PM: POST /api/pair/start (loopback only)
    PM-->>PC: {sid, sec, qr_svg, verify_code, expires_in: 90s}
    PC-->>User: Display QR Code + 6-digit Verify Code

    User->>Phone: Scan QR Code
    Phone->>PM: POST https://<LAN_IP>:8766/v1/pair/claim<br/>{sid, sec, device_label}
    Note over PM: Validate TLS, expiry, single-use,<br/>rate limit, constant-time secret check
    PM-->>Phone: {status: "awaiting_approval", verify_code}
    PM-->>PC: Pending approval event (label + verify_code)

    User->>PC: Verify code matches & click "Approve"
    PC->>PM: POST /api/pair/approve {sid} (loopback only)
    PM->>Auth: register_device(label, tiers={READ_ONLY})
    Auth-->>PM: (DeviceRecord, plaintext_token_once)
    PM-->>Phone: Poll/WSS receives {device_id, token, tiers: ["read_only"], desktop_name}
    Note over PM: PairingSession permanently destroyed

    Phone->>PM: WSS /v1/ws (Authorization: Bearer <token>)
    PM->>Auth: authenticate_token(token)
    Auth-->>PM: DeviceRecord (active, READ_ONLY)
    Phone->>PM: {type: "command", id, ts, nonce, text: "what time is it"}
    PM->>Agent: execute(CommandRequest(source="remote"), device=DeviceRecord)
    Agent-->>PM: CommandResult (allowed=True, tier="read_only")
    PM-->>Phone: {type: "result", id, reply, allowed, tier, status}

    User->>PC: Click "Revoke Device"
    PC->>Auth: revoke_device(device_id)
    PM-->>Phone: Close WSS immediately (code 4001)
```

---

## 4. Proposed File Structure *(Additive — Phase 2)*

```text
jarvis/
├── connection/                       # [NEW] Secure LAN transport & pairing
│   ├── __init__.py
│   ├── tls.py                        # Local root CA + LAN leaf cert generation (SAN = PC LAN IP + hostname) & SHA-256 fingerprint
│   ├── pairing.py                    # PairingSession, PairingManager (expiry, single-use, verify code, approval, replay protection)
│   ├── protocol.py                   # Versioned JSON message schemas, timestamp/nonce replay window validation
│   ├── qr.py                         # QR code SVG generator (no secret logging)
│   └── lan_server.py                 # Opt-in HTTPS/WSS server (default OFF, --lan), bearer auth, per-device rate limiting
├── security/
│   └── device_auth.py                # [EXTEND] Optional device_id-indexed token lookup (avoids O(N) scrypt scans)
├── ui/
│   ├── sw.js                         # [UPDATE] Exclude /api/, /v1/, /ws from service-worker caching
│   └── companion/                    # [NEW] Separate mobile-first pairing/companion route (keeps app.js untouched until ready)
│       ├── index.html
│       ├── companion.css
│       └── companion.js              # QR scanner, pairing status, connection indicator, tier display, disconnect
ui_server.py                          # [EXTEND] Loopback-only /api/pair/* and /api/devices/* endpoints
main.py                               # [EXTEND] Optional --lan flag (OFF by default) + clean shutdown/session wipe
tests/
└── test_phase2.py                    # [NEW] Unit + mocked TLS/WS pairing, auth, replay, revocation tests
```

> **Note:** Leaving `jarvis/ui/app.js` untouched initially preserves `tests/test_jarvis.py:265` (`assertNotIn("/api/", app_js)`) and Vercel static builds until desktop-HUD + companion UX is fully proven.

---

## 5. Protocol & Authentication Design *(Proposed Design)*

### Transport
- **TLS 1.2+ Mandatory** for LAN listener (`HTTPS` REST for pairing claim/poll/disconnect + `WSS` for low-latency command/status/heartbeat).
- **No plaintext HTTP/WS on LAN.**

### Token Format & Lookup
- Keep `DeviceAuthManager`'s `secrets.token_urlsafe(32)` entropy and `scrypt` storage.
- Optionally deliver bearer token to client as `jrv_<device_id>.<secret>` so the server performs an **O(1)** lookup by `device_id` before running `scrypt` verification (mitigates CPU DoS from invalid tokens).
- Token sent via `Authorization: Bearer <token>` on HTTPS and as the first encrypted auth message (or header where supported) on WSS — **never in URL query strings** (URLs leak into logs/history).

### Message Envelope (`WSS /v1/ws`)
Every client command carries replay protection:
```json
{
  "v": 1,
  "type": "command",
  "id": "msg_<uuid>",
  "ts": 1798311500,
  "nonce": "<16-byte-random-hex>",
  "text": "what time is it"
}
```
- Server rejects messages with `|now - ts| > 30s` or a `nonce` already seen in the per-session TTL cache (`60s`).
- Heartbeat: server sends `ping` every `20s`, drops dead sockets after `45s` of silence.
- Client reconnection: exponential backoff (`1s → 2s → 4s → max 15s`) with automatic re-auth; stops retrying immediately on `4001` (revoked/unauthorized).

### Rate Limiting
- **Pairing claim:** max 5 invalid attempts per source IP per minute → temporary block (`429`).
- **Authenticated device commands:** token-bucket limit (e.g., 30 commands/min per device).
- **Failed bearer auth:** max 5 failures per IP per minute → temporary block (`429`).
- **PIN unlock:** continues reusing Phase 1 `UnlockRateLimiter`.

### Safe Shutdown
- `SIGTERM` / `SIGINT` / `KeyboardInterrupt` cancels all active `PairingSession`s in RAM, closes all active WSS connections cleanly, and shuts down the LAN listener without leaving stale open sessions.

---

## 6. Android / PWA Feasibility Analysis

| Capability | PWA (Recommended First) | Native Android App (Fallback Only) |
|---|---|---|
| **QR Camera Scanning** | Supported via `getUserMedia` + `BarcodeDetector` (Chrome Android) or bundled JS decoder (`jsQR` fallback) **only in HTTPS secure context**. | Full native CameraX/ML Kit support. |
| **Same-Wi-Fi HTTPS/WSS** | Works **if** Android trusts the desktop's local CA cert (one-time cert install via Settings → Encryption & credentials) **or** local domain has a trusted cert. Self-signed untrusted certs break `fetch()` and `WSS` silently on Android Chrome. | Can perform **certificate pinning** against the QR's `fp` fingerprint directly with zero OS-wide CA install! |
| **Token Storage** | `localStorage` / `IndexedDB` (vulnerable to XSS; no hardware Keystore). Acceptable only with strict CSP, no third-party scripts, and `READ_ONLY` default. | Hardware-backed Android Keystore (`EncryptedSharedPreferences`). |
| **Mixed Content / Vercel Issue** | **CRITICAL:** A PWA served from `https://*.vercel.app` may be blocked by Chrome's **Private Network Access / Mixed Content** rules when connecting to `https://192.168.x.x:8766` (untrusted cert). Serving the companion UI **directly from the PC's HTTPS LAN server** avoids cross-origin issues once the local CA is trusted. | No browser CORS or mixed-content restrictions. |
| **Background Execution / Wake Word** | Limited (Phase 2 does not require background audio). | Required later *only* if always-on background wake word is needed. |

**Recommendation:** **Start with a mobile-first PWA served from the PC's LAN HTTPS server** (companion route) for Phase 2 pairing & command verification, using Chrome Android. **Only move to a lightweight native Android wrapper (e.g., Kotlin/TWA/Capacitor)** if one-time local CA certificate installation proves too frictional or if Phase 3+ requires OS-level cert pinning, Keystore storage, or background microphone capture.

---

## 7. Security Threat Analysis

| Threat | Mitigation in Phase 2 Design |
|---|---|
| **QR shoulder-surfing / replay** | Ephemeral 90s TTL, single-use claim state, mandatory desktop approval with 6-digit visual verification code. Permanent token is never in the QR. |
| **MITM on home Wi-Fi** | TLS 1.2+ mandatory; cert fingerprint (`fp`) embedded in QR and verified during pairing. No plaintext HTTP/WS on LAN. |
| **Brute-force pairing secret / token** | 256-bit `secrets.token_urlsafe(32)`, constant-time comparison, per-IP rate limiting (`429`). |
| **Replay of captured commands** | `ts` freshness window (`±30s`) + per-device `nonce` cache (`60s`) over TLS. |
| **Credential leakage in logs/URLs** | Tokens sent via `Authorization` header / WSS body only; never in URLs, QR codes, logs, or `/api/status`. Audit logs record `device_id`, never token/secret. |
| **Privilege escalation by paired phone** | Default tier is strictly `READ_ONLY`. Elevation to `SAFE_ACTION`/`INPUT_AUTOMATION` requires explicit loopback desktop action. `HIGH_RISK_SHELL` remains denied for `remote`. |
| **Stale / stolen phone** | Immediate revocation via `DeviceAuthManager.revoke_device()`, instant WSS disconnect (`4001`), and `authenticate_token()` rejects revoked devices immediately. |
| **Untrusted LAN host hitting desktop HUD** | `ui_server.py` stays strictly bound to `127.0.0.1:8765`; LAN server exposes zero admin/pairing-approval routes. |
| **Service Worker leaking/caching API responses** | Exclude `/api/`, `/v1/`, and `/ws` from `sw.js` cache handler. |

---

## 8. Dependencies & Justification

| Package | Status | Purpose | Justification |
|---|---|---|---|
| `cryptography` | **Missing** (needs install) | Generate local Root CA + LAN X.509 leaf certificate with SANs (PC LAN IP) and SHA-256 fingerprint. | Python stdlib cannot generate X.509 certificates. Industry-standard, no shell calls to `openssl`. |
| `qrcode` | **Missing** (needs install) | Generate clean QR SVG on desktop HUD (uses built-in SVG factory — no Pillow needed). | Minimal, pure-Python, well-maintained. |
| `websockets` | **Installed** (`15.0.1`), undeclared | Async `WSS` server with TLS `ssl.SSLContext` and heartbeat/close codes. | Already installed in environment; add explicit pin to `requirements.txt` in Phase 2. |

*No `fastapi`/`uvicorn` rewrite is required* — `websockets` + stdlib/minimal HTTPS handler avoids unnecessary churn and keeps the footprint small.

---

## 9. Implementation Milestones *(Post-Approval)*

1. **Milestone 2.1 — TLS Cert & Pairing Core:** `jarvis/connection/tls.py`, `pairing.py`, `protocol.py`, `qr.py`, plus `device_id`-indexed lookup in `device_auth.py`. Unit tests with mocked clocks/certs.
2. **Milestone 2.2 — Opt-in LAN Server:** `jarvis/connection/lan_server.py` (`--lan` flag in `main.py`, default OFF), bearer auth, rate limiting, replay cache, instant revocation disconnect, graceful shutdown.
3. **Milestone 2.3 — Desktop Pairing HUD Endpoints:** Loopback-only `/api/pair/*` and `/api/devices/*` in `ui_server.py` + `sw.js` `/api/`/`/v1/`/`/ws` cache bypass.
4. **Milestone 2.4 — Mobile Companion UI:** `jarvis/ui/companion/` (QR scanner, pairing confirmation, device status, read-only test command console, disconnect).
5. **Milestone 2.5 — Full Verification & LAN Test:** Automated suite (`test_phase2.py` + regressions) and manual Android-on-same-Wi-Fi pairing check.

---

## 10. Automated & Manual Testing Strategy

### Automated (`tests/test_phase2.py`, mocked network/certs where appropriate)
- Successful pairing end-to-end (start → claim → approve → token delivered once → WSS auth → `READ_ONLY` command succeeds).
- Expired pairing session rejected (`410 Gone`).
- Reused/replayed pairing session rejected (`409 Conflict`).
- Invalid pairing secret rejected (`403`) and triggers per-IP rate limit (`429`).
- Unapproved pairing session cannot obtain a token.
- Unauthorized/missing/malformed bearer token rejected.
- Revoked device immediately loses access (both new requests and active WSS closed with `4001`).
- Permission enforcement: newly paired device cannot run `organize`, `type`, or `open cmd`.
- Replay protection: duplicate `nonce` or stale `ts` rejected.
- Multiple simultaneous paired devices isolated cleanly (revoking device A does not disconnect device B).
- Interrupted connection / reconnect behavior & graceful shutdown session wipe.
- Existing regressions: all 26 tests in `test_jarvis.py` and `test_phase1.py` continue passing.

### Manual Verification (Same Wi-Fi + Real Android Phone)
- Trust local J.A.R.V.I.S. CA cert on Android Chrome.
- Start `python main.py --ui --lan` and confirm `ui_server.py` stays loopback-only while LAN TLS runs on `:8766`.
- Scan QR on Android → verify 6-digit code matches desktop → click **Approve** on desktop.
- Run `what time is it` (succeeds, `READ_ONLY`) and confirm `open notepad` / `open cmd` are denied.
- Toggle Wi-Fi off/on → confirm companion auto-reconnects cleanly.
- Click **Revoke** on desktop → confirm Android disconnects immediately and cannot reconnect.
- Confirm desktop voice input (`python main.py --voice`) still works unaffected.

---

## 11. Risks & Unresolved Decisions (Need Your Input)

1. **Android TLS Trust Friction:** Self-signed local CA requires a one-time manual certificate install on Android (Settings → Security → Install a certificate → CA certificate). *Alternative:* Defer browser PWA and build a tiny native Android wrapper with QR fingerprint pinning if one-time CA install is unacceptable.
2. **QR Decoder Fallback:** Chrome Android supports `BarcodeDetector`, while Firefox/older WebViews may not. Decision needed: rely on Chrome Android first, or bundle a small offline JS decoder (`jsQR`, MIT, zero network)?
3. **Token Format Change:** Adopting `jrv_<device_id>.<secret>` enables O(1) lookup while preserving Phase 1's `scrypt` hashing. Existing Phase 1 unprefixed tokens can remain supported via fallback scan.
4. **LAN Port & Firewall:** Default proposed LAN port `8766` (TCP). Windows Defender Firewall will prompt once on first `--lan` launch (allow Private networks only, never Public).

---

*End of Phase 2 Implementation Plan. Stopping here — awaiting explicit approval and decisions on §11 before modifying any code or installing dependencies.*
