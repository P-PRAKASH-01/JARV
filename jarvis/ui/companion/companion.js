const STORE_KEY = "jarvis_companion_session_v1";

const connBadge = document.getElementById("connBadge");
const pairCard = document.getElementById("pairCard");
const sessionCard = document.getElementById("sessionCard");
const scanBtn = document.getElementById("scanBtn");
const stopScanBtn = document.getElementById("stopScanBtn");
const qrVideo = document.getElementById("qrVideo");
const deviceLabelInput = document.getElementById("deviceLabel");
const manualPayload = document.getElementById("manualPayload");
const claimBtn = document.getElementById("claimBtn");
const pairStatus = document.getElementById("pairStatus");
const desktopNameEl = document.getElementById("desktopName");
const deviceIdEl = document.getElementById("deviceId");
const deviceTiersEl = document.getElementById("deviceTiers");
const cmdForm = document.getElementById("cmdForm");
const cmdInput = document.getElementById("cmdInput");
const cmdLog = document.getElementById("cmdLog");
const disconnectBtn = document.getElementById("disconnectBtn");
const pttBtn = document.getElementById("pttBtn");
const pttCancelBtn = document.getElementById("pttCancelBtn");
const pttStatus = document.getElementById("pttStatus");
const micMeterFill = document.getElementById("micMeterFill");
const speakOnLaptop = document.getElementById("speakOnLaptop");

const TARGET_SAMPLE_RATE = 16000;
const CHUNK_SAMPLES = 4096;
const MAX_RECORD_SECONDS = 20;

let ws = null;
let scanStream = null;
let scanTimer = null;
let pollTimer = null;
let reconnectDelay = 1000;
let reconnectTimer = null;
let manualDisconnect = false;

let isRecording = false;
let activeStreamId = null;
let chunkSeq = 0;
let audioCtx = null;
let micStream = null;
let micSource = null;
let processorNode = null;
let workletUrl = null;
let pendingPcm = [];
let recordStartedAt = 0;
let recordTimer = null;

function setBadge(text, cls = "") {
  connBadge.textContent = text;
  connBadge.className = `badge ${cls}`.trim();
}

function appendLog(who, text) {
  const div = document.createElement("div");
  div.className = `log-entry ${who}`;
  const label = who === "user" ? "YOU" : who === "heard" ? "HEARD" : "JARVIS";
  div.textContent = `${label}: ${text}`;
  cmdLog.appendChild(div);
  cmdLog.scrollTop = cmdLog.scrollHeight;
}

function loadSession() {
  try {
    return JSON.parse(localStorage.getItem(STORE_KEY) || "null");
  } catch {
    return null;
  }
}

function saveSession(session) {
  localStorage.setItem(STORE_KEY, JSON.stringify(session));
}

function clearSession() {
  localStorage.removeItem(STORE_KEY);
}

function stopScanner() {
  if (scanTimer) {
    clearInterval(scanTimer);
    scanTimer = null;
  }
  if (scanStream) {
    scanStream.getTracks().forEach((t) => t.stop());
    scanStream = null;
  }
  qrVideo.hidden = true;
  stopScanBtn.hidden = true;
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function showPairedUI(session) {
  pairCard.hidden = true;
  sessionCard.hidden = false;
  desktopNameEl.textContent = session.desktop_name || "J.A.R.V.I.S. Desktop";
  deviceIdEl.textContent = session.device_id || "—";
  deviceTiersEl.textContent = (session.tiers || ["read_only"]).join(", ");
}

function showPairUI() {
  sessionCard.hidden = true;
  pairCard.hidden = false;
  setBadge("DISCONNECTED");
}

function randomNonce() {
  const arr = new Uint8Array(12);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

function connectWs(session) {
  if (!session?.token || !session?.ws_port) return;
  if (ws) {
    ws.close();
    ws = null;
  }
  manualDisconnect = false;
  const proto = window.location.protocol === "https:" ? "wss" : "ws";
  const host = session.host || window.location.hostname;
  setBadge("CONNECTING");
  ws = new WebSocket(`${proto}://${host}:${session.ws_port}/v1/ws`);

  ws.onopen = () => {
    ws.send(JSON.stringify({ v: 1, type: "auth", token: session.token }));
  };

  ws.onmessage = (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === "auth_ok") {
        reconnectDelay = 1000;
        setBadge("CONNECTED", "ok");
        deviceTiersEl.textContent = (msg.tiers || ["read_only"]).join(", ");
      } else if (msg.type === "transcript") {
        if (msg.text) {
          appendLog("heard", msg.text);
          pttStatus.textContent = "Running command...";
        } else {
          pttStatus.textContent = "Didn't catch that.";
        }
      } else if (msg.type === "result") {
        appendLog("jarvis", msg.reply || "(empty)");
        if (!isRecording) {
          pttStatus.textContent = "Mic ready";
        }
      } else if (msg.type === "error" || msg.type === "auth_error") {
        appendLog("jarvis", `Error: ${msg.error}`);
        if (!isRecording) {
          pttStatus.textContent = `Error: ${msg.error}`;
        }
      }
    } catch {
      appendLog("jarvis", "Malformed server response.");
    }
  };

  ws.onclose = (event) => {
    ws = null;
    if (isRecording) {
      cleanupAudioCapture();
      setPttUiIdle("Disconnected");
    }
    if (event.code === 4001) {
      setBadge("REVOKED", "err");
      clearSession();
      showPairUI();
      pairStatus.textContent = "Device was disconnected or revoked by desktop.";
      return;
    }
    setBadge("OFFLINE", "err");
    if (!manualDisconnect && loadSession()) {
      reconnectTimer = setTimeout(() => {
        reconnectDelay = Math.min(15000, reconnectDelay * 2);
        connectWs(loadSession());
      }, reconnectDelay);
    }
  };
}

scanBtn.addEventListener("click", async () => {
  if (!("BarcodeDetector" in window)) {
    pairStatus.textContent = "Camera BarcodeDetector unavailable in this browser. Paste the QR JSON below.";
    return;
  }
  try {
    scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    qrVideo.srcObject = scanStream;
    qrVideo.hidden = false;
    stopScanBtn.hidden = false;
    await qrVideo.play();
    const detector = new BarcodeDetector({ formats: ["qr_code"] });
    scanTimer = setInterval(async () => {
      try {
        const codes = await detector.detect(qrVideo);
        if (codes.length && codes[0].rawValue) {
          manualPayload.value = codes[0].rawValue;
          stopScanner();
          pairStatus.textContent = "QR scanned! Tap 'Request Pairing'.";
        }
      } catch {
        // Ignore transient decode errors
      }
    }, 350);
  } catch (err) {
    pairStatus.textContent = `Camera error: ${err.message}`;
  }
});

stopScanBtn.addEventListener("click", stopScanner);

claimBtn.addEventListener("click", async () => {
  stopPolling();
  let parsed;
  try {
    parsed = JSON.parse(manualPayload.value.trim());
  } catch {
    pairStatus.textContent = "Invalid QR JSON payload.";
    return;
  }
  const baseUrl = window.location.origin;
  const label = (deviceLabelInput.value || navigator.userAgent.slice(0, 24)).trim();
  pairStatus.textContent = "Requesting pairing...";

  try {
    const res = await fetch(`${baseUrl}/v1/pair/claim`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sid: parsed.sid, sec: parsed.sec, device_label: label }),
    });
    const data = await res.json();
    if (!res.ok) {
      pairStatus.textContent = `Pairing denied: ${data.error || res.status}`;
      return;
    }
    pairStatus.textContent = `Verify code on desktop: ${data.verify_code} (waiting for approval...)`;
    pollTimer = setInterval(async () => {
      try {
        const pRes = await fetch(`${baseUrl}/v1/pair/status`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ sid: parsed.sid, sec: parsed.sec }),
        });
        const pData = await pRes.json();
        if (!pRes.ok) {
          stopPolling();
          pairStatus.textContent = `Pairing stopped: ${pData.error || pRes.status}`;
          return;
        }
        if (pData.status === "approved" && pData.token) {
          stopPolling();
          const session = {
            host: parsed.host || window.location.hostname,
            ws_port: pData.ws_port || parsed.ws_port,
            device_id: pData.device_id,
            token: pData.token,
            tiers: pData.tiers,
            desktop_name: pData.desktop_name,
          };
          saveSession(session);
          manualPayload.value = "";
          showPairedUI(session);
          connectWs(session);
        } else if (pData.status === "rejected" || pData.status === "cancelled") {
          stopPolling();
          pairStatus.textContent = `Pairing ${pData.status} on desktop.`;
        }
      } catch {
        // Retry on transient error
      }
    }, 1500);
  } catch (err) {
    pairStatus.textContent = `Connection error: ${err.message}`;
  }
});

function downsampleFloat32(buffer, inputRate, outputRate) {
  if (inputRate === outputRate) return buffer;
  const ratio = inputRate / outputRate;
  const newLength = Math.floor(buffer.length / ratio);
  const result = new Float32Array(newLength);
  for (let i = 0; i < newLength; i++) {
    const pos = i * ratio;
    const idx = Math.floor(pos);
    const frac = pos - idx;
    const s0 = buffer[idx] || 0;
    const s1 = buffer[idx + 1] !== undefined ? buffer[idx + 1] : s0;
    result[i] = s0 + (s1 - s0) * frac;
  }
  return result;
}

function float32ToInt16Bytes(floatSamples) {
  const buf = new ArrayBuffer(floatSamples.length * 2);
  const view = new DataView(buf);
  for (let i = 0; i < floatSamples.length; i++) {
    const clamped = Math.max(-1, Math.min(1, floatSamples[i]));
    view.setInt16(i * 2, clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff, true);
  }
  return new Uint8Array(buf);
}

function bytesToBase64(bytes) {
  let binary = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + step));
  }
  return btoa(binary);
}

function updateMeter(samples) {
  let sum = 0;
  for (let i = 0; i < samples.length; i++) {
    sum += samples[i] * samples[i];
  }
  const rms = Math.sqrt(sum / Math.max(1, samples.length));
  const pct = Math.min(100, Math.round(rms * 350));
  micMeterFill.style.width = `${pct}%`;
}

function flushPendingPcm(force = false) {
  if (!ws || ws.readyState !== WebSocket.OPEN || !activeStreamId) return;
  while (pendingPcm.length >= CHUNK_SAMPLES || (force && pendingPcm.length > 0)) {
    const take = force ? Math.min(pendingPcm.length, CHUNK_SAMPLES) : CHUNK_SAMPLES;
    const slice = pendingPcm.splice(0, take);
    const bytes = float32ToInt16Bytes(slice);
    ws.send(
      JSON.stringify({
        v: 1,
        type: "audio_chunk",
        id: `chk_${activeStreamId}_${chunkSeq}`,
        stream_id: activeStreamId,
        seq: chunkSeq,
        data: bytesToBase64(bytes),
      })
    );
    chunkSeq += 1;
  }
}

function handleRawMicFrame(rawSamples) {
  if (!isRecording || !audioCtx) return;
  updateMeter(rawSamples);
  const resampled = downsampleFloat32(rawSamples, audioCtx.sampleRate, TARGET_SAMPLE_RATE);
  for (let i = 0; i < resampled.length; i++) {
    pendingPcm.push(resampled[i]);
  }
  flushPendingPcm(false);
}

function cleanupAudioCapture() {
  if (recordTimer) {
    clearInterval(recordTimer);
    recordTimer = null;
  }
  if (processorNode) {
    try {
      processorNode.disconnect();
    } catch {
      // ignore
    }
    if ("onaudioprocess" in processorNode) {
      processorNode.onaudioprocess = null;
    }
    processorNode = null;
  }
  if (micSource) {
    try {
      micSource.disconnect();
    } catch {
      // ignore
    }
    micSource = null;
  }
  if (micStream) {
    micStream.getTracks().forEach((t) => t.stop());
    micStream = null;
  }
  if (audioCtx) {
    audioCtx.close().catch(() => {});
    audioCtx = null;
  }
  if (workletUrl) {
    URL.revokeObjectURL(workletUrl);
    workletUrl = null;
  }
  micMeterFill.style.width = "0%";
  isRecording = false;
}

function setPttUiIdle(statusText = "Mic ready") {
  pttBtn.classList.remove("recording");
  pttBtn.textContent = "Tap to Speak";
  pttCancelBtn.hidden = true;
  pttStatus.textContent = statusText;
}

async function startPushToTalk() {
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    pttStatus.textContent = "Not connected to desktop.";
    return;
  }
  if (!window.isSecureContext) {
    pttStatus.textContent = "Open this page over HTTPS so Chrome allows microphone access.";
    return;
  }
  if (!navigator.mediaDevices?.getUserMedia) {
    pttStatus.textContent = "Microphone API unavailable in this browser.";
    return;
  }
  const streamId = `aud_${Date.now()}_${randomNonce().slice(0, 6)}`;
  pendingPcm = [];
  chunkSeq = 0;
  activeStreamId = streamId;

  try {
    try {
      micStream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
    } catch (innerErr) {
      if (innerErr?.name === "OverconstrainedError") {
        micStream = await navigator.mediaDevices.getUserMedia({ audio: true });
      } else {
        throw innerErr;
      }
    }
  } catch (err) {
    activeStreamId = null;
    if (err?.name === "NotAllowedError" || err?.name === "PermissionDeniedError") {
      pttStatus.textContent =
        "Mic blocked. Chrome address bar icon -> Permissions -> Microphone -> Allow (and check Android Settings -> Apps -> Chrome -> Permissions -> Microphone).";
    } else if (err?.name === "NotFoundError") {
      pttStatus.textContent = "No microphone found on this device.";
    } else if (err?.name === "NotReadableError") {
      pttStatus.textContent = "Microphone is busy in another app.";
    } else {
      pttStatus.textContent = `Mic error (${err?.name || "error"}): ${err?.message || err}`;
    }
    return;
  }

  const AudioCtx = window.AudioContext || window.webkitAudioContext;
  audioCtx = new AudioCtx();
  await audioCtx.resume();
  micSource = audioCtx.createMediaStreamSource(micStream);

  ws.send(
    JSON.stringify({
      v: 1,
      type: "audio_start",
      id: `start_${streamId}`,
      stream_id: streamId,
      ts: Math.floor(Date.now() / 1000),
      nonce: randomNonce(),
      sample_rate: TARGET_SAMPLE_RATE,
      channels: 1,
      format: "pcm_s16le",
    })
  );

  isRecording = true;
  recordStartedAt = Date.now();
  pttBtn.classList.add("recording");
  pttBtn.textContent = "Tap to Send";
  pttCancelBtn.hidden = false;
  pttStatus.textContent = `Recording 0.0s / ${MAX_RECORD_SECONDS}s`;

  // Prefer AudioWorklet when supported; fall back to ScriptProcessorNode if needed.
  let usedWorklet = false;
  if (audioCtx.audioWorklet && typeof AudioWorkletNode !== "undefined") {
    try {
      const workletCode = `
        class PcmTap extends AudioWorkletProcessor {
          process(inputs) {
            const input = inputs[0];
            if (input && input[0] && input[0].length) {
              this.port.postMessage(input[0].slice(0));
            }
            return true;
          }
        }
        registerProcessor("pcm-tap", PcmTap);
      `;
      workletUrl = URL.createObjectURL(new Blob([workletCode], { type: "application/javascript" }));
      await audioCtx.audioWorklet.addModule(workletUrl);
      const node = new AudioWorkletNode(audioCtx, "pcm-tap");
      node.port.onmessage = (ev) => handleRawMicFrame(ev.data);
      micSource.connect(node);
      processorNode = node;
      usedWorklet = true;
    } catch {
      usedWorklet = false;
    }
  }

  if (!usedWorklet) {
    const scriptNode = audioCtx.createScriptProcessor(4096, 1, 1);
    scriptNode.onaudioprocess = (ev) => {
      const data = ev.inputBuffer.getChannelData(0);
      handleRawMicFrame(new Float32Array(data));
    };
    micSource.connect(scriptNode);
    scriptNode.connect(audioCtx.destination);
    processorNode = scriptNode;
  }

  recordTimer = setInterval(() => {
    const elapsed = (Date.now() - recordStartedAt) / 1000;
    pttStatus.textContent = `Recording ${elapsed.toFixed(1)}s / ${MAX_RECORD_SECONDS}s`;
    if (elapsed >= MAX_RECORD_SECONDS) {
      stopPushToTalk(true);
    }
  }, 200);
}

function stopPushToTalk(sendAudio = true) {
  const streamId = activeStreamId;
  if (!isRecording) return;

  if (sendAudio) {
    flushPendingPcm(true);
  }
  cleanupAudioCapture();
  activeStreamId = null;
  pendingPcm = [];

  if (!ws || ws.readyState !== WebSocket.OPEN || !streamId) {
    setPttUiIdle("Mic ready");
    return;
  }

  if (sendAudio) {
    ws.send(
      JSON.stringify({
        v: 1,
        type: "audio_end",
        id: `end_${streamId}`,
        stream_id: streamId,
        ts: Math.floor(Date.now() / 1000),
        nonce: randomNonce(),
        speak: Boolean(speakOnLaptop?.checked),
      })
    );
    setPttUiIdle("Transcribing...");
  } else {
    ws.send(
      JSON.stringify({
        v: 1,
        type: "audio_cancel",
        id: `cancel_${streamId}`,
        stream_id: streamId,
      })
    );
    setPttUiIdle("Cancelled");
  }
}

pttBtn.addEventListener("click", () => {
  if (isRecording) {
    stopPushToTalk(true);
  } else {
    startPushToTalk();
  }
});

pttCancelBtn.addEventListener("click", () => {
  stopPushToTalk(false);
});

cmdForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const text = cmdInput.value.trim();
  if (!text) return;
  cmdInput.value = "";
  appendLog("user", text);
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    appendLog("jarvis", "Not connected to desktop.");
    return;
  }
  ws.send(
    JSON.stringify({
      v: 1,
      type: "command",
      id: `msg_${Date.now()}`,
      ts: Math.floor(Date.now() / 1000),
      nonce: randomNonce(),
      text,
    })
  );
});

disconnectBtn.addEventListener("click", async () => {
  if (isRecording) {
    stopPushToTalk(false);
  }
  manualDisconnect = true;
  if (reconnectTimer) clearTimeout(reconnectTimer);
  const session = loadSession();
  if (session?.token) {
    try {
      await fetch(`${window.location.origin}/v1/disconnect`, {
        method: "POST",
        headers: { Authorization: `Bearer ${session.token}` },
      });
    } catch {
      // Ignore network errors on disconnect
    }
  }
  if (ws) ws.close();
  clearSession();
  showPairUI();
  pairStatus.textContent = "Disconnected.";
});

const existing = loadSession();
if (existing?.token) {
  showPairedUI(existing);
  connectWs(existing);
}
