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

let ws = null;
let scanStream = null;
let scanTimer = null;
let pollTimer = null;
let reconnectDelay = 1000;
let reconnectTimer = null;
let manualDisconnect = false;

function setBadge(text, cls = "") {
  connBadge.textContent = text;
  connBadge.className = `badge ${cls}`.trim();
}

function appendLog(who, text) {
  const div = document.createElement("div");
  div.className = `log-entry ${who}`;
  div.textContent = `${who === "user" ? "YOU" : "JARVIS"}: ${text}`;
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
      } else if (msg.type === "result") {
        appendLog("jarvis", msg.reply || "(empty)");
      } else if (msg.type === "error" || msg.type === "auth_error") {
        appendLog("jarvis", `Error: ${msg.error}`);
      }
    } catch {
      appendLog("jarvis", "Malformed server response.");
    }
  };

  ws.onclose = (event) => {
    ws = null;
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
