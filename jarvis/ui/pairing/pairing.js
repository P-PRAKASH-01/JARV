const AVAILABLE_TIERS = [
  { id: "read_only", label: "read_only (time, help, preview)" },
  { id: "safe_action", label: "safe_action (open apps, organize)" },
  { id: "input_automation", label: "input_automation (type, dictation)" },
];

const pairStateBadge = document.getElementById("pairStateBadge");
const noticeBar = document.getElementById("noticeBar");
const startPairBtn = document.getElementById("startPairBtn");
const cancelPairBtn = document.getElementById("cancelPairBtn");
const qrPanel = document.getElementById("qrPanel");
const qrContainer = document.getElementById("qrContainer");
const verifyCodeEl = document.getElementById("verifyCode");
const expiresInEl = document.getElementById("expiresIn");
const companionUrlEl = document.getElementById("companionUrl");
const pairStatusText = document.getElementById("pairStatusText");
const approvalPanel = document.getElementById("approvalPanel");
const claimDeviceLabel = document.getElementById("claimDeviceLabel");
const approveBtn = document.getElementById("approveBtn");
const rejectBtn = document.getElementById("rejectBtn");
const refreshDevicesBtn = document.getElementById("refreshDevicesBtn");
const devicesList = document.getElementById("devicesList");

let activeSessionId = null;
let pollTimer = null;

function showNotice(message, kind = "") {
  if (!message) {
    noticeBar.hidden = true;
    return;
  }
  noticeBar.hidden = false;
  noticeBar.className = `notice ${kind}`.trim();
  noticeBar.textContent = message;
}

function setBadge(text, cls = "") {
  pairStateBadge.textContent = text;
  pairStateBadge.className = `badge ${cls}`.trim();
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function formatTimestamp(iso) {
  if (!iso) return "never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

async function apiJson(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function renderActiveSession(data) {
  const state = data.state || "idle";
  setBadge(state.toUpperCase(), state === "awaiting_approval" ? "warn" : state === "approved" ? "ok" : state === "expired" || state === "rejected" ? "err" : "");

  if (data.session_id) {
    activeSessionId = data.session_id;
  }
  if (typeof data.expires_in === "number") {
    expiresInEl.textContent = `${data.expires_in}s`;
  }
  if (data.verify_code) {
    verifyCodeEl.textContent = data.verify_code;
  }

  if (state === "pending_scan") {
    pairStatusText.textContent = "Waiting for phone to scan QR...";
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = false;
  } else if (state === "awaiting_approval") {
    pairStatusText.textContent = "Claimed — waiting for your approval.";
    claimDeviceLabel.textContent = data.device_label || "Android Companion";
    approvalPanel.hidden = false;
    cancelPairBtn.hidden = false;
  } else if (state === "approved") {
    pairStatusText.textContent = "Approved! Delivering token to phone...";
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = true;
    stopPolling();
    showNotice("Device approved. Waiting for it to connect over WSS.", "ok");
    loadDevices();
  } else if (state === "expired" || state === "rejected" || state === "cancelled" || state === "idle") {
    pairStatusText.textContent = state === "idle" ? "No active pairing session." : `Session ${state}.`;
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = true;
    stopPolling();
    if (state !== "idle") {
      activeSessionId = null;
    }
  }
}

async function pollPairStatus() {
  try {
    const data = await apiJson("/api/pair/status");
    renderActiveSession(data);
  } catch (err) {
    showNotice(err.message, "error");
    stopPolling();
  }
}

function startPolling() {
  stopPolling();
  pollTimer = setInterval(pollPairStatus, 1200);
}

startPairBtn.addEventListener("click", async () => {
  showNotice("");
  try {
    const data = await apiJson("/api/pair/start", {
      method: "POST",
      body: JSON.stringify({}),
    });
    activeSessionId = data.session_id;
    qrContainer.innerHTML = data.qr_svg || "";
    verifyCodeEl.textContent = data.verify_code || "------";
    expiresInEl.textContent = `${data.expires_in}s`;
    companionUrlEl.textContent = `https://${data.host}:${data.port}/companion`;
    qrPanel.hidden = false;
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = false;
    setBadge("PENDING_SCAN", "warn");
    pairStatusText.textContent = "Waiting for phone to scan QR...";
    startPolling();
  } catch (err) {
    showNotice(err.message, "error");
  }
});

cancelPairBtn.addEventListener("click", async () => {
  try {
    await apiJson("/api/pair/cancel", { method: "POST", body: JSON.stringify({}) });
    qrPanel.hidden = true;
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = true;
    activeSessionId = null;
    stopPolling();
    setBadge("IDLE");
    showNotice("Pairing session cancelled.", "");
  } catch (err) {
    showNotice(err.message, "error");
  }
});

approveBtn.addEventListener("click", async () => {
  if (!activeSessionId) return;
  try {
    const data = await apiJson("/api/pair/approve", {
      method: "POST",
      body: JSON.stringify({ session_id: activeSessionId }),
    });
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = true;
    stopPolling();
    setBadge("APPROVED", "ok");
    pairStatusText.textContent = `Approved (${data.device.device_id}).`;
    showNotice(`Approved '${data.device.label}' with read_only access.`, "ok");
    await loadDevices();
  } catch (err) {
    showNotice(err.message, "error");
  }
});

rejectBtn.addEventListener("click", async () => {
  if (!activeSessionId) return;
  try {
    await apiJson("/api/pair/reject", {
      method: "POST",
      body: JSON.stringify({ session_id: activeSessionId }),
    });
    approvalPanel.hidden = true;
    cancelPairBtn.hidden = true;
    stopPolling();
    setBadge("REJECTED", "err");
    pairStatusText.textContent = "Pairing rejected.";
    showNotice("Pairing request rejected.", "");
  } catch (err) {
    showNotice(err.message, "error");
  }
});

async function saveTiers(deviceId, tiers) {
  try {
    await apiJson("/api/devices/tiers", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId, tiers }),
    });
    showNotice(`Updated permissions for ${deviceId}: ${tiers.join(", ") || "none"}`, "ok");
    await loadDevices();
  } catch (err) {
    showNotice(err.message, "error");
  }
}

async function revokeDevice(deviceId, label) {
  if (!window.confirm(`Revoke '${label}' (${deviceId})? It will disconnect immediately.`)) {
    return;
  }
  try {
    await apiJson("/api/devices/revoke", {
      method: "POST",
      body: JSON.stringify({ device_id: deviceId }),
    });
    showNotice(`Revoked '${label}' (${deviceId}).`, "ok");
    await loadDevices();
  } catch (err) {
    showNotice(err.message, "error");
  }
}

function renderDevices(devices) {
  devicesList.innerHTML = "";
  if (!devices.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No devices paired yet.";
    devicesList.appendChild(empty);
    return;
  }

  for (const device of devices) {
    const card = document.createElement("div");
    card.className = `device-card${device.revoked ? " revoked" : ""}`;

    const top = document.createElement("div");
    top.className = "device-top";
    const info = document.createElement("div");
    const name = document.createElement("div");
    name.className = "device-name";
    name.textContent = device.label || "Unnamed device";
    const sub = document.createElement("div");
    sub.className = "device-sub";
    sub.textContent = `${device.device_id} · last seen: ${formatTimestamp(device.last_seen_at)}`;
    info.appendChild(name);
    info.appendChild(sub);

    const statusBadge = document.createElement("span");
    if (device.revoked) {
      statusBadge.className = "badge err";
      statusBadge.textContent = "REVOKED";
    } else if (device.connected) {
      statusBadge.className = "badge ok";
      statusBadge.textContent = "CONNECTED";
    } else {
      statusBadge.className = "badge";
      statusBadge.textContent = "OFFLINE";
    }

    top.appendChild(info);
    top.appendChild(statusBadge);
    card.appendChild(top);

    const tierRow = document.createElement("div");
    tierRow.className = "tier-row";
    const activeSet = new Set(device.tiers || []);
    const checkboxes = [];
    for (const tier of AVAILABLE_TIERS) {
      const label = document.createElement("label");
      const input = document.createElement("input");
      input.type = "checkbox";
      input.value = tier.id;
      input.checked = activeSet.has(tier.id);
      input.disabled = Boolean(device.revoked);
      checkboxes.push(input);
      const span = document.createElement("span");
      span.textContent = tier.label;
      label.appendChild(input);
      label.appendChild(span);
      tierRow.appendChild(label);
    }
    card.appendChild(tierRow);

    if (!device.revoked) {
      const actions = document.createElement("div");
      actions.className = "btn-row";
      const saveBtn = document.createElement("button");
      saveBtn.className = "btn small primary";
      saveBtn.textContent = "Save Tiers";
      saveBtn.addEventListener("click", () => {
        const selected = checkboxes.filter((cb) => cb.checked).map((cb) => cb.value);
        saveTiers(device.device_id, selected);
      });

      const revokeBtn = document.createElement("button");
      revokeBtn.className = "btn small warn";
      revokeBtn.textContent = "Revoke";
      revokeBtn.addEventListener("click", () => revokeDevice(device.device_id, device.label));

      actions.appendChild(saveBtn);
      actions.appendChild(revokeBtn);
      card.appendChild(actions);
    }

    devicesList.appendChild(card);
  }
}

async function loadDevices() {
  try {
    const data = await apiJson("/api/devices");
    renderDevices(data.devices || []);
  } catch (err) {
    showNotice(err.message, "error");
  }
}

refreshDevicesBtn.addEventListener("click", loadDevices);

(async () => {
  await loadDevices();
  try {
    const status = await apiJson("/api/pair/status");
    renderActiveSession(status);
    if (status.active) {
      startPolling();
    }
  } catch {
    // Ignore initial status error
  }
})();
