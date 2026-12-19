const transcript = document.getElementById("transcript");
const commandForm = document.getElementById("commandForm");
const commandInput = document.getElementById("commandInput");
const micBtn = document.getElementById("micBtn");
const micBtnText = document.getElementById("micBtnText");
const speakToggle = document.getElementById("speakToggle");
const reactorStage = document.getElementById("reactorStage");
const coreLabel = document.getElementById("coreLabel");
const lockPill = document.getElementById("lockPill");
const dictationPill = document.getElementById("dictationPill");
const modePill = document.getElementById("modePill");
const dictationBtn = document.getElementById("dictationBtn");
const auditFeed = document.getElementById("auditFeed");
const pinInput = document.getElementById("pinInput");
const installBtn = document.getElementById("installBtn");

const AUDIT_KEY = "jarvis_audit_log_v1";
const PIN_KEY = "jarvis_pin_v1";

const state = {
  locked: false,
  dictationMode: false,
  dictationBuffer: [],
  pendingDirHandle: null,
  deferredInstallPrompt: null,
};

const CATEGORY_MAP = {
  Images: new Set([".jpg", ".jpeg", ".png", ".gif", ".bmp", ".svg", ".webp", ".ico", ".heic"]),
  Documents: new Set([".pdf", ".doc", ".docx", ".txt", ".md", ".rtf", ".odt", ".xls", ".xlsx", ".csv", ".ppt", ".pptx"]),
  Videos: new Set([".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm"]),
  Audio: new Set([".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a", ".wma"]),
  Archives: new Set([".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"]),
  Code: new Set([".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".css", ".json", ".yaml", ".yml", ".xml", ".sql", ".sh", ".ps1"]),
  Installers: new Set([".exe", ".msi", ".msix", ".bat", ".cmd", ".dmg", ".pkg", ".deb"]),
};

function updateClock() {
  document.getElementById("hudClock").textContent = new Date().toLocaleTimeString();
}
setInterval(updateClock, 1000);
updateClock();

function getAuditLog() {
  try {
    return JSON.parse(localStorage.getItem(AUDIT_KEY) || "[]");
  } catch {
    return [];
  }
}

function logAudit(action, detail, allowed = true) {
  const entries = getAuditLog();
  entries.unshift({
    timestamp: new Date().toISOString(),
    action,
    detail,
    allowed,
  });
  localStorage.setItem(AUDIT_KEY, JSON.stringify(entries.slice(0, 40)));
  renderAudit(entries.slice(0, 40));
}

function renderAudit(entries = getAuditLog()) {
  auditFeed.innerHTML = "";
  if (!entries.length) {
    auditFeed.innerHTML = '<div class="audit-empty">No audit events recorded yet.</div>';
    return;
  }
  for (const item of entries) {
    const div = document.createElement("div");
    div.className = `audit-item ${item.allowed ? "" : "blocked"}`;
    const time = (item.timestamp || "").split("T")[1]?.slice(0, 8) || "";

    const meta = document.createElement("div");
    meta.className = "audit-meta";
    const actionSpan = document.createElement("span");
    actionSpan.textContent = item.action || "";
    const timeSpan = document.createElement("span");
    timeSpan.textContent = time;
    meta.appendChild(actionSpan);
    meta.appendChild(timeSpan);

    const detail = document.createElement("div");
    detail.textContent = item.detail || "";

    div.appendChild(meta);
    div.appendChild(detail);
    auditFeed.appendChild(div);
  }
}

function appendMessage(sender, text) {
  const div = document.createElement("div");
  div.className = `msg ${sender}`;
  const tag = document.createElement("span");
  tag.className = "tag";
  tag.textContent = sender === "user" ? "YOU" : "J.A.R.V.I.S.";
  const p = document.createElement("p");
  p.textContent = text;
  div.appendChild(tag);
  div.appendChild(p);
  transcript.appendChild(div);
  transcript.scrollTop = transcript.scrollHeight;
}

function speakText(text) {
  if (!speakToggle.checked || !("speechSynthesis" in window) || !text.trim()) return;
  window.speechSynthesis.cancel();
  const utterance = new SpeechSynthesisUtterance(text);
  utterance.rate = 1.02;
  utterance.pitch = 0.95;
  window.speechSynthesis.speak(utterance);
}

function syncUIState() {
  if (state.locked) {
    lockPill.textContent = "SECURITY: LOCKED";
    lockPill.classList.add("locked");
    reactorStage.dataset.state = "locked";
    coreLabel.textContent = "LOCKED";
  } else {
    lockPill.textContent = "SECURITY: UNLOCKED";
    lockPill.classList.remove("locked");
    if (reactorStage.dataset.state === "locked") {
      reactorStage.dataset.state = "idle";
      coreLabel.textContent = "STANDBY";
    }
  }

  if (state.dictationMode) {
    dictationPill.textContent = "DICTATION: ON";
    dictationPill.classList.add("active");
    dictationBtn.textContent = "Stop Dictation";
  } else {
    dictationPill.textContent = "DICTATION: OFF";
    dictationPill.classList.remove("active");
    dictationBtn.textContent = "Start Dictation";
  }

  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  modePill.textContent = SpeechRecognition ? "MODE: OFFLINE PWA + VOICE" : "MODE: OFFLINE PWA";
}

function categorizeFile(name) {
  const dot = name.lastIndexOf(".");
  const ext = dot >= 0 ? name.slice(dot).toLowerCase() : "";
  for (const [category, exts] of Object.entries(CATEGORY_MAP)) {
    if (exts.has(ext)) return category;
  }
  return "Others";
}

async function organizeLocalFolder(dryRun) {
  if (state.locked) {
    logAudit("organize.blocked", "Blocked folder organize while locked", false);
    return "Jarvis is locked. Enter your PIN and click Unlock first.";
  }
  if (!("showDirectoryPicker" in window)) {
    return "Your browser does not support the File System Access API. Use Chrome or Edge on Desktop to organize local folders.";
  }

  try {
    const dirHandle = await window.showDirectoryPicker({ mode: dryRun ? "read" : "readwrite" });
    const counts = {};
    const moves = [];

    for await (const [name, handle] of dirHandle.entries()) {
      if (handle.kind !== "file" || name.startsWith(".")) continue;
      const category = categorizeFile(name);
      counts[category] = (counts[category] || 0) + 1;
      moves.push({ name, handle, category });
    }

    if (!moves.length) {
      return `No files needed organizing in "${dirHandle.name}".`;
    }

    const breakdown = Object.entries(counts)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([cat, count]) => `${count} ${cat}`)
      .join(", ");

    if (dryRun) {
      logAudit("organize.preview", `Previewed ${moves.length} file(s) in ${dirHandle.name}`, true);
      return `[Dry Run] Would move ${moves.length} file(s) in "${dirHandle.name}": ${breakdown}.`;
    }

    for (const item of moves) {
      const catDir = await dirHandle.getDirectoryHandle(item.category, { create: true });
      const destFile = await catDir.getFileHandle(item.name, { create: true });
      const fileData = await item.handle.getFile();
      const writable = await destFile.createWritable();
      await writable.write(await fileData.arrayBuffer());
      await writable.close();
      await dirHandle.removeEntry(item.name);
    }

    logAudit("organize.run", `Moved ${moves.length} file(s) in ${dirHandle.name}`, true);
    return `Moved ${moves.length} file(s) in "${dirHandle.name}": ${breakdown}.`;
  } catch (err) {
    if (err.name === "AbortError") {
      return "Folder selection cancelled.";
    }
    return `Folder organize error: ${err.message}`;
  }
}

async function processCommand(rawText) {
  const text = rawText.trim();
  if (!text) return "I didn't catch that. Type or say 'help' to see available commands.";
  const lower = text.toLowerCase();

  if (state.dictationMode) {
    if (["stop dictation", "end dictation", "exit dictation", "stop typing"].includes(lower)) {
      state.dictationMode = false;
      const finalText = state.dictationBuffer.join(" ").trim();
      state.dictationBuffer = [];
      if (finalText && navigator.clipboard?.writeText) {
        try {
          await navigator.clipboard.writeText(finalText);
          logAudit("dictation.stop", `Copied ${finalText.length} chars to clipboard`, true);
          return `Dictation stopped and copied to clipboard:\n"${finalText}"`;
        } catch {
          // Clipboard permission may be denied if unfocused
        }
      }
      logAudit("dictation.stop", "Exited dictation mode", true);
      return finalText ? `Dictation stopped:\n"${finalText}"` : "Dictation stopped.";
    }
    if (["new line", "newline", "press enter"].includes(lower)) {
      state.dictationBuffer.push("\n");
      return "Added new line.";
    }
    state.dictationBuffer.push(text);
    logAudit("dictation.capture", `Captured ${text.length} chars`, true);
    return `Captured: ${text}`;
  }

  if (lower === "clear") {
    transcript.innerHTML = "";
    return "Transcript cleared.";
  }

  if (lower === "lock") {
    state.locked = true;
    logAudit("security.lock", "Jarvis locked", true);
    return "Jarvis is now locked. Use 'unlock <pin>' to unlock.";
  }

  const setPinMatch = text.match(/^set\s+pin\s+(\S+)$/i);
  if (setPinMatch) {
    const newPin = setPinMatch[1];
    if (newPin.length < 4) return "PIN must be at least 4 characters.";
    localStorage.setItem(PIN_KEY, newPin);
    logAudit("security.pin", "Updated local PIN", true);
    return "PIN updated locally.";
  }

  const unlockMatch = text.match(/^unlock(?:\s+(.+))?$/i);
  if (unlockMatch) {
    const savedPin = localStorage.getItem(PIN_KEY);
    const candidate = (unlockMatch[1] || "").trim();
    if (!savedPin || candidate === savedPin) {
      state.locked = false;
      logAudit("security.unlock", "Jarvis unlocked", true);
      return "Jarvis unlocked.";
    }
    logAudit("security.unlock", "Invalid PIN attempt", false);
    return "Invalid PIN. Jarvis remains locked.";
  }

  if (["hello", "hi", "hey", "good morning", "good evening"].some((g) => lower === g || lower.startsWith(`${g} `))) {
    return "Hello! J.A.R.V.I.S. running 100% locally in your browser with zero API requests.";
  }

  if (lower.includes("help") || lower.includes("what can you do")) {
    return (
      "Local PWA Commands (Zero API Requests):\n" +
      "  - Voice & Dictation: 'start dictation' (auto-copies to clipboard on 'stop dictation')\n" +
      "  - Local Folders: 'preview organize', 'organize folder'\n" +
      "  - Security: 'set pin 1234', 'lock', 'unlock 1234'\n" +
      "  - Utilities: 'what time is it', 'what is the date', 'clear'"
    );
  }

  if (lower.includes("time") && (lower.includes("what") || lower === "time")) {
    return `The current time is ${new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}.`;
  }

  if (lower.includes("date") && (lower.includes("what") || lower.includes("today") || lower === "date")) {
    return `Today is ${new Date().toLocaleDateString([], { weekday: "long", year: "numeric", month: "long", day: "numeric" })}.`;
  }

  if (["start dictation", "dictate", "dictation mode", "start typing"].includes(lower)) {
    if (state.locked) {
      logAudit("dictation.blocked", "Blocked dictation while locked", false);
      return "Jarvis is locked. Unlock first.";
    }
    state.dictationMode = true;
    state.dictationBuffer = [];
    logAudit("dictation.start", "Entered dictation mode", true);
    return "Dictation mode active. Speak or type phrases; say 'stop dictation' to copy to clipboard.";
  }

  if (lower.startsWith("preview organize") || lower.startsWith("dry run organize")) {
    return await organizeLocalFolder(true);
  }

  if (lower.startsWith("organize")) {
    return await organizeLocalFolder(false);
  }

  return `Unrecognized local command: "${text}". Try 'help' to see available commands.`;
}

async function handleUserInput(text) {
  const trimmed = text.trim();
  if (!trimmed) return;
  appendMessage("user", trimmed);
  commandInput.value = "";
  const reply = await processCommand(trimmed);
  appendMessage("jarvis", reply);
  speakText(reply);
  syncUIState();
}

commandForm.addEventListener("submit", (e) => {
  e.preventDefault();
  handleUserInput(commandInput.value);
});

document.querySelectorAll("[data-cmd]").forEach((btn) => {
  btn.addEventListener("click", () => handleUserInput(btn.dataset.cmd));
});

dictationBtn.addEventListener("click", () => {
  handleUserInput(state.dictationMode ? "stop dictation" : "start dictation");
});

document.getElementById("lockBtn").addEventListener("click", () => handleUserInput("lock"));
document.getElementById("unlockBtn").addEventListener("click", () => {
  const pin = pinInput.value.trim();
  pinInput.value = "";
  handleUserInput(pin ? `unlock ${pin}` : "unlock");
});

document.getElementById("refreshAuditBtn").addEventListener("click", () => renderAudit());

// Browser Web Speech API (zero server API calls)
micBtn.addEventListener("click", () => {
  const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRecognition) {
    appendMessage("jarvis", "Browser speech recognition is unavailable here. Use Chrome/Edge or type below.");
    return;
  }

  const recognition = new SpeechRecognition();
  recognition.lang = "en-US";
  recognition.interimResults = false;
  recognition.maxAlternatives = 1;

  micBtn.classList.add("active");
  micBtnText.textContent = "LISTENING...";
  reactorStage.dataset.state = "listening";
  coreLabel.textContent = "LISTENING";

  recognition.onresult = (event) => {
    const spoken = event.results[0]?.[0]?.transcript || "";
    if (spoken) handleUserInput(spoken);
  };

  recognition.onerror = (event) => {
    appendMessage("jarvis", `Voice recognition error: ${event.error}`);
  };

  recognition.onend = () => {
    micBtn.classList.remove("active");
    micBtnText.textContent = "SPEAK";
    if (reactorStage.dataset.state === "listening") {
      reactorStage.dataset.state = state.locked ? "locked" : "idle";
      coreLabel.textContent = state.locked ? "LOCKED" : "STANDBY";
    }
  };

  recognition.start();
});

// PWA Service Worker & Desktop Install Prompt
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => {
    navigator.serviceWorker.register("/sw.js").catch((err) => {
      console.warn("SW registration failed:", err);
    });
  });
}

window.addEventListener("beforeinstallprompt", (e) => {
  e.preventDefault();
  state.deferredInstallPrompt = e;
  installBtn.hidden = false;
});

installBtn.addEventListener("click", async () => {
  if (!state.deferredInstallPrompt) return;
  state.deferredInstallPrompt.prompt();
  const choice = await state.deferredInstallPrompt.userChoice;
  logAudit("pwa.install", `Desktop install prompt: ${choice.outcome}`, true);
  state.deferredInstallPrompt = null;
  installBtn.hidden = true;
});

syncUIState();
renderAudit();
