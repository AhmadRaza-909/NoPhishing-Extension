const STATS_KEY = "npStats";

const scannedEl = document.getElementById("scanned");
const flaggedEl = document.getElementById("flagged");
const lastScanEl = document.getElementById("lastScan");

function formatTime(timestamp) {
  if (!timestamp) {
    return "-";
  }
  const delta = Date.now() - timestamp;
  if (delta < 60000) {
    return "just now";
  }
  if (delta < 3600000) {
    return Math.floor(delta / 60000) + " min ago";
  }
  if (delta < 86400000) {
    return Math.floor(delta / 3600000) + " hr ago";
  }
  return new Date(timestamp).toLocaleString();
}

function renderStats(stats) {
  const safeStats = stats || { scanned: 0, flagged: 0, lastScan: 0 };
  scannedEl.textContent = String(safeStats.scanned || 0);
  flaggedEl.textContent = String(safeStats.flagged || 0);
  lastScanEl.textContent = "Last scan: " + formatTime(safeStats.lastScan);
}

chrome.storage.local.get([STATS_KEY], (result) => {
  renderStats(result[STATS_KEY]);
});

chrome.storage.onChanged.addListener((changes) => {
  if (changes[STATS_KEY]) {
    renderStats(changes[STATS_KEY].newValue);
  }
});

document.getElementById("optionsBtn").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});
