const SETTINGS_KEY = "npSettings";

const DEFAULT_SETTINGS = {
  enableIpCheck: true,
  enablePunycodeCheck: true,
  enableMixedScriptCheck: true,
  enableSubdomainCheck: true,
  maxSubdomains: 3,
  enableSuspiciousTldCheck: true,
  suspiciousTlds: ["zip", "mov", "xyz", "top", "gq", "cf", "tk", "ml", "ga"],
  enableShortenerCheck: true,
  shortenerDomains: [
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "bit.do",
    "rebrand.ly",
    "tiny.cc",
    "cutt.ly"
  ],
  enableMismatchCheck: true,
  enableCredentialCheck: true,
  enableDigitRatioCheck: true,
  digitRatioThreshold: 0.4,
  enableHostLengthCheck: true,
  minHostLength: 30,
  enableEmbeddedUrlCheck: true,
  enableLongUrlCheck: false,
  maxUrlLength: 120,
  maxParams: 6,
  enableHttpLoginCheck: true,
  ignoreSearchPages: true,
  apiEndpoint: "http://localhost:8000/analyze",
  apiKey: "",
  whitelist: []
};

const fields = {
  enableIpCheck: document.getElementById("enableIpCheck"),
  enablePunycodeCheck: document.getElementById("enablePunycodeCheck"),
  enableMixedScriptCheck: document.getElementById("enableMixedScriptCheck"),
  enableSubdomainCheck: document.getElementById("enableSubdomainCheck"),
  enableSuspiciousTldCheck: document.getElementById("enableSuspiciousTldCheck"),
  enableShortenerCheck: document.getElementById("enableShortenerCheck"),
  enableMismatchCheck: document.getElementById("enableMismatchCheck"),
  enableCredentialCheck: document.getElementById("enableCredentialCheck"),
  enableDigitRatioCheck: document.getElementById("enableDigitRatioCheck"),
  digitRatioThreshold: document.getElementById("digitRatioThreshold"),
  enableHostLengthCheck: document.getElementById("enableHostLengthCheck"),
  minHostLength: document.getElementById("minHostLength"),
  enableEmbeddedUrlCheck: document.getElementById("enableEmbeddedUrlCheck"),
  enableLongUrlCheck: document.getElementById("enableLongUrlCheck"),
  enableHttpLoginCheck: document.getElementById("enableHttpLoginCheck"),
  ignoreSearchPages: document.getElementById("ignoreSearchPages"),
  maxSubdomains: document.getElementById("maxSubdomains"),
  maxUrlLength: document.getElementById("maxUrlLength"),
  maxParams: document.getElementById("maxParams"),
  suspiciousTlds: document.getElementById("suspiciousTlds"),
  shortenerDomains: document.getElementById("shortenerDomains"),
  apiEndpoint: document.getElementById("apiEndpoint"),
  apiKey: document.getElementById("apiKey")
};

const statusEl = document.getElementById("status");
const saveBtn = document.getElementById("save");

function toStringList(value, fallback) {
  if (Array.isArray(value)) {
    return value.map((item) => String(item).trim()).filter(Boolean);
  }
  if (typeof value === "string") {
    return value
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return fallback.slice();
}

function normalizeSettings(saved) {
  const merged = Object.assign({}, DEFAULT_SETTINGS, saved || {});
  merged.suspiciousTlds = toStringList(
    merged.suspiciousTlds,
    DEFAULT_SETTINGS.suspiciousTlds
  );
  merged.shortenerDomains = toStringList(
    merged.shortenerDomains,
    DEFAULT_SETTINGS.shortenerDomains
  );
  merged.digitRatioThreshold = readFloat(
    merged.digitRatioThreshold,
    DEFAULT_SETTINGS.digitRatioThreshold,
    0,
    1
  );
  merged.minHostLength = readNumber(merged.minHostLength, DEFAULT_SETTINGS.minHostLength);
  merged.whitelist = toStringList(merged.whitelist, DEFAULT_SETTINGS.whitelist);
  // Ensure the default apiEndpoint is used if the loaded one is blank
  merged.apiEndpoint = merged.apiEndpoint ? merged.apiEndpoint.trim() : DEFAULT_SETTINGS.apiEndpoint;
  return merged;
}

function fillForm(settings) {
  fields.enableIpCheck.checked = settings.enableIpCheck;
  fields.enablePunycodeCheck.checked = settings.enablePunycodeCheck;
  fields.enableMixedScriptCheck.checked = settings.enableMixedScriptCheck;
  fields.enableSubdomainCheck.checked = settings.enableSubdomainCheck;
  fields.enableSuspiciousTldCheck.checked = settings.enableSuspiciousTldCheck;
  fields.enableShortenerCheck.checked = settings.enableShortenerCheck;
  fields.enableMismatchCheck.checked = settings.enableMismatchCheck;
  fields.enableCredentialCheck.checked = settings.enableCredentialCheck;
  fields.enableDigitRatioCheck.checked = settings.enableDigitRatioCheck;
  fields.digitRatioThreshold.value = String(settings.digitRatioThreshold);
  fields.enableHostLengthCheck.checked = settings.enableHostLengthCheck;
  fields.minHostLength.value = String(settings.minHostLength);
  fields.enableEmbeddedUrlCheck.checked = settings.enableEmbeddedUrlCheck;
  fields.enableLongUrlCheck.checked = settings.enableLongUrlCheck;
  fields.enableHttpLoginCheck.checked = settings.enableHttpLoginCheck;
  fields.ignoreSearchPages.checked = settings.ignoreSearchPages;
  fields.maxSubdomains.value = String(settings.maxSubdomains);
  fields.maxUrlLength.value = String(settings.maxUrlLength);
  fields.maxParams.value = String(settings.maxParams);
  fields.suspiciousTlds.value = settings.suspiciousTlds.join(", ");
  fields.shortenerDomains.value = settings.shortenerDomains.join(", ");
  fields.apiEndpoint.value = settings.apiEndpoint || "";
  fields.apiKey.value = settings.apiKey || "";
}

function readNumber(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function clampNumber(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

function readFloat(value, fallback, min, max) {
  const parsed = Number.parseFloat(value);
  if (!Number.isFinite(parsed)) {
    return fallback;
  }
  if (Number.isFinite(min) && Number.isFinite(max)) {
    return clampNumber(parsed, min, max);
  }
  return parsed;
}

function collectSettings() {
  return {
    enableIpCheck: fields.enableIpCheck.checked,
    enablePunycodeCheck: fields.enablePunycodeCheck.checked,
    enableMixedScriptCheck: fields.enableMixedScriptCheck.checked,
    enableSubdomainCheck: fields.enableSubdomainCheck.checked,
    enableSuspiciousTldCheck: fields.enableSuspiciousTldCheck.checked,
    enableShortenerCheck: fields.enableShortenerCheck.checked,
    enableMismatchCheck: fields.enableMismatchCheck.checked,
    enableCredentialCheck: fields.enableCredentialCheck.checked,
    enableDigitRatioCheck: fields.enableDigitRatioCheck.checked,
    digitRatioThreshold: readFloat(
      fields.digitRatioThreshold.value,
      DEFAULT_SETTINGS.digitRatioThreshold,
      0,
      1
    ),
    enableHostLengthCheck: fields.enableHostLengthCheck.checked,
    minHostLength: readNumber(fields.minHostLength.value, DEFAULT_SETTINGS.minHostLength),
    enableEmbeddedUrlCheck: fields.enableEmbeddedUrlCheck.checked,
    enableLongUrlCheck: fields.enableLongUrlCheck.checked,
    enableHttpLoginCheck: fields.enableHttpLoginCheck.checked,
    ignoreSearchPages: fields.ignoreSearchPages.checked,
    maxSubdomains: readNumber(fields.maxSubdomains.value, DEFAULT_SETTINGS.maxSubdomains),
    maxUrlLength: readNumber(fields.maxUrlLength.value, DEFAULT_SETTINGS.maxUrlLength),
    maxParams: readNumber(fields.maxParams.value, DEFAULT_SETTINGS.maxParams),
    suspiciousTlds: toStringList(fields.suspiciousTlds.value, DEFAULT_SETTINGS.suspiciousTlds).map(
      (tld) => tld.toLowerCase()
    ),
    shortenerDomains: toStringList(
      fields.shortenerDomains.value,
      DEFAULT_SETTINGS.shortenerDomains
    ).map((domain) => domain.toLowerCase()),
    apiEndpoint: fields.apiEndpoint.value.trim() || "http://localhost:8000/analyze",
    apiKey: fields.apiKey.value.trim()
  };
}

function showStatus(message) {
  statusEl.textContent = message;
  window.setTimeout(() => {
    statusEl.textContent = "";
  }, 2000);
}

saveBtn.addEventListener("click", () => {
  const settings = collectSettings();
  chrome.storage.local.set({ [SETTINGS_KEY]: settings }, () => {
    showStatus("Saved");
  });
});

chrome.storage.local.get([SETTINGS_KEY], (result) => {
  const settings = normalizeSettings(result[SETTINGS_KEY]);
  fillForm(settings);
});
