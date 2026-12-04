(() => {
  const SETTINGS_KEY = "npSettings";
  const STATS_KEY = "npStats";

  const DEFAULT_SETTINGS = {
    enableIpCheck: true,
    enablePunycodeCheck: true,
    enableMixedScriptCheck: true,
    enableSubdomainCheck: true,
    maxSubdomains: 3,
    enableSuspiciousTldCheck: true,
    suspiciousTlds: ["mov", "xyz", "top", "gq", "cf", "tk", "ml", "ga"],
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
    enableSuspiciousPatternCheck: true,
    ignoreSearchPages: true,
    apiEndpoint: "http://127.0.0.1:8000/analyze",
    apiKey: "",
    whitelist: []
  };

  const STATE = {
    settings: DEFAULT_SETTINGS,
    stats: { scanned: 0, flagged: 0, lastScan: 0 }
  };

  let observer = null;
  let scanTimer = null;
  let tooltipEl = null;
  let tooltipList = null;
  let tooltipStatus = null;
  let tooltipVerifyBtn = null;
  let tooltipWhitelistBtn = null;
  let tooltipCloseBtn = null;
  let activeUrl = "";
  let ignoreActive = false;

  function toNumber(value, fallback) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function toFloat(value, fallback) {
    const parsed = Number.parseFloat(value);
    return Number.isFinite(parsed) ? parsed : fallback;
  }

  function clampNumber(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function toStringList(value, fallback) {
    if (Array.isArray(value)) {
      return value.map((item) => String(item).trim().toLowerCase()).filter(Boolean);
    }
    if (typeof value === "string") {
      return value
        .split(",")
        .map((item) => item.trim().toLowerCase())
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
    merged.maxSubdomains = toNumber(merged.maxSubdomains, DEFAULT_SETTINGS.maxSubdomains);
    merged.digitRatioThreshold = clampNumber(
      toFloat(merged.digitRatioThreshold, DEFAULT_SETTINGS.digitRatioThreshold),
      0,
      1
    );
    merged.minHostLength = toNumber(merged.minHostLength, DEFAULT_SETTINGS.minHostLength);
    merged.maxUrlLength = toNumber(merged.maxUrlLength, DEFAULT_SETTINGS.maxUrlLength);
    merged.maxParams = toNumber(merged.maxParams, DEFAULT_SETTINGS.maxParams);
    merged.apiEndpoint = (merged.apiEndpoint || DEFAULT_SETTINGS.apiEndpoint).trim();
    merged.apiKey = (merged.apiKey || "").trim();
    merged.whitelist = toStringList(merged.whitelist, DEFAULT_SETTINGS.whitelist);
    return merged;
  }

  function injectStyles() {
    if (document.getElementById("np-styles")) {
      return;
    }

    const style = document.createElement("style");
    style.id = "np-styles";
    style.textContent =
      ".np-flagged { outline: 2px solid #d95f02 !important; outline-offset: 2px !important; background: rgba(217, 95, 2, 0.08) !important; }" +
      ".np-icon { display: inline-block; position: relative; z-index: 2147483646; pointer-events: auto; margin-left: 4px; padding: 0 4px; font-size: 10px; line-height: 14px; border: 1px solid #d95f02; border-radius: 3px; color: #d95f02; background: #fff4e6; cursor: pointer; vertical-align: middle; isolation: isolate; }" +
      ".np-tooltip { position: fixed; z-index: 2147483647; max-width: 280px; font-family: Arial, sans-serif; font-size: 12px; background: #ffffff; border: 1px solid #333333; border-radius: 6px; box-shadow: 0 6px 16px rgba(0, 0, 0, 0.2); padding: 8px; display: none; }" +
      ".np-tooltip-title { font-weight: 700; margin-bottom: 6px; }" +
      ".np-tooltip-list { margin: 0 0 6px 16px; padding: 0; }" +
      ".np-tooltip-actions { display: flex; gap: 6px; margin-top: 6px; }" +
      ".np-tooltip-actions button { font-size: 12px; padding: 4px 8px; }" +
      ".np-tooltip-status { margin-top: 6px; color: #555555; word-break: break-word; }";

    const target = document.head || document.documentElement;
    if (target) {
      target.appendChild(style);
    }
  }

  function initTooltip() {
    if (tooltipEl) {
      return;
    }

    tooltipEl = document.createElement("div");
    tooltipEl.className = "np-tooltip";
    tooltipEl.setAttribute("role", "dialog");

    const title = document.createElement("div");
    title.className = "np-tooltip-title";
    title.textContent = "Link warning";

    tooltipList = document.createElement("ul");
    tooltipList.className = "np-tooltip-list";

    const actions = document.createElement("div");
    actions.className = "np-tooltip-actions";

    tooltipVerifyBtn = document.createElement("button");
    tooltipVerifyBtn.type = "button";
    tooltipVerifyBtn.className = "np-verify-btn";
    tooltipVerifyBtn.textContent = "Verify";

    tooltipWhitelistBtn = document.createElement("button");
    tooltipWhitelistBtn.type = "button";
    tooltipWhitelistBtn.className = "np-whitelist-btn";
    tooltipWhitelistBtn.textContent = "Whitelist";

    tooltipCloseBtn = document.createElement("button");
    tooltipCloseBtn.type = "button";
    tooltipCloseBtn.className = "np-close-btn";
    tooltipCloseBtn.textContent = "Close";

    actions.appendChild(tooltipVerifyBtn);
    actions.appendChild(tooltipWhitelistBtn);
    actions.appendChild(tooltipCloseBtn);

    tooltipStatus = document.createElement("div");
    tooltipStatus.className = "np-tooltip-status";

    tooltipEl.appendChild(title);
    tooltipEl.appendChild(tooltipList);
    tooltipEl.appendChild(actions);
    tooltipEl.appendChild(tooltipStatus);

    document.body.appendChild(tooltipEl);

    tooltipVerifyBtn.addEventListener("click", () => {
      if (!activeUrl) {
        return;
      }
      tooltipStatus.textContent = "Verifying...";
      chrome.runtime.sendMessage({ type: "NP_VERIFY_URL", url: activeUrl }, (response) => {
        if (chrome.runtime.lastError) {
          tooltipStatus.textContent =
            "Verify failed: " + chrome.runtime.lastError.message;
          return;
        }
        if (!response || !response.ok) {
          tooltipStatus.textContent =
            "Verify failed: " + (response && response.error ? response.error : "unknown");
          return;
        }
        tooltipStatus.textContent = formatVerifyResult(response.result);
      });
    });

    tooltipWhitelistBtn.addEventListener("click", () => {
      if (!activeUrl) return;
      let parsed;
      try { parsed = new URL(activeUrl); } catch (e) { return; }
      const host = parsed.hostname.toLowerCase();

      if (window.confirm(`Are you sure you want to whitelist the domain '${host}'?\nLinks to this domain will no longer be flagged.`)) {
        chrome.storage.local.get([SETTINGS_KEY], (res) => {
          const currentSettings = normalizeSettings(res[SETTINGS_KEY]);
          if (!currentSettings.whitelist.includes(host)) {
            currentSettings.whitelist.push(host);
            chrome.storage.local.set({ [SETTINGS_KEY]: currentSettings }, () => {
              hideTooltip();
            });
          } else {
            hideTooltip();
          }
        });
      }
    });

    tooltipCloseBtn.addEventListener("click", hideTooltip);

    document.addEventListener("mouseover", (event) => {
      const icon = event.target.closest(".np-icon");
      if (icon) {
        const link = icon.closest("a");
        if (link) {
          showTooltip(icon, link);
        }
      }
    });

    document.addEventListener("click", (event) => {
      const icon = event.target.closest(".np-icon");
      if (icon) {
        event.preventDefault();
        event.stopPropagation();
        const link = icon.closest("a");
        if (link) {
          showTooltip(icon, link);
        }
        return;
      }
      if (tooltipEl && !tooltipEl.contains(event.target)) {
        hideTooltip();
      }
    });

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" && event.key !== " ") {
        return;
      }
      const icon = event.target.closest(".np-icon");
      if (!icon) {
        return;
      }
      event.preventDefault();
      const link = icon.closest("a");
      if (link) {
        showTooltip(icon, link);
      }
    });
  }

  function showTooltip(icon, link) {
    let issues = [];
    try {
      issues = JSON.parse(link.dataset.npIssues || "[]");
    } catch (error) {
      issues = [];
    }

    activeUrl = link.dataset.npUrl || link.href || "";
    tooltipList.innerHTML = "";
    issues.forEach((issue) => {
      const item = document.createElement("li");
      item.textContent = issue.title;
      tooltipList.appendChild(item);
    });

    if (!issues.length) {
      const item = document.createElement("li");
      item.textContent = "No details available.";
      tooltipList.appendChild(item);
    }

    tooltipStatus.textContent = "";
    tooltipEl.style.display = "block";

    const rect = icon.getBoundingClientRect();
    const tooltipRect = tooltipEl.getBoundingClientRect();
    const top = Math.min(
      window.innerHeight - tooltipRect.height - 8,
      Math.max(8, rect.bottom + 8)
    );
    const left = Math.min(
      window.innerWidth - tooltipRect.width - 8,
      Math.max(8, rect.left)
    );

    tooltipEl.style.top = top + "px";
    tooltipEl.style.left = left + "px";
  }

  function hideTooltip() {
    if (!tooltipEl) {
      return;
    }
    tooltipEl.style.display = "none";
    tooltipStatus.textContent = "";
    activeUrl = "";
  }

  function formatVerifyResult(result) {
    if (!result) {
      return "Verify complete. No details returned.";
    }
    if (typeof result === "string") {
      return result;
    }

    const verdict =
      (result.verdict || result.status || result.result || "").toString().toLowerCase();
    const reason = result.reason || result.message || "";
    const age = result.domainAgeDays !== undefined && result.domainAgeDays !== null ? `\nAge: ${result.domainAgeDays} days` : "";
    const registrar = result.registrar ? `\nRegistrar: ${result.registrar}` : "";

    if (verdict === 'degraded') {
      return "⚠️ Site couldn't be reached or is Degraded: " + reason;
    }

    if (verdict) {
      return "Verify result: " + verdict.toUpperCase() + (reason ? "\nReason: " + reason : "") + age + registrar;
    }

    let raw = "";
    try {
      raw = JSON.stringify(result);
    } catch (error) {
      raw = "";
    }

    if (!raw) {
      return "Verify result received.";
    }

    return raw.length > 180 ? raw.slice(0, 180) + "..." : raw;
  }

  function isHostMatch(hostname, base) {
    return hostname === base || hostname.endsWith("." + base);
  }

  function isKnownRedirectHost(hostname) {
    return (
      hostname.includes("google.") ||
      isHostMatch(hostname, "bing.com") ||
      isHostMatch(hostname, "duckduckgo.com") ||
      isHostMatch(hostname, "yahoo.com") ||
      isHostMatch(hostname, "yandex.com") ||
      isHostMatch(hostname, "yandex.ru") ||
      isHostMatch(hostname, "search.brave.com") ||
      isHostMatch(hostname, "ecosia.org") ||
      isHostMatch(hostname, "startpage.com") ||
      hostname === "l.facebook.com" ||
      hostname === "l.instagram.com" ||
      isHostMatch(hostname, "linkedin.com")
    );
  }

  function isSearchResultsPage() {
    let pageUrl;
    try {
      pageUrl = new URL(window.location.href);
    } catch (error) {
      return false;
    }

    const host = pageUrl.hostname.toLowerCase();
    const path = pageUrl.pathname.toLowerCase();
    const hasQuery = pageUrl.searchParams.has("q");

    if (host.includes("google.")) {
      return path === "/search" || path === "/imgres" || (path === "/" && hasQuery);
    }
    if (isHostMatch(host, "bing.com")) {
      return path.startsWith("/search") || hasQuery;
    }
    if (isHostMatch(host, "duckduckgo.com")) {
      return path === "/" && hasQuery;
    }
    if (isHostMatch(host, "search.yahoo.com")) {
      return path.startsWith("/search");
    }
    if (isHostMatch(host, "search.brave.com")) {
      return path.startsWith("/search") || hasQuery;
    }
    if (isHostMatch(host, "ecosia.org")) {
      return path.startsWith("/search") || hasQuery;
    }
    if (isHostMatch(host, "startpage.com")) {
      return path.startsWith("/sp/search") || pageUrl.searchParams.has("query") || hasQuery;
    }
    if (isHostMatch(host, "yandex.com") || isHostMatch(host, "yandex.ru")) {
      return path.startsWith("/search") || pageUrl.searchParams.has("text");
    }

    return false;
  }

  function safeDecode(value) {
    if (!value) {
      return "";
    }
    try {
      return decodeURIComponent(value.replace(/\+/g, "%20"));
    } catch (error) {
      return value;
    }
  }

  function tryDecodeBase64Url(value) {
    if (!value) {
      return "";
    }
    let cleaned = value.replace(/-/g, "+").replace(/_/g, "/");
    const pad = cleaned.length % 4;
    if (pad) {
      cleaned += "=".repeat(4 - pad);
    }
    try {
      const decoded = atob(cleaned);
      return decoded;
    } catch (error) {
      return "";
    }
  }

  function normalizeUrl(raw) {
    if (!raw) {
      return "";
    }
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return "";
      }
      return parsed.toString();
    } catch (error) {
      return "";
    }
  }

  function getRedirectTarget(url) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch (error) {
      return "";
    }

    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname.toLowerCase();
    const params = parsed.searchParams;
    let candidate = "";

    if (host.includes("google.") && (path === "/url" || path === "/imgres")) {
      candidate = params.get("url") || params.get("q") || params.get("imgurl") || "";
    } else if (isHostMatch(host, "duckduckgo.com") && path.startsWith("/l/")) {
      candidate = params.get("uddg") || "";
    } else if (isHostMatch(host, "bing.com") && path.startsWith("/ck/")) {
      candidate = params.get("url") || params.get("u") || "";
    } else if (isHostMatch(host, "yahoo.com") && path.startsWith("/r/")) {
      candidate = params.get("u") || params.get("url") || "";
    } else if (
      (isHostMatch(host, "yandex.com") || isHostMatch(host, "yandex.ru")) &&
      path.startsWith("/clck")
    ) {
      candidate = params.get("url") || params.get("q") || "";
    } else if (host === "l.facebook.com" && path === "/l.php") {
      candidate = params.get("u") || "";
    } else if (host === "l.instagram.com") {
      candidate = params.get("u") || "";
    } else if (isHostMatch(host, "linkedin.com") && path.startsWith("/safety/go")) {
      candidate = params.get("url") || "";
    }

    if (!candidate && isKnownRedirectHost(host)) {
      const paramOrder = ["url", "u", "q", "target", "dest", "destination", "redirect", "redir"];
      for (const name of paramOrder) {
        const value = params.get(name);
        if (value) {
          candidate = value;
          break;
        }
      }
    }

    if (!candidate) {
      return "";
    }

    let decoded = safeDecode(candidate);
    let normalized = normalizeUrl(decoded);

    if (!normalized) {
      const base64Decoded = tryDecodeBase64Url(candidate);
      decoded = base64Decoded ? base64Decoded : decoded;
      normalized = normalizeUrl(decoded);
    }

    return normalized || "";
  }

  function getEffectiveUrl(url) {
    const redirectTarget = getRedirectTarget(url);
    return redirectTarget || url;
  }

  function hasUserInfo(url) {
    const match = url.match(/^https?:\/\/([^/]+)/i);
    if (!match) {
      return false;
    }
    return match[1].includes("@");
  }

  function hasEmbeddedUrl(url) {
    const lower = url.toLowerCase();
    const schemeIndex = lower.indexOf("://");
    if (schemeIndex === -1) {
      return false;
    }
    const rest = lower.slice(schemeIndex + 3);
    return (
      rest.includes("http://") ||
      rest.includes("https://") ||
      rest.includes("http%3a") ||
      rest.includes("https%3a")
    );
  }

  function isIpv4(hostname) {
    const parts = hostname.split(".");
    if (parts.length !== 4) {
      return false;
    }
    for (const part of parts) {
      if (!/^[0-9]+$/.test(part)) {
        return false;
      }
      const value = Number.parseInt(part, 10);
      if (value < 0 || value > 255) {
        return false;
      }
    }
    return true;
  }

  function hasMixedScript(hostname) {
    const hasNonAscii = /[^\x00-\x7F]/.test(hostname);
    const hasAsciiAlpha = /[a-zA-Z]/.test(hostname);
    return hasNonAscii && hasAsciiAlpha;
  }

  function hostnameMatches(hostname, domainList) {
    return domainList.some((domain) => hostname === domain || hostname.endsWith("." + domain));
  }

  function extractDomainFromText(text) {
    if (!text) {
      return "";
    }
    const match = text.match(/(https?:\/\/|www\.)[^\s]+/i);
    if (!match) {
      return "";
    }
    let raw = match[0];
    if (raw.startsWith("www.")) {
      raw = "http://" + raw;
    }
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch (error) {
      return "";
    }
  }

  function analyzeUrl(url, linkText, settings) {
    const issues = [];
    let parsed;

    try {
      parsed = new URL(url, window.location.href);
    } catch (error) {
      return issues;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return issues;
    }

    const hostname = parsed.hostname.toLowerCase();
    const hostParts = hostname.split(".").filter(Boolean);
    const tld = hostParts[hostParts.length - 1] || "";
    const hostnameLength = hostname.length;
    const digitCount = (hostname.match(/\d/g) || []).length;
    const digitRatio = hostnameLength ? digitCount / hostnameLength : 0;
    const urlText = linkText ? linkText.trim() : "";

    if (settings.whitelist && hostnameMatches(hostname, settings.whitelist)) {
      return issues;
    }

    if (settings.enableIpCheck && isIpv4(hostname)) {
      issues.push({ title: "IP address used instead of domain" });
    }

    if (settings.enablePunycodeCheck && hostname.includes("xn--")) {
      issues.push({ title: "Punycode domain detected" });
    }

    if (settings.enableMixedScriptCheck && hasMixedScript(hostname)) {
      issues.push({ title: "Mixed-script domain detected" });
    }

    if (settings.enableSubdomainCheck && hostParts.length > settings.maxSubdomains) {
      issues.push({ title: "Excessive subdomains" });
    }

    if (settings.enableDigitRatioCheck && digitRatio >= settings.digitRatioThreshold) {
      issues.push({ title: "High digit ratio in hostname" });
    }

    if (settings.enableHostLengthCheck && hostnameLength >= settings.minHostLength) {
      issues.push({ title: "Very long hostname" });
    }

    if (settings.enableSuspiciousTldCheck && tld && settings.suspiciousTlds.includes(tld)) {
      issues.push({ title: "Suspicious top-level domain" });
    }

    if (settings.enableShortenerCheck && hostnameMatches(hostname, settings.shortenerDomains)) {
      issues.push({ title: "URL shortener or redirector" });
    }

    if (settings.enableMismatchCheck && urlText) {
      const textDomain = extractDomainFromText(urlText);
      if (textDomain && !hostnameMatches(hostname, [textDomain])) {
        issues.push({ title: "Link text does not match target" });
      }
    }

    if (settings.enableCredentialCheck && (parsed.username || parsed.password || hasUserInfo(url))) {
      issues.push({ title: "Credentials embedded in URL" });
    }

    if (settings.enableEmbeddedUrlCheck && hasEmbeddedUrl(url)) {
      issues.push({ title: "URL contains another URL" });
    }

    if (settings.enableLongUrlCheck) {
      const paramCount = Array.from(parsed.searchParams.keys()).length;
      const encodedCount = (url.match(/%[0-9A-Fa-f]{2}/g) || []).length;
      const isLong = url.length > settings.maxUrlLength;
      const hasManyParams = paramCount > settings.maxParams;
      const hasManyEncoded = encodedCount > 12;

      if ((isLong && (hasManyParams || hasManyEncoded)) || (hasManyParams && hasManyEncoded)) {
        issues.push({ title: "Unusually long or encoded URL" });
      }
    }

    if (settings.enableHttpLoginCheck) {
      const path = parsed.pathname.toLowerCase();
      if (
        parsed.protocol === "http:" &&
        /(login|signin|account|verify|secure|update|bank)/.test(path)
      ) {
        issues.push({ title: "Login-like path over HTTP" });
      }
    }

    if (settings.enableSuspiciousPatternCheck) {
      const pathAndQuery = parsed.pathname + parsed.search;
      if (/[0-9a-fA-F]{32}/.test(pathAndQuery)) {
        issues.push({ title: "Suspicious hexadecimal token in URL" });
      }
      if (parsed.searchParams.has("option") && parsed.searchParams.get("option").startsWith("com_")) {
        issues.push({ title: "Suspicious CMS plugin footprint" });
      }
    }

    return issues;
  }

  function resolveUrl(href) {
    try {
      const parsed = new URL(href, window.location.href);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return "";
      }
      return parsed.toString();
    } catch (error) {
      return "";
    }
  }

  function markLink(link, issues, url) {
    link.classList.add("np-flagged");
    link.dataset.npIssues = JSON.stringify(issues);
    link.dataset.npUrl = url;

    if (!link.querySelector(".np-icon")) {
      const icon = document.createElement("span");
      icon.className = "np-icon";
      icon.setAttribute("role", "button");
      icon.setAttribute("tabindex", "0");
      icon.setAttribute("aria-label", "View link issues");
      icon.textContent = "NP";
      link.appendChild(icon);
    }
  }

  function updateStats() {
    chrome.storage.local.set({ [STATS_KEY]: STATE.stats });
  }

  function resetAllMarks() {
    document.querySelectorAll(".np-icon").forEach((icon) => icon.remove());
    document.querySelectorAll("a[data-np-processed]").forEach((link) => {
      link.classList.remove("np-flagged");
      link.removeAttribute("data-np-processed");
      link.removeAttribute("data-np-issues");
      link.removeAttribute("data-np-url");
    });
    STATE.stats = { scanned: 0, flagged: 0, lastScan: 0 };
    updateStats();
  }

  function scanLinks(root) {
    if (!root || !root.querySelectorAll) {
      return;
    }

    if (STATE.settings.ignoreSearchPages && isSearchResultsPage()) {
      if (!ignoreActive) {
        resetAllMarks();
        ignoreActive = true;
      }
      return;
    }
    ignoreActive = false;

    const links = root.querySelectorAll("a[href]");
    if (!links.length) {
      return;
    }

    let updated = false;

    links.forEach((link) => {
      if (link.dataset.npProcessed === "1") {
        return;
      }
      link.dataset.npProcessed = "1";

      const href = link.getAttribute("href") || "";
      const lowerHref = href.toLowerCase();
      if (
        !href ||
        lowerHref.startsWith("#") ||
        lowerHref.startsWith("javascript:") ||
        lowerHref.startsWith("mailto:") ||
        lowerHref.startsWith("tel:")
      ) {
        return;
      }

      const url = resolveUrl(href);
      if (!url) {
        return;
      }

      const effectiveUrl = getEffectiveUrl(url);
      const issues = analyzeUrl(effectiveUrl, link.textContent || "", STATE.settings);
      STATE.stats.scanned += 1;

      if (issues.length) {
        STATE.stats.flagged += 1;
        markLink(link, issues, effectiveUrl);
      }

      updated = true;
    });

    if (updated) {
      STATE.stats.lastScan = Date.now();
      updateStats();
    }
  }

  function scheduleScan() {
    if (scanTimer) {
      return;
    }
    scanTimer = window.setTimeout(() => {
      scanTimer = null;
      scanLinks(document);
    }, 500);
  }

  function setupObserver() {
    if (observer || !document.documentElement) {
      return;
    }
    observer = new MutationObserver(() => scheduleScan());
    observer.observe(document.documentElement, { childList: true, subtree: true });
  }

  function loadSettings() {
    chrome.storage.local.get([SETTINGS_KEY], (result) => {
      STATE.settings = normalizeSettings(result[SETTINGS_KEY]);
      scanLinks(document);
      setupObserver();
    });
  }

  function init() {
    injectStyles();
    initTooltip();
    loadSettings();

    chrome.storage.onChanged.addListener((changes) => {
      if (!changes[SETTINGS_KEY]) {
        return;
      }
      STATE.settings = normalizeSettings(changes[SETTINGS_KEY].newValue);
      resetAllMarks();
      scanLinks(document);
    });
  }

  init();
})();
