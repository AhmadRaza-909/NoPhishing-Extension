# NoPhishing Code Flow and File Guide

This document explains how the extension runs end-to-end and what each file/segment does. It complements the main Readme.md by focusing on runtime flow and code structure.

## High-level flow

1. Browser loads the extension as defined in `manifest.json`.
2. The content script scans links on each page, flags suspicious ones, and writes stats to local storage.
3. The popup UI reads stats from storage and shows a summary.
4. The options page lets you toggle rules and thresholds; settings are persisted in storage.
5. When a user clicks Verify, the content script sends a message to the background service worker, which calls the optional API.

## Storage keys and data shapes

- `npSettings`: user settings saved from the Options page.
- `npStats`: counters updated by the content script.

Example shape:

```json
{
  "npSettings": {
    "enableIpCheck": true,
    "enableShortenerCheck": true,
    "digitRatioThreshold": 0.4,
    "apiEndpoint": "",
    "apiKey": ""
  },
  "npStats": {
    "scanned": 123,
    "flagged": 7,
    "lastScan": 1716537600000
  }
}
```

## File-by-file overview

### manifest.json
Defines the extension entry points, permissions, and which scripts run on pages.

```json
{
  "permissions": ["storage"],
  "content_scripts": [
    {
      "matches": ["<all_urls>"],
      "js": ["src/content/contentScript.js"],
      "run_at": "document_idle"
    }
  ],
  "background": {
    "service_worker": "src/background/serviceWorker.js"
  },
  "action": {
    "default_popup": "src/popup/popup.html"
  }
}
```

### src/content/contentScript.js
This is the core scanner. It injects styling, scans links, flags issues, and drives the tooltip UI.

Key segments:

1) Settings + state
- `DEFAULT_SETTINGS` defines the detection rules and thresholds.
- `STATE` tracks settings and scan counters.

2) UI injection and tooltip
- `injectStyles()` adds highlight/tooltip styles.
- `initTooltip()` builds the tooltip and wires click handlers.

3) URL analysis (heuristics)
- `analyzeUrl()` runs checks such as IP address usage, suspicious TLDs, excessive subdomains, and login-like HTTP paths.

Snippet (heuristic checks):

```js
if (settings.enableIpCheck && isIpv4(hostname)) {
  issues.push({ title: "IP address used instead of domain" });
}

if (settings.enableSuspiciousTldCheck && tld && settings.suspiciousTlds.includes(tld)) {
  issues.push({ title: "Suspicious top-level domain" });
}
```

4) Link scanning
- `scanLinks()` iterates all `a[href]` elements, resolves the effective URL (unwrapping known redirects), runs `analyzeUrl()`, and marks suspicious links.

Snippet (scan loop):

```js
const effectiveUrl = getEffectiveUrl(url);
const issues = analyzeUrl(effectiveUrl, link.textContent || "", STATE.settings);
STATE.stats.scanned += 1;

if (issues.length) {
  STATE.stats.flagged += 1;
  markLink(link, issues, effectiveUrl);
}
```

5) Dynamic pages
- `MutationObserver` watches for DOM changes and re-scans newly added links.

6) Verify flow
- Clicking the tooltip Verify button triggers `chrome.runtime.sendMessage` with the URL.

```js
chrome.runtime.sendMessage({ type: "NP_VERIFY_URL", url: activeUrl }, (response) => {
  // Update tooltip status with result
});
```

### src/background/serviceWorker.js
Handles API verification requests initiated by the content script. It reads settings from storage, builds the request, and returns the API response.

Snippet (message handler):

```js
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "NP_VERIFY_URL") {
    return;
  }

  verifyUrl(message.url)
    .then((result) => sendResponse({ ok: true, result }))
    .catch((error) => sendResponse({ ok: false, error: error.message || "Verify failed" }));

  return true;
});
```

### src/popup/popup.html, src/popup/popup.js, src/popup/popup.css
The popup shows a quick scan summary.

- `popup.html` defines the card UI.
- `popup.css` styles the card.
- `popup.js` reads `npStats` from storage and updates the UI.

Snippet (popup data binding):

```js
chrome.storage.local.get([STATS_KEY], (result) => {
  renderStats(result[STATS_KEY]);
});
```

### src/options/options.html, src/options/options.js, src/options/options.css
The options page lets users enable/disable checks and edit thresholds and lists.

- `options.html` defines the form.
- `options.css` styles it.
- `options.js` loads settings, normalizes input, and saves back to storage.

Snippet (saving settings):

```js
saveBtn.addEventListener("click", () => {
  const settings = collectSettings();
  chrome.storage.local.set({ [SETTINGS_KEY]: settings }, () => {
    showStatus("Saved");
  });
});
```

### data/malicious_phish.csv
Dataset used during rule tuning. It is not referenced by the extension at runtime, but it informed default thresholds and the rule set.

### backend/main.py
The optional backend API that performs WHOIS lookups and evaluates domain age.

- Built with FastAPI.
- Endpoints:
  - `GET /` and `GET /health` for health checking.
  - `POST /analyze` receives a URL, extracts the domain, and performs an asynchronous WHOIS lookup.
- WHOIS lookups are executed in a thread pool (`asyncio.to_thread` with a timeout) to prevent slow or unreachable WHOIS servers from blocking the main event loop.
- Returns a JSON response with a verdict (`safe`, `suspicious`, `malicious`, or `unknown`), domain age, and registrar information.

## End-to-end sequence

1. User loads a page.
2. `contentScript.js` runs at `document_idle`.
3. Settings are loaded, links are scanned, and results are stored.
4. The popup reads `npStats` to show counts.
5. If Verify is clicked, the service worker posts the URL to the configured API and returns the result.

## Notes and extension behavior

- Search result pages are ignored by default to reduce noise.
- Known search/social redirectors are unwrapped before analysis so the real target is evaluated.
- If the API endpoint is empty, Verify returns an error message to the tooltip.
