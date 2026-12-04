# NoPhishing Link Guard

**Information Security Lab Project Report**

| Field | Detail |
| --- | --- |
| **Project** | NoPhishing — Browser-Based Phishing Link Detection |
| **Type** | Chrome Extension (Manifest V3) + Optional Verification API |
| **Version** | 0.1.1 |
| **Course** | Information Security Lab (Semester 4) |

---

## 1. Abstract

Phishing remains one of the most common ways attackers steal credentials and spread malware. Victims are often tricked into clicking links that look legitimate but lead to malicious sites. **NoPhishing Link Guard** is a privacy-oriented Chrome extension that scans hyperlinks on pages the user visits, applies explainable local heuristics to flag suspicious URLs, and optionally verifies a selected link on demand through a backend WHOIS service. All routine scanning runs entirely in the browser; no data leaves the device unless the user explicitly clicks **Verify**.

---

## 2. Problem Statement

Users encounter dozens of links per browsing session — in emails rendered in webmail, social feeds, search results, and embedded advertisements. Many phishing attacks rely on:

- **Deceptive URLs** (IP addresses, punycode homographs, excessive subdomains)
- **Redirect chains** (URL shorteners, search/social wrappers)
- **Visual deception** (link text that does not match the real destination)
- **Newly registered domains** used briefly before takedown

Traditional browser protections help, but they do not give users transparent, per-link reasoning at the moment of decision. This project addresses that gap with a lightweight, user-controlled link guard that explains *why* a link looks risky.

---

## 3. Objectives

| # | Objective | Status |
| --- | --- | --- |
| 1 | Detect common phishing URL patterns using offline heuristics | Completed |
| 2 | Highlight suspicious links inline without disrupting normal browsing | Completed |
| 3 | Provide an options page to tune rules and reduce false positives | Completed |
| 4 | Support optional on-demand verification via a backend API | Completed |
| 5 | Keep user data local by default; no passive telemetry | Completed |

---

## 4. Threat Model

### 4.1 Assets

- User credentials entered after following a malicious link
- User trust in displayed link text vs. actual destination
- Browsing context on the current page (DOM only)

### 4.2 Adversary Capabilities

An attacker may:

- Register lookalike domains (punycode, mixed scripts, suspicious TLDs)
- Hide the real target behind shorteners or redirect parameters
- Use raw IP addresses or long, encoded URLs to evade casual inspection
- Host phishing pages on newly created domains

### 4.3 Out of Scope

- Email client integration (only web page DOM is analyzed)
- Automatic blocking of navigation (the extension warns; it does not prevent clicks)
- Continuous screen capture or keystroke logging
- Guaranteed detection of all malware or zero-day phishing campaigns

### 4.4 Trust Assumptions

- The user trusts locally stored settings and statistics
- If **Verify** is used, the user consents to sending a single URL to the configured API endpoint
- WHOIS data from the backend is treated as advisory, not authoritative

---

## 5. System Architecture

The system uses a **hybrid design**: local heuristics run on every page load, and external verification runs only when requested.

```mermaid
flowchart TB
    subgraph Browser["Chrome Browser"]
        CS["Content Script<br/>src/content/contentScript.js"]
        SW["Service Worker<br/>src/background/serviceWorker.js"]
        POP["Popup UI"]
        OPT["Options Page"]
        STORE[("chrome.storage.local")]
    end

    subgraph Backend["Optional Backend"]
        API["FastAPI /analyze<br/>backend/main.py"]
        WHOIS["WHOIS Lookup"]
    end

    PAGE["Web Page DOM"] --> CS
    CS -->|"scan links, flag issues"| PAGE
    CS -->|"read/write stats"| STORE
    OPT -->|"save settings"| STORE
    CS -->|"read settings"| STORE
    POP -->|"read stats"| STORE
    CS -->|"NP_VERIFY_URL"| SW
    SW -->|"POST { url }"| API
    API --> WHOIS
    WHOIS --> API
    API --> SW
    SW --> CS
```

### 5.1 Components

| Component | Role |
| --- | --- |
| **Content script** | Injects styles, scans `<a href>` elements, applies heuristics, shows NP icon and tooltip |
| **Service worker** | Handles on-demand `Verify` requests to the external API |
| **Popup** | Displays links scanned, flagged count, and last scan time |
| **Options page** | Toggles rules, thresholds, TLD/shortener lists, and API endpoint |
| **Backend API** | Performs WHOIS lookup and returns domain age verdict |

For file-level runtime flow, see [Readme-CodeFlow.md](Readme-CodeFlow.md).

---

## 6. Detection Methodology

### 6.1 Local Heuristics

Each link is resolved to an absolute URL. Known search and social redirect wrappers are unwrapped so the scanner evaluates the **effective destination**. The following rules are applied (all configurable):

| Rule | Description | Rationale |
| --- | --- | --- |
| IP address in URL | Hostname is a valid IPv4 address | Legitimate sites rarely use raw IPs in user-facing links |
| Punycode domain | Hostname contains `xn--` | Common in homograph / IDN abuse |
| Mixed-script domain | Hostname mixes ASCII letters with non-ASCII characters | Detects lookalike character attacks |
| Excessive subdomains | More than *N* hostname parts (default: 3) | Deep subdomain chains hide the real domain |
| Suspicious TLD | TLD in configurable blocklist | Certain TLDs are over-represented in abuse |
| URL shortener | Host matches known shortener list | Shorteners obscure the final destination |
| Link text mismatch | Visible text domain ≠ target hostname | Classic phishing deception |
| Embedded credentials | `user:pass@` or auth in URL | Credential harvesting indicator |
| High digit ratio | Digits exceed threshold in hostname (default: 40%) | Randomized DGA-style names |
| Very long hostname | Hostname length ≥ threshold (default: 30) | Obfuscation via length |
| Nested URL | Another `http(s)://` embedded in the URL | Hidden redirect payloads |
| Long / encoded URL | Optional: length, param count, encoding density | Noisy; disabled by default |
| HTTP login path | `http://` with login-like path segments | Sensitive flows should use HTTPS |

### 6.2 Redirect Unwrapping

Before analysis, the scanner attempts to extract the real target from common redirect patterns (Google `/url`, DuckDuckGo `/l/`, Bing `/ck/`, Facebook `l.php`, LinkedIn safety redirects, and generic `url`/`u` query parameters).

### 6.3 On-Demand Verification (Backend)

When the user clicks **Verify**, the service worker sends:

```http
POST /analyze
Content-Type: application/json

{ "url": "https://example.com/suspicious-path" }
```

The FastAPI backend performs a WHOIS lookup and returns:

```json
{
  "verdict": "safe | suspicious | malicious | unknown",
  "domainAgeDays": 42,
  "reason": "Human-readable explanation",
  "registrar": "Example Registrar Inc."
}
```

**Verdict logic (backend):**

| Domain age | Verdict |
| --- | --- |
| &lt; 30 days | `malicious` |
| 30–179 days | `suspicious` |
| ≥ 180 days | `safe` |
| WHOIS unavailable | `unknown` |

---

## 7. Privacy and Ethics

| Principle | Implementation |
| --- | --- |
| **Data minimization** | Only the current page DOM is read; no history export |
| **User consent** | External API called only on explicit **Verify** click |
| **Local-first** | Settings and scan statistics stored in `chrome.storage.local` |
| **Transparency** | Tooltip lists each triggered rule in plain language |
| **No surveillance** | No screenshots, keystroke logging, or background URL upload |

Search result pages are ignored by default (configurable) to reduce false positives on legitimately complex search redirect URLs.

---

## 8. Evaluation

Rules were tuned against the `malicious_phish.csv` dataset (referenced during development; not shipped in the repository due to size).

| Metric | Result |
| --- | --- |
| Malicious URLs flagged | ~22% |
| Benign URLs flagged (false positives) | ~1% |
| Malware-category URLs flagged | ~55% |

**Interpretation:** Heuristic detection trades completeness for explainability and speed. The dataset's benign sample is not representative of the entire web, so these figures are **guidance for tuning**, not production accuracy claims. Rules such as hostname digit-ratio and hostname-length were added to improve recall while keeping false positives low. The default max subdomain parts was lowered to 3 to catch deep-subdomain phishing.

**Noise controls implemented:**

- Search pages skipped by default
- Credential rule flags userinfo in URL only (not email addresses in query strings)
- Per-rule toggles in the Options page
- Domain whitelist from the link tooltip

---

## 9. Limitations and Future Work

| Limitation | Possible improvement |
| --- | --- |
| Heuristics produce false positives/negatives | Machine-learning classifier with explainability layer |
| WHOIS rate limits and incomplete records | Integrate Google Safe Browsing or PhishTank API |
| No automatic navigation blocking | Optional "strict mode" to intercept clicks |
| English-only UI | Localization |
| Single-browser support | Port to Firefox (WebExtensions) |

---

## 10. Installation and Usage

### 10.1 Chrome Extension

1. Open `chrome://extensions`
2. Enable **Developer mode**
3. Click **Load unpacked** and select this project folder
4. Visit any webpage — suspicious links receive an orange outline and an **NP** badge
5. Click the **NP** icon to view reasons, **Verify** (optional), or **Whitelist** the domain

### 10.2 Optional Backend (Verify)

```bash
cd backend
python -m venv .venv

# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
uvicorn main:app --reload --host 127.0.0.1 --port 8000
```

In the extension **Settings** page, set the API endpoint to `http://localhost:8000/analyze` (default). Ensure the backend is running before using **Verify**.

---

## 11. Project Structure

```
NoPhising/
├── manifest.json                 # Extension manifest (MV3)
├── src/
│   ├── background/
│   │   └── serviceWorker.js      # Verify API proxy
│   ├── content/
│   │   └── contentScript.js      # Link scanner, heuristics, UI
│   ├── popup/
│   │   ├── popup.html
│   │   ├── popup.js
│   │   └── popup.css
│   └── options/
│       ├── options.html
│       ├── options.js
│       └── options.css
├── backend/
│   ├── main.py                   # FastAPI WHOIS verification service
│   └── requirements.txt
├── Readme.md                     # This project report
└── Readme-CodeFlow.md            # Technical code-flow reference
```

---

## 12. Conclusion

NoPhishing Link Guard demonstrates a practical, privacy-respecting approach to phishing awareness at the point of click. By combining transparent local heuristics with optional domain-age verification, the project gives users actionable context without requiring continuous cloud analysis. The modular rule engine and options page make the tradeoff between sensitivity and noise explicit — a key requirement for usable security tools in real browsing environments.

---

## 13. References

- Google Chrome Extension documentation — Manifest V3: [developer.chrome.com/docs/extensions](https://developer.chrome.com/docs/extensions)
- FastAPI framework: [fastapi.tiangolo.com](https://fastapi.tiangolo.com)
- Phishing URL features and heuristic detection (general background): OWASP Phishing guidance
- WHOIS protocol for domain registration data: RFC 3912

---

*For implementation-level walkthroughs (storage keys, function map, API contract), see [Readme-CodeFlow.md](Readme-CodeFlow.md).*
