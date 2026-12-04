# Project Context: NoPhishing Extension

## Overview
This project is a browser extension (built for Chrome) paired with a FastAPI backend. Its purpose is to scan web pages, analyze links for phishing characteristics, and provide a visual warning (tooltip) for suspicious URLs.

Currently, the project is a **Rule-Based/Heuristic System**, not an AI system. It relies on hard-coded rules and domain WHOIS lookups rather than machine learning models.

## Architecture & Key Files

### 1. Extension (Frontend)
- **`manifest.json`**: Manifest V3 configuration for the extension.
- **`src/content/contentScript.js`**: The core scanner injected into pages. It uses static heuristics (e.g., checking for IP addresses, Punycode, excessive subdomains, shortener domains, long URLs) to flag suspicious links and renders the tooltip UI.
- **`src/background/serviceWorker.js`**: Listens for verification requests from the content script and forwards them to the backend API.
- **`src/popup/` (`popup.html`, `popup.js`, `popup.css`)**: The UI shown when clicking the extension icon. Displays scan statistics.
- **`src/options/` (`options.html`, `options.js`, `options.css`)**: The settings page where users can toggle specific heuristic rules and adjust thresholds.

### 2. Backend (FastAPI)
- **`backend/main.py`**: A FastAPI web server running locally on port 8000.
  - Exposes a `POST /analyze` endpoint which the extension calls.
  - Currently takes a URL, extracts the domain, and performs an asynchronous **WHOIS lookup**.
  - Calculates the domain age and assigns a verdict (`safe`, `suspicious`, `malicious`, `unknown`) based on how new the domain is (e.g., < 30 days is malicious).

### 3. Dataset
- **`data/malicious_phish.csv`**: A ~45MB dataset of URLs (both safe and malicious). Currently, it was only used to inform and tune the heuristic thresholds, but it is not actively used by the code.

## Next Steps / Objective
The user intends to upgrade this project into a presentable **AI/Machine Learning Project**. The anticipated next steps include:
1. Training a Machine Learning model (e.g., Random Forest, Logistic Regression, or a Neural Network) using the `malicious_phish.csv` dataset.
2. Saving the trained model (e.g., as a `.pkl` file).
3. Modifying `backend/main.py` to load this ML model, extract features from the incoming URLs, and use the model to generate the phishing verdict instead of (or in addition to) the static WHOIS age check.
