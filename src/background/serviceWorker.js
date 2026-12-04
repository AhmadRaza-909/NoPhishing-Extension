const SETTINGS_KEY = "npSettings";

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "NP_VERIFY_URL") {
    return;
  }

  verifyUrl(message.url)
    .then((result) => {
      console.log("Verify success:", result);
      sendResponse({ ok: true, result });
    })
    .catch((error) => {
      console.error("Verify error:", error);
      sendResponse({ ok: false, error: error.message || "Verify failed" });
    });

  return true;
});

async function verifyUrl(url) {
  if (!url) {
    throw new Error("Missing URL");
  }

  const stored = await chrome.storage.local.get([SETTINGS_KEY]);
  const settings = stored[SETTINGS_KEY] || {};
  const endpoint = (settings.apiEndpoint || "http://127.0.0.1:8000/analyze").trim();
  const apiKey = (settings.apiKey || "").trim();

  if (!endpoint) {
    throw new Error("API endpoint not configured");
  }

  const headers = { "Content-Type": "application/json" };
  if (apiKey) {
    headers["x-api-key"] = apiKey;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 15000);

  let response;
  try {
    response = await fetch(endpoint, {
      method: "POST",
      headers,
      body: JSON.stringify({ url }),
      signal: controller.signal
    });
  } catch (err) {
    if (err.name === 'AbortError') {
      throw new Error("Request to backend timed out. Is the server running?");
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
  }

  if (!response.ok) {
    throw new Error("API error: " + response.status);
  }

  const text = await response.text();
  try {
    return JSON.parse(text);
  } catch (error) {
    return { raw: text };
  }
}
