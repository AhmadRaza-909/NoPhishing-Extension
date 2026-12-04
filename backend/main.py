import urllib.parse
import whois
import asyncio
import logging
import socket
import sys
from datetime import datetime
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Optional
import joblib
import pandas as pd
import httpx
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("nophishing")

WHOIS_TIMEOUT_SECONDS = 10

app = FastAPI(title="NoPhishing Backend")

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.pkl")
clf = None
if os.path.exists(MODEL_PATH):
    clf = joblib.load(MODEL_PATH)
    logger.info("Loaded ML model successfully.")
else:
    logger.warning("ML model not found. Only WHOIS will be used.")

# Allow CORS for the Chrome Extension
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Adjust this in production, e.g., using chrome-extension://...
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class VerifyRequest(BaseModel):
    url: str


class VerifyResponse(BaseModel):
    verdict: str  # e.g., "safe", "suspicious", "malicious", "unknown"
    domainAgeDays: Optional[int] = None
    reason: Optional[str] = None
    registrar: Optional[str] = None


def calculate_domain_age(creation_date) -> Optional[int]:
    if not creation_date:
        return None
    # whois can return a list of dates or a single date
    if isinstance(creation_date, list):
        creation_date = creation_date[0]

    if isinstance(creation_date, datetime):
        # Convert creation date to timezone-naive if it's offset-aware
        if creation_date.tzinfo is not None:
            creation_date = creation_date.replace(tzinfo=None)

        delta = datetime.now() - creation_date
        return delta.days
    return None


def _blocking_whois(domain: str):
    """Blocking whois call — runs in a separate thread via asyncio.to_thread."""
    return whois.whois(domain)


async def safe_whois_lookup(domain: str):
    """Run whois in a thread with a hard timeout so it never blocks the server."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_blocking_whois, domain),
            timeout=WHOIS_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        logger.warning("WHOIS lookup timed out for domain: %s", domain)
        return None

async def check_site_degraded(url: str) -> bool:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            # We follow redirects just in case, to see if the end site is alive
            resp = await client.get(url, follow_redirects=True)
            if resp.status_code >= 500:
                return True
            return False
    except (httpx.RequestError, httpx.TimeoutException):
        # If it fails to connect or times out, consider it degraded
        return True


# ---------------------------------------------------------------------------
# Health / info endpoints
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def root():
    return """
    <html>
    <head><title>NoPhishing API</title></head>
    <body style="font-family:sans-serif; max-width:600px; margin:40px auto;">
        <h1>&#128737; NoPhishing API</h1>
        <p>The backend is <strong>running</strong>.</p>
        <p>Use <code>POST /analyze</code> with <code>{"url": "..."}</code> to verify a URL.</p>
        <p><a href="/docs">Interactive API docs (Swagger)</a></p>
        <p><a href="/health">Health check</a></p>
    </body>
    </html>
    """


@app.get("/health")
async def health_check():
    return {"status": "ok"}


@app.get("/analyze", response_class=HTMLResponse)
async def analyze_get_info():
    return """
    <html>
    <head><title>NoPhishing — Analyze</title></head>
    <body style="font-family:sans-serif; max-width:600px; margin:40px auto;">
        <h1>&#128269; Analyze Endpoint</h1>
        <p>This endpoint expects a <strong>POST</strong> request with a JSON body:</p>
        <pre style="background:#f4f4f4; padding:12px; border-radius:6px;">{"url": "https://example.com"}</pre>
        <p>The Chrome extension sends this automatically when you click <em>Verify</em>.</p>
        <p><a href="/docs">Try it in the interactive API docs &rarr;</a></p>
    </body>
    </html>
    """


# ---------------------------------------------------------------------------
# Main analysis endpoint — fully async, never blocks the event loop
# ---------------------------------------------------------------------------

@app.post("/analyze", response_model=VerifyResponse)
async def analyze_url(req: VerifyRequest):
    try:
        is_degraded = await check_site_degraded(req.url)
        if is_degraded:
            return VerifyResponse(
                verdict="degraded",
                reason="Website is unreachable or timing out. Proceed with extreme caution."
            )

        parsed_url = urllib.parse.urlparse(req.url)
        domain = parsed_url.hostname
        if not domain:
            raise HTTPException(status_code=400, detail="Invalid URL format")

        domain_info = await safe_whois_lookup(domain)

        age_in_days = None
        if domain_info and domain_info.creation_date:
            age_in_days = calculate_domain_age(domain_info.creation_date)

        whois_verdict = "safe"
        reasons = []

        if age_in_days is None:
            whois_verdict = "unknown"
            reasons.append("Could not determine domain age.")
        elif age_in_days < 30:
            whois_verdict = "malicious"
            reasons.append(f"Domain is extremely new ({age_in_days} days).")
        elif age_in_days < 180:
            whois_verdict = "suspicious"
            reasons.append(f"Domain is relatively new ({age_in_days} days).")
        else:
            reasons.append(f"Domain established {age_in_days} days ago.")

        # ML prediction
        ml_verdict = "safe"
        if clf is not None:
            from train_model import extract_features
            features = extract_features(req.url)
            # Predict expects a 2D array
            pred = clf.predict(pd.DataFrame([features]))[0]
            if pred == 1:
                ml_verdict = "malicious"
                reasons.append("ML model classified this URL as phishing/malicious.")
            else:
                reasons.append("ML model classified this URL as safe.")

        # Combine verdicts
        final_verdict = "safe"
        if ml_verdict == "malicious" or whois_verdict == "malicious":
            final_verdict = "malicious"
        elif whois_verdict == "suspicious":
            final_verdict = "suspicious"
        elif whois_verdict == "unknown":
            final_verdict = "unknown"

        return VerifyResponse(
            verdict=final_verdict,
            domainAgeDays=age_in_days,
            reason=" | ".join(reasons),
            registrar=domain_info.registrar if (domain_info and isinstance(domain_info.registrar, str)) else None
        )

    except HTTPException:
        raise

    except Exception as e:
        # Some obscure top-level domains might raise an exception in the whois library
        logger.error("WHOIS error for URL %s: %s", req.url, e, exc_info=True)
        return VerifyResponse(
            verdict="unknown",
            reason=f"Error performing whois check: {str(e)}"
        )


# ---------------------------------------------------------------------------
# Port-conflict check — detect stale server before uvicorn tries to bind
# ---------------------------------------------------------------------------

def check_port_available(host: str, port: int):
    """Exit early with a clear message if the port is already in use."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, port))
    except OSError:
        logger.error(
            "Port %d is already in use! Another server may be running.\n"
            "Kill it with:  netstat -ano | findstr :%d  then  taskkill /PID <pid> /F",
            port, port,
        )
        sys.exit(1)
    finally:
        sock.close()


if __name__ == "__main__":
    import uvicorn

    HOST = "127.0.0.1"
    PORT = 8000

    check_port_available(HOST, PORT)
    print(f"Starting NoPhishing backend on http://{HOST}:{PORT}")
    uvicorn.run("main:app", host=HOST, port=PORT, reload=True)
