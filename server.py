"""SmishShield FastAPI backend serving exact SVM inference + interactive web dashboard."""

from __future__ import annotations

import hashlib
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List
from urllib.parse import urlparse

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DOCS_DIR = BASE_DIR / "docs"
MODEL_PATH = BASE_DIR / "smishing_model.pkl"
VECTORIZER_PATH = BASE_DIR / "smishing_vectorizer.pkl"

URL_PATTERN = re.compile(r"(https?://[^\s<>\"{}|\\^`\[\]]+|www\.[^\s<>\"{}|\\^`\[\]]+)", re.IGNORECASE)

BRAND_RULES = [
    ("TNEB / Electricity", ["TNEB", "TANGEDCO", "ELECTRICITY", "EB BILL", "POWER", "CURRENT BILL", "MINSAARAM"]),
    ("SBI / Banking", ["SBI", "STATE BANK", "HDFC", "ICICI", "AXIS", "PNB", "KOTAK", "BANK ACCOUNT", "NET BANKING", "UPI", "CREDIT CARD", "DEBIT CARD"]),
    ("IndiaPost / Courier", ["INDIAPOST", "INDIA POST", "DELIVERY", "COURIER", "PACKAGE", "PARCEL", "DTDC", "BLUEDART", "DELHIVERY", "WAREHOUSE"]),
    ("Telecom / KYC", ["JIO", "AIRTEL", "VI ", "BSNL", "SIM CARD", "SIM ", "KYC", "RECHARGE", "5G UPGRADE"]),
    ("Lottery / Reward", ["LOTTERY", "PRIZE", "WON ", "JACKPOT", "CASHBACK", "REWARD", "CLAIM", "FREE GIFT"]),
    ("Govt / Tax / PAN", ["INCOME TAX", "PAN CARD", "AADHAAR", "AADHAR", "CHALLAN", "TRAFFIC FINE", "E-CHALLAN", "REFUND"]),
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "rebrand.ly",
}

SUSPICIOUS_TLDS = (".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".click", ".zip", ".vip", ".loan", ".work", ".buzz", ".sbs")

URL_FEATURE_NAMES = ["has_url", "is_http", "subdomain_count"]

app = FastAPI(
    title="SmishShield API",
    description="Structural SMS & URL Fraud Monitor — Real-time Linear SVM inference & SOC telemetry",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

model = None
vectorizer = None


def load_artifacts() -> None:
    global model, vectorizer
    if MODEL_PATH.exists() and VECTORIZER_PATH.exists():
        model = joblib.load(MODEL_PATH)
        vectorizer = joblib.load(VECTORIZER_PATH)


load_artifacts()


def extract_urls(text: str) -> List[str]:
    return [m.rstrip(".,;!?)]") for m in URL_PATTERN.findall(text)]


def url_model_vector(urls: List[str]) -> List[int]:
    if not urls:
        return [0, 0, 0]
    first = urls[0]
    return [1, 1 if first.lower().startswith("http://") else 0, first.count(".")]


def inspect_url_deep(url: str) -> dict[str, Any]:
    lower = url.lower()
    is_http = lower.startswith("http://")
    is_https = lower.startswith("https://")
    normalized = url if re.match(r"^https?://", url, re.IGNORECASE) else f"http://{url}"
    host = (urlparse(normalized).hostname or "").lower()
    dot_count = url.count(".")
    host_parts = [p for p in host.split(".") if p]
    subdomain_depth = max(0, len(host_parts) - 2)
    is_ip_host = bool(re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host))
    is_shortener = host in SHORTENERS
    has_suspicious_tld = host.endswith(SUSPICIOUS_TLDS)
    has_at_trick = "@" in url
    has_punycode = "xn--" in host

    flags: List[str] = []
    if is_http:
        flags.append("Insecure HTTP")
    if subdomain_depth >= 2:
        flags.append(f"Deep Subdomains ({subdomain_depth})")
    if is_ip_host:
        flags.append("Raw IP Host")
    if is_shortener:
        flags.append("URL Shortener")
    if has_suspicious_tld:
        flags.append("High-Risk TLD")
    if has_at_trick:
        flags.append("@ Redirect Trick")
    if has_punycode:
        flags.append("Punycode/Homoglyph")

    return {
        "url": url,
        "host": host,
        "protocol": "HTTP" if is_http else "HTTPS" if is_https else "IMPLICIT",
        "isHttp": is_http,
        "dotCount": dot_count,
        "subdomainDepth": subdomain_depth,
        "isIpHost": is_ip_host,
        "isShortener": is_shortener,
        "hasSuspiciousTld": has_suspicious_tld,
        "hasAtTrick": has_at_trick,
        "hasPunycode": has_punycode,
        "flags": flags,
        "riskLevel": "HIGH" if len(flags) >= 2 else "MEDIUM" if len(flags) == 1 else "LOW",
    }


def detect_brands(text: str) -> List[str]:
    upper = text.upper()
    return [name for name, kws in BRAND_RULES if any(kw in upper for kw in kws)]


def analyze_message(text: str) -> dict[str, Any]:
    if model is None or vectorizer is None:
        raise HTTPException(status_code=503, detail="ML model artifacts are not loaded.")

    t0 = time.perf_counter()
    cleaned = text.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    urls = extract_urls(cleaned)
    url_vec = url_model_vector(urls)
    url_details = [inspect_url_deep(u) for u in urls]

    text_feat = vectorizer.transform([cleaned]).toarray()
    combined = np.hstack((text_feat, np.array([url_vec])))
    probs = model.predict_proba(combined)[0]
    decision = float(model.decision_function(combined)[0])
    fraud_pct = float(probs[1] * 100.0)
    safe_pct = float(probs[0] * 100.0)

    coef = model.coef_[0]
    inv_vocab = {idx: term for term, idx in vectorizer.vocabulary_.items()}
    contributions = []
    for idx, val in enumerate(text_feat[0]):
        if val > 0:
            c = float(val * coef[idx])
            contributions.append({
                "feature": inv_vocab[idx],
                "type": "text",
                "weight": float(coef[idx]),
                "value": float(val),
                "contribution": c,
            })

    n_text = len(vectorizer.vocabulary_)
    for i, name in enumerate(URL_FEATURE_NAMES):
        if url_vec[i] > 0:
            c = float(url_vec[i] * coef[n_text + i])
            contributions.append({
                "feature": f"[URL] {name}",
                "type": "url",
                "weight": float(coef[n_text + i]),
                "value": float(url_vec[i]),
                "contribution": c,
            })

    contributions.sort(key=lambda x: abs(x["contribution"]), reverse=True)

    brands = detect_brands(cleaned)
    if fraud_pct >= 75:
        severity, verdict = "CRITICAL", "SMISHING"
    elif fraud_pct >= 50:
        severity, verdict = "HIGH", "SMISHING"
    elif fraud_pct >= 35:
        severity, verdict = "ELEVATED", "LEGITIMATE"
    else:
        severity, verdict = "LOW / SAFE", "LEGITIMATE"

    sha256 = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()
    ts = datetime.now(timezone.utc).isoformat()
    is_fraud = verdict == "SMISHING"
    brand_str = ", ".join(brands) if brands else "None / Generic"
    primary_url = urls[0] if urls else "None"

    siem_log = "\n".join([
        f"[{ts}] [SOC THREAT ENGINE LOG - {'MALICIOUS INGESTION' if is_fraud else 'BENIGN VERIFICATION'}]",
        f"EVENT: {'Smishing Attempt Intercepted' if is_fraud else 'Legitimate SMS Cleared'}",
        f"SEVERITY: {severity}",
        f"RISK_SCORE: {fraud_pct:.1f}% (SVM margin: {decision:+.3f})",
        f"TARGET_BRAND_PROFILE: {brand_str}",
        f"URL_COUNT: {len(urls)} | PRIMARY_URL: {primary_url}",
        f"INSECURE_HTTP: {'YES' if url_vec[1] else 'NO'} | DOT_LAYERS: {url_vec[2]}",
        f"SHA256_FINGERPRINT: {sha256}",
        "ENGINE: FastAPI + scikit-learn Linear SVC",
        f"ACTION: {'Block sender signature, quarantine payload URL, alert regional SOC.' if is_fraud else 'Allow message delivery; no automated containment required.'}",
    ])

    latency_ms = max(0.1, (time.perf_counter() - t0) * 1000.0)
    return {
        "message": cleaned,
        "verdict": verdict,
        "severity": severity,
        "fraudProbability": fraud_pct,
        "safeProbability": safe_pct,
        "decisionMargin": decision,
        "brands": brands,
        "urls": url_details,
        "urlModelVector": url_vec,
        "contributions": contributions,
        "sha256": sha256,
        "latencyMs": latency_ms,
        "timestamp": ts,
        "engine": "FastAPI + scikit-learn Linear SVC",
        "siemLog": siem_log,
    }


class AnalyzeRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=5000)


class BatchAnalyzeRequest(BaseModel):
    messages: List[str] = Field(..., min_length=1, max_length=100)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok" if (model is not None and vectorizer is not None) else "degraded",
        "model_loaded": model is not None,
        "vectorizer_loaded": vectorizer is not None,
    }


@app.get("/api/model-info")
def model_info() -> dict[str, Any]:
    if model is None or vectorizer is None:
        raise HTTPException(status_code=503, detail="Model not loaded.")
    return {
        "estimator": type(model).__name__,
        "n_features": int(model.n_features_in_),
        "vocab_size": len(vectorizer.vocabulary_),
        "url_features": URL_FEATURE_NAMES,
        "support_vectors": int(model.support_vectors_.shape[0]),
        "classes": ["Legitimate", "Smishing"],
    }


@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest) -> dict[str, Any]:
    return analyze_message(req.message)


@app.post("/api/batch")
def batch_endpoint(req: BatchAnalyzeRequest) -> dict[str, Any]:
    results = [analyze_message(m) for m in req.messages if m.strip()]
    fraud_count = sum(1 for r in results if r["verdict"] == "SMISHING")
    return {
        "total": len(results),
        "fraud_count": fraud_count,
        "safe_count": len(results) - fraud_count,
        "results": results,
    }


if DOCS_DIR.exists():
    app.mount("/", StaticFiles(directory=str(DOCS_DIR), html=True), name="static")
