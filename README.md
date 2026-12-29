# 🛡️ SmishShield: Structural SMS & URL Fraud Monitor

[![Live Demo](https://img.shields.io/badge/Live_Website-GitHub_Pages-06b6d4?style=for-the-badge&logo=github)](https://varunsampath77-web.github.io/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/)
[![CI](https://github.com/varunsampath77-web/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/actions/workflows/ci.yml/badge.svg)](https://github.com/varunsampath77-web/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/actions/workflows/ci.yml)
[![Pages Deploy](https://github.com/varunsampath77-web/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/actions/workflows/pages.yml/badge.svg)](https://github.com/varunsampath77-web/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/actions/workflows/pages.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square)](LICENSE)

**SmishShield** is an interactive, real-time SMS phishing (**smishing**) and malicious URL forensic monitor. Powered by a **Linear Support Vector Machine (SVM)** trained on **TF-IDF lexical features + structural URL telemetry** (106 total features), it detects regional fraud vectors (TNEB, SBI/Banking, IndiaPost, Telecom/KYC, Lottery lures) before execution and generates explainable feature attributions alongside **SIEM-ready SOC incident logs**.

> 🌐 **Live Interactive Website:** [https://varunsampath77-web.github.io/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/](https://varunsampath77-web.github.io/-SmishShield-Structural-SMS-URL-Fraud-Monitor-/)
>
> **Runs 100% privately in your browser** using exported exact SVM weights (`docs/model_weights.json`) — zero cold starts, zero server lag, and messages never leave your device. Also ships with a **FastAPI REST API** (`server.py`) and **Streamlit dashboard** (`app.py`).

---

## ✨ Key Features

- **Live Forensic Inspector:** Instant risk scoring with radial threat gauge, decision margin, Platt-scaled probabilities, and optional **Live As-You-Type Mode**.
- **One-Click Sample Vectors:** Realistic regional test presets (TNEB power cut, SBI KYC expiry, IndiaPost delivery fee, Telecom SIM block, Lottery prize lure, legitimate OTP & personal SMS).
- **Explainable ML Feature Attribution:** Visualizes exact Linear SVM contributions (`w · x`) per token and highlights risky vs safe words inline inside the message.
- **Deep URL Structural Forensics:** Extracts all embedded URLs and checks protocol security (`HTTP` vs `HTTPS`), subdomain nesting depth, raw IP hosts, URL shorteners, high-risk TLDs (`.xyz`, `.tk`, `.top`, `.click`, etc.), `@` redirect tricks, and punycode/homoglyphs.
- **Impersonated Brand Profiling:** Flags targeted entities across **TNEB / Electricity**, **SBI / Banking**, **IndiaPost / Courier**, **Telecom / KYC**, **Lottery / Reward**, and **Govt / Tax / PAN**.
- **Batch Scanner:** Triage up to 100 SMS messages via paste or `.csv` / `.txt` upload with sortable summary KPIs and **CSV / JSON export**.
- **Local Scan History & Brand Analytics:** Persistent `localStorage` scan history with targeted brand distribution chart and one-click re-inspection.
- **SIEM / SOC Syslog Generator:** Auto-serializes timestamped `[SOC THREAT ENGINE LOG]` entries with **SHA-256** message fingerprinting, copy button, and `.log` / `.json` export.
- **Model & API Explorer:** Searchable SVM vocabulary & coefficient viewer plus live REST API docs.
- **Dark / Light Mode & Responsive Layout:** Accessible across desktop and mobile.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    A["Incoming SMS + URLs"] --> B["TF-IDF Vectorizer (103 terms)"]
    A --> C["URL Structural Extractor (has_url, is_http, dot_depth)"]
    B --> D["Combined Matrix (106 features)"]
    C --> D
    D --> E["Linear SVC + Platt Scaling"]
    E --> F["Explainable Weights + Brand Profiler + SHA-256"]
    F --> G["Interactive Web UI / FastAPI / SIEM Log"]
```

---

## ⚡ Quick Start

### Option 1: Interactive Web App + FastAPI Backend (Recommended)
```bash
git clone https://github.com/varunsampath77-web/-SmishShield-Structural-SMS-URL-Fraud-Monitor-.git
cd -SmishShield-Structural-SMS-URL-Fraud-Monitor-
pip install -r requirements.txt
uvicorn server:app --reload --port 8000
```
Open [http://localhost:8000](http://localhost:8000) — the web UI automatically detects and connects to the live FastAPI backend.

### Option 2: Docker
```bash
docker build -t smishshield .
docker run -p 8000:8000 smishshield
```

### Option 3: Legacy Streamlit Dashboard
```bash
streamlit run app.py
```

---

## 🔌 REST API Endpoints (`server.py`)

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/analyze` | Analyze a single SMS message with ML attribution, URL forensics & SIEM log |
| `POST` | `/api/batch` | Bulk triage up to 100 SMS messages |
| `GET` | `/api/model-info` | Return SVM estimator metadata, feature count & support vectors |
| `GET` | `/api/health` | Service and ML artifact readiness probe |

Example request:
```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"message": "URGENT! TNEB power cut tonight http://tneb.pay.fake.com"}'
```

---

## 🧪 Running Tests

```bash
pytest -v
```
Automated CI runs on every push and pull request to `main` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml), and GitHub Pages auto-deploys via [`.github/workflows/pages.yml`](.github/workflows/pages.yml).

---

## 📂 Repository Structure

```text
├── docs/
│   ├── index.html          # Interactive SmishShield web application (GitHub Pages)
│   ├── styles.css          # Responsive dark/light SOC forensic theme
│   ├── engine.js           # Client-side exact Linear SVM + URL forensic engine
│   ├── app.js              # Interactive UI controller (tabs, batch, history, exports)
│   └── model_weights.json  # Exported exact SVM + TF-IDF weights (9.2 KB)
├── tests/
│   └── test_smishshield.py # Automated pytest suite for API, ML & URL forensics
├── .github/workflows/
│   ├── ci.yml              # CI pipeline (syntax, JSON integrity, pytest)
│   └── pages.yml           # Automated GitHub Pages deployment workflow
├── server.py               # FastAPI REST backend + static site server
├── app.py                  # Streamlit Forensic Telemetry Dashboard
├── smishing_model.pkl      # Serialized Linear SVC classifier
├── smishing_vectorizer.pkl # Serialized TF-IDF vectorizer
├── Dockerfile              # Containerized deployment setup
├── requirements.txt        # Python dependencies
└── LICENSE                 # MIT License
```

---

## 👤 Author

**Hemvarun S** — Aspiring Data & AI Engineer · B.Tech IT Undergraduate (Chennai, India)
- Portfolio: [https://varunsampath77-web.github.io/](https://varunsampath77-web.github.io/)
- GitHub: [@varunsampath77-web](https://github.com/varunsampath77-web)
- LinkedIn: [linkedin.com/in/hemvarun-s](https://linkedin.com/in/hemvarun-s)

---

*Built for educational and defensive cybersecurity research.*
