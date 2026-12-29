"""Automated tests for SmishShield ML inference, forensics, and FastAPI endpoints."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server

client = TestClient(server.app)


def test_health_endpoint():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert data["vectorizer_loaded"] is True


def test_model_info_endpoint():
    resp = client.get("/api/model-info")
    assert resp.status_code == 200
    data = resp.json()
    assert data["n_features"] == 106
    assert data["vocab_size"] == 103
    assert data["url_features"] == ["has_url", "is_http", "subdomain_count"]


def test_smishing_detection_tneb():
    msg = "URGENT! Your TNEB electricity power will be disconnected tonight. Pay immediately at http://tneb.pay.bill.update.com/pay"
    resp = client.post("/api/analyze", json={"message": msg})
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "SMISHING"
    assert data["fraudProbability"] > 70
    assert "TNEB / Electricity" in data["brands"]
    assert data["urlModelVector"][0] == 1
    assert data["urlModelVector"][1] == 1
    assert len(data["sha256"]) == 64
    assert "SOC THREAT ENGINE LOG" in data["siemLog"]


def test_legitimate_detection_personal():
    msg = "Hi friend, dinner tonight at 8 pm at the restaurant? See you there."
    resp = client.post("/api/analyze", json={"message": msg})
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "LEGITIMATE"
    assert data["fraudProbability"] < 50
    assert data["urlModelVector"] == [0, 0, 0]


def test_batch_endpoint():
    payload = {
        "messages": [
            "Dear customer, your SBI bank account KYC expired. Update at http://sbi.kyc.verify.fake.com",
            "Your OTP for transaction is 482910. Do not share with anyone.",
        ]
    }
    resp = client.post("/api/batch", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 2
    assert data["fraud_count"] == 1
    assert data["safe_count"] == 1


def test_url_deep_forensics():
    info = server.inspect_url_deep("http://sbi.kyc.verify.portal.xyz/login")
    assert info["isHttp"] is True
    assert info["hasSuspiciousTld"] is True
    assert info["subdomainDepth"] >= 2
    assert info["riskLevel"] == "HIGH"


def test_empty_message_rejected():
    resp = client.post("/api/analyze", json={"message": "   "})
    assert resp.status_code == 400
