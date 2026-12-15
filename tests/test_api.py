import pytest
from fastapi.testclient import TestClient

from backend import database
from backend.init_db import initialize_database
from backend.main import app


@pytest.fixture
def api_client(tmp_path, monkeypatch):
    db_file = tmp_path / "test_api_scamshield.db"
    monkeypatch.setattr(database, "DATABASE_NAME", str(db_file))
    monkeypatch.delenv("HINDSIGHT_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    initialize_database()
    return TestClient(app)


def test_seed_compare_and_feedback_learning_end_to_end(api_client):
    # 1. Seed multi-day demo history
    seed_resp = api_client.post("/api/memory/seed", json={"bank_id": "scamshield-prod"})
    assert seed_resp.status_code == 200
    assert seed_resp.json()["seeded"] == 4

    # 2. Subtle courier variant referencing refund.desk@okaxis
    subtle_msg = (
        "Hi, your parcel delivery is awaiting address confirmation from our desk. "
        "Kindly complete the Rs.10 verification check via refund.desk@okaxis."
    )

    before_resp = api_client.post(
        "/api/analyze",
        json={
            "content": subtle_msg,
            "content_type": "sms",
            "bank_id": "scamshield-prod",
            "use_memory": False,
            "auto_retain": False,
            "save_record": False,
        },
    )
    assert before_resp.status_code == 200
    before_data = before_resp.json()
    assert before_data["memory_used"] is False
    assert before_data["agent_investigation"]["memory_citations"] == []

    after_resp = api_client.post(
        "/api/analyze",
        json={
            "content": subtle_msg,
            "content_type": "sms",
            "bank_id": "scamshield-prod",
            "use_memory": True,
            "auto_retain": True,
        },
    )
    assert after_resp.status_code == 200
    after_data = after_resp.json()
    assert after_data["memory_used"] is True
    assert after_data["agent_investigation"]["verdict"] == "SCAM"
    assert after_data["agent_investigation"]["risk_score"] > before_data["agent_investigation"]["risk_score"]
    assert len(after_data["agent_investigation"]["memory_citations"]) >= 1

    # 3. Teach/correct a false-positive message via /api/feedback
    college_msg = "Pay lab fee on https://portal.mycollege.edu.in before 5 PM."
    fb_resp = api_client.post(
        "/api/feedback",
        json={
            "content": college_msg,
            "content_type": "email",
            "user_verdict": "false_positive",
            "correction_note": "Actually safe — this is my college portal",
            "bank_id": "scamshield-prod",
        },
    )
    assert fb_resp.status_code == 200
    assert fb_resp.json()["status"] == "learned"

    # 4. Subsequent analysis recalls the user correction
    recheck_resp = api_client.post(
        "/api/analyze",
        json={
            "content": "Reminder: Pay semester lab fee on https://portal.mycollege.edu.in today.",
            "content_type": "email",
            "bank_id": "scamshield-prod",
            "use_memory": True,
        },
    )
    assert recheck_resp.status_code == 200
    recheck_data = recheck_resp.json()
    assert recheck_data["agent_investigation"]["verdict"] == "SAFE"
    assert any(
        "college portal" in (c.get("summary") or "").lower()
        for c in recheck_data["agent_investigation"]["memory_citations"]
    )

    # 5. Insights endpoint returns reflection and timeline
    insights_resp = api_client.get(
        "/api/memory/insights",
        params={"bank_id": "scamshield-prod"},
    )
    assert insights_resp.status_code == 200
    insights = insights_resp.json()
    assert insights["episodes_analyzed"] >= 5
    assert len(insights["recent_timeline"]) >= 5


def test_url_analysis_endpoint_preserves_existing_contract(api_client):
    resp = api_client.post(
        "/api/analyze",
        json={
            "content": "http://192.168.1.1/login",
            "content_type": "url",
            "use_memory": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "analyzed"
    assert "url_analysis" in data
    assert data["url_analysis"]["is_valid"] is True
