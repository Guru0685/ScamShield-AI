from types import SimpleNamespace

import pytest

from backend import database, hindsight_memory, investigator_agent
from backend.init_db import initialize_database


@pytest.fixture
def temp_db(tmp_path, monkeypatch):
    db_file = tmp_path / "test_scamshield.db"
    monkeypatch.setattr(database, "DATABASE_NAME", str(db_file))
    monkeypatch.delenv("HINDSIGHT_API_KEY", raising=False)
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    initialize_database()
    return db_file


def test_local_fallback_retain_recall_and_feedback_learning(temp_db):
    bank_id = "scamshield-test"

    # 1. Retain a confirmed UPI scam episode
    retain_res = hindsight_memory.retain_scam_episode(
        bank_id=bank_id,
        analysis_result={
            "submission_id": 101,
            "content_type": "sms",
            "content": "Approve cashback request to fraud.upi@okaxis immediately.",
            "extracted_indicators": [
                {
                    "indicator_type": "upi",
                    "display_value": "fraud.upi@okaxis",
                    "normalized_value": "fraud.upi@okaxis",
                }
            ],
            "risk_assessment": {"risk_score": 85, "findings": ["urgency", "payment_request"]},
            "agent_investigation": {"verdict": "SCAM", "risk_score": 88},
        },
        user_feedback={
            "user_verdict": "confirmed_scam",
            "correction_note": "Confirmed UPI collect scam using fraud.upi@okaxis",
        },
    )
    assert retain_res["retained"] is True
    assert retain_res["mode"] == "local_fallback"

    # 2. Recall on a subtle variant sharing the same UPI handle
    recalled = hindsight_memory.recall_threat_context(
        bank_id=bank_id,
        message="Please complete verification check via fraud.upi@okaxis",
        extracted_entities=[
            {
                "indicator_type": "upi",
                "display_value": "fraud.upi@okaxis",
                "normalized_value": "fraud.upi@okaxis",
            }
        ],
    )
    assert recalled["total_recalled"] >= 1
    assert "fraud.upi@okaxis" in recalled["memories"][0]["shared_entities"]

    # 3. Verify blank demo bank remains completely isolated
    blank_recalled = hindsight_memory.recall_threat_context(
        bank_id="scamshield-blank-demo",
        message="Please complete verification check via fraud.upi@okaxis",
        extracted_entities=[
            {
                "indicator_type": "upi",
                "display_value": "fraud.upi@okaxis",
                "normalized_value": "fraud.upi@okaxis",
            }
        ],
    )
    assert blank_recalled["total_recalled"] == 0

    # 4. Reflect summarizes learned patterns
    reflection = hindsight_memory.reflect_threat_patterns(bank_id=bank_id)
    assert reflection["episodes_analyzed"] == 1
    assert "scamshield-test" in reflection["reflection"]


def test_hindsight_client_mocked_retain_recall_reflect(temp_db, monkeypatch):
    retained_calls = []

    class FakeHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            self.base_url = base_url
            self.api_key = api_key

        def retain(self, **kwargs):
            retained_calls.append(kwargs)
            return SimpleNamespace(success=True, items_count=1, operation_id="op-1")

        def recall(self, **kwargs):
            mem = SimpleNamespace(
                id="mem-42",
                text="User confirmed safe college portal epayments.osmania.ac.in",
                type="experience",
                context="scamshield_user_feedback",
                metadata={
                    "user_feedback": "false_positive",
                    "correction_note": "Official university fee portal",
                },
                tags=["user_feedback"],
                scores=SimpleNamespace(final=0.94, reranker=0.94, semantic=0.9, keyword=0.8),
                mentioned_at="2026-12-15T10:00:00Z",
            )
            return SimpleNamespace(results=[mem])

        def reflect(self, **kwargs):
            return SimpleNamespace(
                text="Consolidated Hindsight reflection: 1 allowlisted university portal.",
                based_on=SimpleNamespace(
                    memories=[SimpleNamespace(text="Official university fee portal")]
                ),
            )

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeHindsight)

    res = hindsight_memory.retain_scam_episode(
        bank_id="scamshield-prod",
        analysis_result={"content": "Pay exam fee on epayments.osmania.ac.in", "content_type": "email"},
        user_feedback={"user_verdict": "false_positive", "correction_note": "Official university portal"},
    )
    assert res["synced_to_hindsight"] is True
    assert len(retained_calls) == 1

    recalled = hindsight_memory.recall_threat_context(
        bank_id="scamshield-prod",
        message="Exam fee payment on epayments.osmania.ac.in",
    )
    assert recalled["hindsight_enabled"] is True
    assert recalled["memories"][0]["id"] == "mem-42"
    assert recalled["memories"][0]["relevance_score"] == 0.94

    reflected = hindsight_memory.reflect_threat_patterns(bank_id="scamshield-prod")
    assert reflected["hindsight_enabled"] is True
    assert "Consolidated Hindsight reflection" in reflected["reflection"]


def test_agent_memory_override_and_groq_mock(temp_db, monkeypatch):
    # Fallback mode: recalled safe correction overrides medium heuristic risk
    safe_recalled = {
        "memories": [
            {
                "id": "mem-safe",
                "type": "user_correction",
                "relevance_score": 0.88,
                "shared_entities": ["epayments.osmania.ac.in"],
                "user_feedback": "false_positive",
                "correction_note": "Actually safe — official college portal",
                "text": "University exam fee portal epayments.osmania.ac.in",
            }
        ]
    }
    baseline = investigator_agent.investigate_with_agent(
        content="Pay semester fee at https://epayments.osmania.ac.in",
        content_type="email",
        ml_result={"prediction": "ham", "confidence": 0.7},
        risk_result={"risk_score": 40, "risk_level": "medium", "findings": ["payment_request", "suspicious_link"]},
        recalled_context={"memories": []},
        use_memory=False,
    )
    learned = investigator_agent.investigate_with_agent(
        content="Pay semester fee at https://epayments.osmania.ac.in",
        content_type="email",
        ml_result={"prediction": "ham", "confidence": 0.7},
        risk_result={"risk_score": 40, "risk_level": "medium", "findings": ["payment_request", "suspicious_link"]},
        recalled_context=safe_recalled,
        use_memory=True,
    )
    assert baseline["risk_score"] == 40
    assert learned["verdict"] == "SAFE"
    assert learned["risk_score"] < baseline["risk_score"]
    assert len(learned["memory_citations"]) == 1

    # Mocked Groq LLM path
    class FakeGroq:
        def __init__(self, api_key, timeout=20.0):
            self.chat = SimpleNamespace(
                completions=SimpleNamespace(
                    create=lambda **kwargs: SimpleNamespace(
                        choices=[
                            SimpleNamespace(
                                message=SimpleNamespace(
                                    content=(
                                        '{"verdict":"SCAM","risk_score":93,"risk_level":"high",'
                                        '"confidence":0.96,"scam_category":"upi_refund_trap",'
                                        '"reasoning":"Matches prior refund.desk@okaxis campaign.",'
                                        '"recommended_actions":["Block sender"],'
                                        '"cited_memory_ids":["mem-9"]}'
                                    )
                                )
                            )
                        ]
                    )
                )
            )

    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    monkeypatch.setattr(investigator_agent, "Groq", FakeGroq)
    groq_out = investigator_agent.investigate_with_agent(
        content="Check refund.desk@okaxis",
        content_type="sms",
        ml_result={"prediction": "ham", "confidence": 0.6},
        risk_result={"risk_score": 15, "risk_level": "low", "findings": []},
        recalled_context={
            "memories": [
                {
                    "id": "mem-9",
                    "type": "scam_episode",
                    "relevance_score": 0.91,
                    "shared_entities": ["refund.desk@okaxis"],
                    "user_feedback": "confirmed_scam",
                    "correction_note": "UPI refund trap",
                    "text": "Prior UPI refund trap using refund.desk@okaxis",
                }
            ]
        },
        use_memory=True,
    )
    assert groq_out["agent_mode"] == "groq_llm"
    assert groq_out["verdict"] == "SCAM"
    assert groq_out["memory_citations"][0]["memory_id"] == "mem-9"
