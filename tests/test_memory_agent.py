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
    hindsight_memory.reset_hindsight_client_cache()
    initialize_database()
    yield db_file
    hindsight_memory.reset_hindsight_client_cache()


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


def test_cloud_recall_shared_entities_and_observation_tags(temp_db, monkeypatch):
    class FakeHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            pass

        def recall(self, **kwargs):
            # 1. Observation item with metadata=None, feedback in tags, and RecallResult.entities
            obs_scam = SimpleNamespace(
                id="obs-1",
                text="Prior UPI refund trap targeting victims",
                type="observation",
                context="scamshield_sms_analysis",
                metadata=None,
                tags=["confirmed_scam", "user_feedback", "verdict:scam"],
                entities=["refund.desk@okaxis"],
                scores=SimpleNamespace(final=0.91, reranker=0.91, semantic=0.85, keyword=0.8),
                mentioned_at="2026-12-15T10:00:00Z",
            )
            # 2. Observation item with false_positive tag, metadata=None, no item.entities -> falls back
            #    to extracted indicator / RecallResponse.entities
            obs_safe = SimpleNamespace(
                id="obs-2",
                text="Verified official university fee portal https://portal.university.edu/pay",
                type="observation",
                context="scamshield_user_feedback",
                metadata=None,
                tags=["false_positive", "user_feedback", "verdict:safe"],
                entities=[],
                scores=SimpleNamespace(final=0.89, reranker=0.89, semantic=0.8, keyword=0.7),
                mentioned_at="2026-12-15T11:00:00Z",
            )
            # 3. Semantic-only recall with no overlap with incoming message -> salient fallback from RecallResponse.entities
            obs_semantic = SimpleNamespace(
                id="obs-3",
                text="Courier impersonation campaign noted last week",
                type="observation",
                context="scamshield_sms_analysis",
                metadata=None,
                tags=["confirmed_scam"],
                entities=[],
                scores=SimpleNamespace(final=0.72, reranker=0.72, semantic=0.72, keyword=0.2),
                mentioned_at="2026-12-15T09:00:00Z",
            )
            return SimpleNamespace(
                results=[obs_scam, obs_safe, obs_semantic],
                entities={"ent-1": SimpleNamespace(canonical_name="indiapost-kyc-verify.top")},
            )

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeHindsight)

    recalled = hindsight_memory.recall_threat_context(
        bank_id="scamshield-prod",
        message="Pay fee at https://portal.university.edu/pay or contact refund.desk@okaxis",
        extracted_entities=[
            {
                "indicator_type": "upi",
                "display_value": "refund.desk@okaxis",
                "normalized_value": "refund.desk@okaxis",
            },
            {
                "indicator_type": "url",
                "display_value": "https://portal.university.edu/pay",
                "normalized_value": "https://portal.university.edu/pay",
            },
        ],
    )
    assert recalled["hindsight_enabled"] is True
    assert recalled["total_recalled"] == 3

    by_id = {m["id"]: m for m in recalled["memories"]}
    assert by_id["obs-1"]["user_feedback"] == "confirmed_scam"
    assert by_id["obs-1"]["verdict"] == "SCAM"
    assert "refund.desk@okaxis" in by_id["obs-1"]["shared_entities"]

    assert by_id["obs-2"]["user_feedback"] == "false_positive"
    assert by_id["obs-2"]["verdict"] == "SAFE"
    assert len(by_id["obs-2"]["shared_entities"]) >= 1
    assert any("portal.university.edu" in e for e in by_id["obs-2"]["shared_entities"])

    assert by_id["obs-3"]["shared_entities"] == ["indiapost-kyc-verify.top"]

    # Ensure unrelated recalled scam items do not cross-contaminate via RecallResponse.entities
    recalled_p2 = hindsight_memory.recall_threat_context(
        bank_id="scamshield-prod",
        message="Pay fee at https://portal.university.edu/pay",
        extracted_entities=[
            {
                "indicator_type": "url",
                "display_value": "https://portal.university.edu/pay",
                "normalized_value": "https://portal.university.edu/pay",
            },
        ],
    )
    by_id_p2 = {m["id"]: m for m in recalled_p2["memories"]}
    assert "portal.university.edu" not in by_id_p2["obs-1"]["shared_entities"]
    assert by_id_p2["obs-1"]["shared_entities"] == ["refund.desk@okaxis"]


def test_uninitialized_bank_404_handled_gracefully(temp_db, monkeypatch):
    class BankNotFoundError(Exception):
        def __init__(self, msg="404 Not Found: bank scamshield-blank-demo not found"):
            super().__init__(msg)
            self.status = 404

    class FakeHindsight404:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            pass

        def recall(self, **kwargs):
            raise BankNotFoundError()

        def reflect(self, **kwargs):
            raise RuntimeError("HTTP 404: bank not found")

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeHindsight404)

    recalled = hindsight_memory.recall_threat_context(
        bank_id="scamshield-blank-demo",
        message="Check refund.desk@okaxis",
    )
    assert recalled["hindsight_enabled"] is True
    assert recalled["hindsight_error"] is None
    assert recalled["memories"] == []

    reflected = hindsight_memory.reflect_threat_patterns(bank_id="scamshield-blank-demo")
    assert reflected["hindsight_enabled"] is True
    assert reflected["hindsight_error"] is None
    assert reflected["episodes_analyzed"] == 0
    assert "no retained episodes yet" in reflected["reflection"].lower()


def test_build_episode_text_uses_agent_risk_score_and_preserves_zero_recall_score(temp_db, monkeypatch):
    episode_text, _, metadata, _ = hindsight_memory._build_episode_text(
        {
            "content": "Urgent parcel verification via refund.desk@okaxis",
            "content_type": "sms",
            "risk_assessment": {"risk_score": 40, "findings": ["payment_request"]},
            "agent_investigation": {"verdict": "SCAM", "risk_score": 94},
        }
    )
    assert "Risk Score: 94/100" in episode_text
    assert metadata["risk_score"] == "94"

    class FakeZeroScoreHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            pass

        def recall(self, **kwargs):
            mem = SimpleNamespace(
                id="mem-zero",
                text="Zero final score memory with portal.university.edu/pay",
                type="experience",
                context="scamshield_sms_analysis",
                metadata={},
                tags=[],
                scores=SimpleNamespace(final=0.0, reranker=0.82, semantic=0.77, keyword=0.5),
                mentioned_at="2026-12-15T10:00:00Z",
            )
            return SimpleNamespace(results=[mem])

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeZeroScoreHindsight)

    recalled = hindsight_memory.recall_threat_context(
        bank_id="scamshield-prod",
        message="portal.university.edu/pay",
    )
    assert recalled["memories"][0]["relevance_score"] == 0.0


def test_idempotent_seed_demo_history_batch_and_fallback(temp_db, monkeypatch):
    batch_calls = []
    retain_calls = []

    class FakeBatchHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            pass

        def retain_batch(self, bank_id, items, **kwargs):
            batch_calls.append((bank_id, items))
            return SimpleNamespace(success=True, items_count=len(items), operation_id="batch-1")

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeBatchHindsight)

    first = hindsight_memory.seed_demo_history(bank_id="scamshield-prod")
    second = hindsight_memory.seed_demo_history(bank_id="scamshield-prod")

    assert first["seeded"] == 4
    assert first["newly_inserted"] == 4
    assert first["hindsight_synced_count"] == 4
    assert second["seeded"] == 4
    assert second["newly_inserted"] == 0
    assert len(batch_calls) == 2

    doc_ids = [item["document_id"] for item in batch_calls[0][1]]
    assert doc_ids == [
        "scamshield-prod-scamshield-seed-01",
        "scamshield-prod-scamshield-seed-02",
        "scamshield-prod-scamshield-seed-03",
        "scamshield-prod-scamshield-seed-04",
    ]
    assert "portal.university.edu/pay" in batch_calls[0][1][3]["content"]
    assert "false_positive_safe" in batch_calls[0][1][3]["tags"]

    conn = database.get_connection()
    try:
        row_count = conn.execute(
            "SELECT COUNT(*) FROM memory_episodes WHERE bank_id = ?",
            ("scamshield-prod",),
        ).fetchone()[0]
    finally:
        conn.close()
    assert row_count == 4

    # Fallback to individual retain() when retain_batch is absent
    hindsight_memory.reset_hindsight_client_cache()

    class FakeSingleRetainHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            pass

        def retain(self, **kwargs):
            retain_calls.append(kwargs)
            return SimpleNamespace(success=True, items_count=1, operation_id="op-single")

    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeSingleRetainHindsight)
    fallback_seed = hindsight_memory.seed_demo_history(bank_id="scamshield-fallback-seed")
    assert fallback_seed["seeded"] == 4
    assert fallback_seed["hindsight_synced_count"] == 4
    assert [c["document_id"] for c in retain_calls] == [
        "scamshield-fallback-seed-scamshield-seed-01",
        "scamshield-fallback-seed-scamshield-seed-02",
        "scamshield-fallback-seed-scamshield-seed-03",
        "scamshield-fallback-seed-scamshield-seed-04",
    ]


def test_hindsight_client_cache_and_close_lifecycle(temp_db, monkeypatch):
    created = []
    closed = []

    class FakeClosableHindsight:
        def __init__(self, base_url, api_key=None, timeout=15.0):
            created.append((base_url, api_key))

        def close(self):
            closed.append(True)

    monkeypatch.setenv("HINDSIGHT_API_KEY", "test-hindsight-key")
    monkeypatch.setattr(hindsight_memory, "Hindsight", FakeClosableHindsight)

    c1, info1 = hindsight_memory.get_hindsight_client()
    c2, info2 = hindsight_memory.get_hindsight_client()
    assert c1 is c2
    assert info1["enabled"] is True and info2["enabled"] is True
    assert len(created) == 1

    hindsight_memory.close_hindsight_clients()
    assert len(closed) == 1

    c3, _ = hindsight_memory.get_hindsight_client()
    assert c3 is not c1
    assert len(created) == 2

