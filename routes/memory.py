"""
Memory & Feedback API routes for ScamShield AI (Hindsight integration).
Provides feedback learning (/api/feedback), threat pattern reflection
(/api/memory/insights), and demo history seeding (/api/memory/seed).
"""

from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from backend.database import get_connection
from backend.hindsight_memory import (
    DEFAULT_BANK_ID,
    reflect_threat_patterns,
    retain_scam_episode,
    sanitize_bank_id,
    seed_demo_history,
)
from backend.indicator_extractor import extract_indicators


router = APIRouter(prefix="/api", tags=["Memory & Learning"])


class FeedbackRequest(BaseModel):
    submission_id: Optional[int] = None
    content: str = Field(..., min_length=1)
    content_type: Literal["sms", "email", "url"] = "sms"
    user_verdict: Literal["safe", "false_positive", "scam", "confirmed_scam"]
    correction_note: Optional[str] = None
    bank_id: str = DEFAULT_BANK_ID


class SeedMemoryRequest(BaseModel):
    bank_id: str = DEFAULT_BANK_ID


@router.post("/feedback")
def submit_feedback(request: FeedbackRequest):
    """
    Record user feedback / correction and immediately retain the lesson in Hindsight.
    """
    content = request.content.strip()
    if not content:
        raise HTTPException(status_code=400, detail="Content cannot be empty")

    safe_bank = sanitize_bank_id(request.bank_id)
    indicators = extract_indicators(content)
    is_safe = request.user_verdict in {"safe", "false_positive"}

    analysis_payload = {
        "submission_id": request.submission_id,
        "content": content,
        "content_type": request.content_type,
        "extracted_indicators": indicators,
        "scam_category": "user_verified_safe" if is_safe else "user_confirmed_scam",
        "agent_investigation": {
            "verdict": "SAFE" if is_safe else "SCAM",
            "risk_score": 5.0 if is_safe else 95.0,
            "reasoning": request.correction_note
            or (
                "User marked this message as safe / false positive."
                if is_safe
                else "User confirmed this message as a scam."
            ),
        },
        "source": "feedback",
    }

    feedback_payload = {
        "user_verdict": request.user_verdict,
        "correction_note": request.correction_note,
    }

    retain_status = retain_scam_episode(
        bank_id=safe_bank,
        analysis_result=analysis_payload,
        user_feedback=feedback_payload,
    )

    # Also update latest analysis row in SQLite if submission_id was provided
    if request.submission_id is not None:
        connection = get_connection()
        try:
            cursor = connection.cursor()
            cursor.execute(
                """
                INSERT INTO analyses (
                    submission_id, prediction, risk_score, risk_level, explanation
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    request.submission_id,
                    "ham" if is_safe else "spam",
                    5.0 if is_safe else 95.0,
                    "low" if is_safe else "high",
                    f"[User Feedback: {request.user_verdict}] "
                    + (request.correction_note or ""),
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
        finally:
            connection.close()

    return {
        "status": "learned",
        "bank_id": safe_bank,
        "user_verdict": request.user_verdict,
        "correction_note": request.correction_note,
        "extracted_indicators": indicators,
        "memory_retain": retain_status,
    }


@router.get("/memory/insights")
def get_memory_insights(
    bank_id: str = Query(default=DEFAULT_BANK_ID),
    query: str = Query(
        default=(
            "Summarize emerging scam campaigns, recurring UPI/phone/domain entities, "
            "evolving social-engineering playbooks, and false-positive corrections."
        )
    ),
):
    """
    Return consolidated threat intelligence via Hindsight reflect() and recent memory timeline.
    """
    return reflect_threat_patterns(bank_id=bank_id, query=query)


@router.post("/memory/seed")
def seed_memory(request: SeedMemoryRequest):
    """
    Seed realistic multi-day Indian scam and safe episodes into Hindsight + local SQLite.
    """
    return seed_demo_history(bank_id=request.bank_id)
