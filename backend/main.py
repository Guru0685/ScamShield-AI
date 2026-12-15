from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from dotenv import load_dotenv
from pydantic import BaseModel

# Load environment variables early
load_dotenv()

# Backend imports
from backend.database import get_connection, save_analysis
from backend.hindsight_memory import (
    DEFAULT_BANK_ID,
    close_hindsight_clients,
    ensure_memory_tables,
    recall_threat_context,
    retain_scam_episode,
    sanitize_bank_id,
)
from backend.indicator_extractor import extract_indicators, save_submission_indicators
from backend.investigator_agent import investigate_with_agent

# Detection imports
from detection.classifier import classify_message
from detection.risk_engine import analyze_risk
from detection.url_analyzer import analyze_url
from detection.virustotal_checker import check_url_reputation

# Routers
from routes.memory import router as memory_router
from routes.reports import router as reports_router


# ==========================================================
# 1. FASTAPI APPLICATION
# ==========================================================

@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_memory_tables()
    try:
        yield
    finally:
        close_hindsight_clients()


app = FastAPI(
    title="ScamShield AI",
    description="AI-Powered Scam Detection, Investigation & Hindsight Learning Memory",
    version="2.0.0",
    lifespan=lifespan,
)

ensure_memory_tables()

# Register API routers
app.include_router(reports_router)
app.include_router(memory_router)


# ==========================================================
# 2. REQUEST MODEL
# ==========================================================

class AnalyzeRequest(BaseModel):
    content: str
    content_type: str = "sms"
    bank_id: str = DEFAULT_BANK_ID
    use_memory: bool = True
    auto_retain: bool = True
    check_virustotal: bool = False
    save_record: bool = True


# ==========================================================
# 3. HOME ROUTE
# ==========================================================

@app.get("/")
def home():
    return {
        "project": "ScamShield AI",
        "status": "Running",
        "memory_engine": "Vectorize Hindsight + Local SQLite Fallback",
    }


# ==========================================================
# 4. HEALTH CHECK
# ==========================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "message": "ScamShield backend is working",
    }


# ==========================================================
# 5. SAVE SUBMISSION
# ==========================================================

def save_submission(content, content_type):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO submissions
            (submission_type, content_type, content)
            VALUES (?, ?, ?)
            """,
            (
                "individual_message",
                content_type,
                content,
            ),
        )

        submission_id = cursor.lastrowid

        connection.commit()

        return submission_id

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


# ==========================================================
# 6. HELPER: OPTIONAL VIRUSTOTAL CHECK
# ==========================================================

def _run_optional_virustotal(content: str, content_type: str, indicators: list, check_vt: bool):
    if not check_vt:
        return {"skipped": True, "reason": "VirusTotal check not requested."}

    target_url = None
    if content_type == "url":
        target_url = content if "://" in content else f"https://{content}"
    else:
        for ind in indicators:
            if ind.get("indicator_type") == "url":
                target_url = ind.get("normalized_value") or ind.get("display_value")
                break

    if not target_url:
        return {"skipped": True, "reason": "No HTTP/HTTPS URL found in content."}

    return check_url_reputation(target_url)


# ==========================================================
# 7. MAIN ANALYSIS API
# ==========================================================

@app.post("/api/analyze")
def analyze_message(request: AnalyzeRequest):

    content = request.content.strip()
    content_type = request.content_type.lower().strip()
    safe_bank = sanitize_bank_id(request.bank_id)

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Message or URL cannot be empty",
        )

    if content_type not in ["sms", "email", "url"]:
        raise HTTPException(
            status_code=400,
            detail="Unsupported content type",
        )

    # ------------------------------------------------------
    # SAVE SUBMISSION AND EXTRACT INDICATORS
    # ------------------------------------------------------

    submission_id = None
    try:
        if request.save_record:
            submission_id = save_submission(content, content_type)
            extracted_indicators = save_submission_indicators(submission_id, content)
        else:
            extracted_indicators = extract_indicators(content)

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not save submission or indicators: {str(error)}",
        )

    # ------------------------------------------------------
    # BASELINE ML / RULE / URL / VIRUSTOTAL ANALYSIS
    # ------------------------------------------------------

    ml_result = None
    risk_result = None
    url_result = None

    try:
        if content_type in ["sms", "email"]:
            ml_result = classify_message(content)
            risk_result = analyze_risk(content, ml_result["prediction"])
        else:
            url_result = analyze_url(content)

        vt_result = _run_optional_virustotal(
            content, content_type, extracted_indicators, request.check_virustotal
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Detection pipeline failed: {str(error)}",
        )

    # ------------------------------------------------------
    # HINDSIGHT RECALL + AGENTIC INVESTIGATION
    # ------------------------------------------------------

    if request.use_memory:
        memory_context = recall_threat_context(
            bank_id=safe_bank,
            message=content,
            extracted_entities=extracted_indicators,
        )
    else:
        memory_context = {
            "bank_id": safe_bank,
            "mode": "disabled",
            "hindsight_enabled": False,
            "hindsight_error": None,
            "memories": [],
            "total_recalled": 0,
        }

    agent_result = investigate_with_agent(
        content=content,
        content_type=content_type,
        ml_result=ml_result,
        risk_result=risk_result,
        url_result=url_result,
        virustotal_result=None if vt_result.get("skipped") else vt_result,
        extracted_indicators=extracted_indicators,
        recalled_context=memory_context,
        use_memory=request.use_memory,
    )

    # ------------------------------------------------------
    # PERSIST ANALYSIS IN SQLITE + RETAIN IN HINDSIGHT
    # ------------------------------------------------------

    if request.save_record and submission_id is not None:
        if content_type in ["sms", "email"]:
            prediction_label = ml_result["prediction"]
        else:
            prediction_label = f"url_{agent_result['risk_level']}"

        save_analysis(
            submission_id=submission_id,
            prediction=prediction_label,
            risk_score=agent_result["risk_score"],
            risk_level=agent_result["risk_level"],
            explanation=agent_result["reasoning"],
        )

    response_payload = {
        "submission_id": submission_id,
        "content": content,
        "content_type": content_type,
        "bank_id": safe_bank,
        "memory_used": request.use_memory,
        "extracted_indicators": extracted_indicators,
        "virustotal_analysis": vt_result,
        "memory_context": memory_context,
        "agent_investigation": agent_result,
        "status": "analyzed",
    }

    if ml_result is not None:
        response_payload["ml_analysis"] = ml_result
    if risk_result is not None:
        response_payload["risk_assessment"] = risk_result
    if url_result is not None:
        response_payload["url_analysis"] = url_result

    retain_status = {"retained": False, "reason": "Memory disabled or auto_retain=False"}
    if request.use_memory and request.auto_retain:
        retain_status = retain_scam_episode(
            bank_id=safe_bank,
            analysis_result=response_payload,
        )

    response_payload["memory_retain"] = retain_status
    return response_payload
