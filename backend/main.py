
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

# Backend imports
from backend.database import get_connection, save_analysis
from backend.indicator_extractor import save_submission_indicators

# Detection imports
from detection.classifier import classify_message
from detection.risk_engine import analyze_risk
from detection.url_analyzer import analyze_url

# Existing reports router (root-level routes folder)
from routes.reports import router as reports_router


# ==========================================================
# 1. FASTAPI APPLICATION
# ==========================================================

app = FastAPI(
    title="ScamShield AI",
    description="AI-Powered Scam Detection and Investigation",
    version="1.0.0"
)

# Register existing Reports API
app.include_router(reports_router)


# ==========================================================
# 2. REQUEST MODEL
# ==========================================================

class AnalyzeRequest(BaseModel):
    content: str
    content_type: str = "sms"


# ==========================================================
# 3. HOME ROUTE
# ==========================================================

@app.get("/")
def home():
    return {
        "project": "ScamShield AI",
        "status": "Running"
    }


# ==========================================================
# 4. HEALTH CHECK
# ==========================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "message": "ScamShield backend is working"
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
                content
            )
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
# 6. MAIN ANALYSIS API
# ==========================================================

@app.post("/api/analyze")
def analyze_message(request: AnalyzeRequest):

    content = request.content.strip()
    content_type = request.content_type.lower().strip()

    # ------------------------------------------------------
    # VALIDATE CONTENT
    # ------------------------------------------------------

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Message or URL cannot be empty"
        )

    # ------------------------------------------------------
    # VALIDATE CONTENT TYPE
    # ------------------------------------------------------

    if content_type not in ["sms", "email", "url"]:
        raise HTTPException(
            status_code=400,
            detail="Unsupported content type"
        )

    # ------------------------------------------------------
    # SAVE SUBMISSION AND EXTRACT INDICATORS
    # ------------------------------------------------------

    try:
        submission_id = save_submission(
            content,
            content_type
        )

        extracted_indicators = save_submission_indicators(
            submission_id,
            content
        )

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=(
                "Could not save submission or indicators: "
                f"{str(error)}"
            )
        )

    # ------------------------------------------------------
    # SMS AND EMAIL ANALYSIS
    # ------------------------------------------------------

    if content_type in ["sms", "email"]:

        try:
            ml_result = classify_message(content)

            risk_result = analyze_risk(
                content,
                ml_result["prediction"]
            )

            save_analysis(
                submission_id=submission_id,
                prediction=ml_result["prediction"],
                risk_score=risk_result["risk_score"],
                risk_level=risk_result["risk_level"],
                explanation=risk_result.get("explanation")
            )

            return {
                "submission_id": submission_id,
                "content": content,
                "content_type": content_type,
                "ml_analysis": ml_result,
                "risk_assessment": risk_result,
                "extracted_indicators": extracted_indicators,
                "status": "analyzed"
            }

        except Exception as error:
            raise HTTPException(
                status_code=500,
                detail=f"Message detection failed: {str(error)}"
            )

    # ------------------------------------------------------
    # URL ANALYSIS
    # ------------------------------------------------------

    if content_type == "url":

        try:
            url_result = analyze_url(content)

            findings = url_result.get("findings", [])

            explanation = (
                "; ".join(findings)
                if findings
                else url_result.get(
                    "note",
                    "No configured suspicious URL patterns matched."
                )
            )

            save_analysis(
                submission_id=submission_id,
                prediction=f"url_{url_result['risk_level']}",
                risk_score=url_result["risk_score"],
                risk_level=url_result["risk_level"],
                explanation=explanation
            )

            return {
                "submission_id": submission_id,
                "content": content,
                "content_type": content_type,
                "url_analysis": url_result,
                "extracted_indicators": extracted_indicators,
                "status": "analyzed"
            }

        except Exception as error:
            raise HTTPException(
                status_code=500,
                detail=f"URL detection failed: {str(error)}"
            )
