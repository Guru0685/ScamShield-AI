
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Literal, Optional

from backend.database import get_connection
from backend.hindsight_memory import DEFAULT_BANK_ID, retain_scam_episode
from backend.indicator_extractor import save_submission_indicators


router = APIRouter(
    prefix="/api/reports",
    tags=["Reports"]
)


# ==========================================================
# 1. REPORT REQUEST MODEL
# ==========================================================

class ReportCreate(BaseModel):
    title: Optional[str] = None
    content_type: Literal["sms", "email", "url"]
    content: str = Field(..., min_length=1)


# ==========================================================
# 2. SUBMIT NEW REPORT
# ==========================================================

@router.post("/")
def submit_report(request: ReportCreate):

    content = request.content.strip()
    title = request.title.strip() if request.title else None
    content_type = request.content_type

    if not content:
        raise HTTPException(
            status_code=400,
            detail="Report content cannot be empty"
        )

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute(
            """
            INSERT INTO submissions
            (
                submission_type,
                content_type,
                title,
                content,
                status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "community_report",
                content_type,
                title,
                content,
                "submitted"
            )
        )

        report_id = cursor.lastrowid

        connection.commit()

    except Exception as error:
        connection.rollback()

        raise HTTPException(
            status_code=500,
            detail=f"Could not submit report: {str(error)}"
        )

    finally:
        connection.close()

    # Extract indicators after saving the report
    try:
        indicators = save_submission_indicators(
            report_id,
            content
        )

    except Exception as error:
        return {
            "message": "Report saved, but indicator extraction failed",
            "report_id": report_id,
            "status": "submitted",
            "indicator_error": str(error)
        }

    # Retain community report in Hindsight memory (best-effort)
    try:
        retain_scam_episode(
            bank_id=DEFAULT_BANK_ID,
            analysis_result={
                "submission_id": report_id,
                "content": content,
                "content_type": content_type,
                "extracted_indicators": indicators,
                "scam_category": "community_report",
                "agent_investigation": {
                    "verdict": "SUSPICIOUS",
                    "risk_score": 70,
                    "reasoning": f"Community-submitted scam report: {title or 'Untitled'}",
                },
                "source": "community_report",
            },
        )
    except Exception:
        pass

    return {
        "message": "Report submitted successfully",
        "report_id": report_id,
        "title": title,
        "content_type": content_type,
        "status": "submitted",
        "extracted_indicators": indicators
    }


# ==========================================================
# 3. GET ALL REPORTS
# ==========================================================

@router.get("/")
def get_all_reports():

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                s.id,
                s.submission_type,
                s.content_type,
                s.title,
                s.content,
                CASE
                    WHEN EXISTS (
                        SELECT 1
                        FROM analyses a
                        WHERE a.submission_id = s.id
                    )
                    THEN 'analyzed'
                    ELSE s.status
                END AS status,
                s.created_at,
                a.prediction,
                a.risk_score,
                a.risk_level,
                a.explanation
            FROM submissions s
            LEFT JOIN analyses a
                ON a.id = (
                    SELECT a2.id
                    FROM analyses a2
                    WHERE a2.submission_id = s.id
                    ORDER BY a2.id DESC
                    LIMIT 1
                )
            ORDER BY s.created_at DESC, s.id DESC
        """)

        reports = cursor.fetchall()

        return {
            "total_reports": len(reports),
            "reports": [dict(report) for report in reports]
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve reports: {str(error)}"
        )

    finally:
        connection.close()


# ==========================================================
# 4. GET INDIVIDUAL REPORT
# ==========================================================

@router.get("/{report_id}")
def get_report_details(report_id: int):

    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                s.id,
                s.submission_type,
                s.content_type,
                s.title,
                s.content,
                CASE
                    WHEN EXISTS (
                        SELECT 1
                        FROM analyses a
                        WHERE a.submission_id = s.id
                    )
                    THEN 'analyzed'
                    ELSE s.status
                END AS status,
                s.created_at,
                a.prediction,
                a.risk_score,
                a.risk_level,
                a.explanation
            FROM submissions s
            LEFT JOIN analyses a
                ON a.id = (
                    SELECT a2.id
                    FROM analyses a2
                    WHERE a2.submission_id = s.id
                    ORDER BY a2.id DESC
                    LIMIT 1
                )
            WHERE s.id = ?
        """, (report_id,))

        report = cursor.fetchone()

        if report is None:
            raise HTTPException(
                status_code=404,
                detail="Report not found"
            )

        report_data = dict(report)

        # Retrieve indicators
        cursor.execute("""
            SELECT
                i.id,
                i.indicator_type,
                i.normalized_value,
                i.display_value
            FROM indicators i
            INNER JOIN submission_indicators si
                ON i.id = si.indicator_id
            WHERE si.submission_id = ?
        """, (report_id,))

        report_data["indicators"] = [
            dict(item) for item in cursor.fetchall()
        ]

        # Retrieve related reports
        cursor.execute("""
            SELECT
                r.source_submission_id,
                r.target_submission_id,
                r.relationship_type,
                r.evidence_summary
            FROM relationships r
            WHERE r.source_submission_id = ?
               OR r.target_submission_id = ?
        """, (report_id, report_id))

        report_data["relationships"] = [
            dict(item) for item in cursor.fetchall()
        ]

        return report_data

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve report details: {str(error)}"
        )

    finally:
        connection.close()


# ==========================================================
# 5. GET REPORT STATISTICS
# ==========================================================

@router.get("/stats/summary")
def get_report_statistics():

    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Total reports
        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM submissions
        """)

        total = cursor.fetchone()["total"]

        # Analyzed reports
        cursor.execute("""
            SELECT COUNT(*) AS analyzed
            FROM submissions s
            WHERE EXISTS (
                SELECT 1
                FROM analyses a
                WHERE a.submission_id = s.id
            )
        """)

        analyzed = cursor.fetchone()["analyzed"]

        # Pending reports
        cursor.execute("""
            SELECT COUNT(*) AS pending
            FROM submissions s
            WHERE NOT EXISTS (
                SELECT 1
                FROM analyses a
                WHERE a.submission_id = s.id
            )
        """)

        pending = cursor.fetchone()["pending"]

        # Risk distribution
        cursor.execute("""
            SELECT
                latest.risk_level,
                COUNT(*) AS count
            FROM submissions s
            INNER JOIN analyses latest
                ON latest.id = (
                    SELECT a.id
                    FROM analyses a
                    WHERE a.submission_id = s.id
                    ORDER BY a.id DESC
                    LIMIT 1
                )
            GROUP BY latest.risk_level
        """)

        risk_distribution = {
            row["risk_level"]: row["count"]
            for row in cursor.fetchall()
        }

        return {
            "total_reports": total,
            "analyzed_reports": analyzed,
            "pending_reports": pending,
            "risk_distribution": risk_distribution
        }

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=f"Could not retrieve statistics: {str(error)}"
        )

    finally:
        connection.close()
