
from backend.database import get_connection


def get_dashboard_data():

    connection = get_connection()
    cursor = connection.cursor()

    try:
        # --------------------------------
        # 1. TOTAL SUBMISSIONS
        # --------------------------------

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM submissions
        """)

        total = cursor.fetchone()["total"]

        # --------------------------------
        # 2. SUBMISSIONS BY TYPE
        # --------------------------------

        cursor.execute("""
            SELECT content_type, COUNT(*) AS total
            FROM submissions
            GROUP BY content_type
        """)

        by_type = {
            row["content_type"]: row["total"]
            for row in cursor.fetchall()
        }

        # --------------------------------
        # 3. ANALYSIS STATISTICS
        # --------------------------------

        cursor.execute("""
            SELECT
                COUNT(*) AS total_analyses,

                SUM(
                    CASE
                        WHEN LOWER(a.prediction) IN
                            ('spam', 'suspicious')
                        OR (
                            LOWER(s.content_type) = 'url'
                            AND LOWER(a.risk_level) IN ('medium', 'high')
                        )
                        THEN 1 ELSE 0
                    END
                ) AS suspicious,

                SUM(
                    CASE
                        WHEN LOWER(a.risk_level) = 'high'
                        THEN 1 ELSE 0
                    END
                ) AS high_risk,

                AVG(a.risk_score) AS average_risk

            FROM analyses a
            JOIN submissions s
                ON a.submission_id = s.id
        """)

        analysis = cursor.fetchone()

        # --------------------------------
        # 4. INDICATOR STATISTICS
        # --------------------------------

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM indicators
        """)

        total_indicators = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT COUNT(DISTINCT normalized_value) AS total
            FROM indicators
        """)

        unique_indicators = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT indicator_type, COUNT(*) AS total
            FROM indicators
            GROUP BY indicator_type
        """)

        indicator_types = {
            row["indicator_type"]: row["total"]
            for row in cursor.fetchall()
        }

        # --------------------------------
        # 5. MOST FREQUENT INDICATORS
        # --------------------------------

        cursor.execute("""
            SELECT
                i.indicator_type,
                i.display_value,
                i.normalized_value,
                COUNT(DISTINCT si.submission_id) AS report_count

            FROM indicators i

            JOIN submission_indicators si
                ON i.id = si.indicator_id

            GROUP BY i.id

            ORDER BY report_count DESC, i.id DESC
            LIMIT 20
        """)

        frequent_indicators = [
            dict(row)
            for row in cursor.fetchall()
        ]

        # --------------------------------
        # 6. CONNECTED REPORT RELATIONSHIPS
        # --------------------------------

        cursor.execute("""
            SELECT COUNT(*) AS total
            FROM relationships
        """)

        total_relationships = cursor.fetchone()["total"]

        cursor.execute("""
            SELECT
                r.id,
                r.source_submission_id,
                r.target_submission_id,
                r.relationship_type,
                r.evidence_summary,
                r.created_at

            FROM relationships r

            ORDER BY r.id DESC
            LIMIT 50
        """)

        relationships = [
            dict(row)
            for row in cursor.fetchall()
        ]

        # --------------------------------
        # 7. RECENT SUBMISSIONS
        # --------------------------------

        cursor.execute("""
            SELECT
                s.id,
                s.content_type,
                s.content,
                s.status,
                s.created_at,
                a.prediction,
                a.risk_score,
                a.risk_level,
                a.explanation

            FROM submissions s

            LEFT JOIN analyses a
                ON s.id = a.submission_id

            ORDER BY s.id DESC
            LIMIT 10
        """)

        recent = [
            dict(row)
            for row in cursor.fetchall()
        ]

        # --------------------------------
        # 8. RETURN DASHBOARD DATA
        # --------------------------------

        return {
            "total": total,
            "by_type": by_type,

            "total_analyses": analysis["total_analyses"] or 0,
            "suspicious": analysis["suspicious"] or 0,
            "high_risk": analysis["high_risk"] or 0,

            "average_risk": round(
                analysis["average_risk"] or 0, 2
            ),

            "total_indicators": total_indicators,
            "unique_indicators": unique_indicators,
            "indicator_types": indicator_types,
            "frequent_indicators": frequent_indicators,

            "total_relationships": total_relationships,
            "relationships": relationships,

            "recent": recent
        }

    finally:
        connection.close()


if __name__ == "__main__":
    import json

    print(
        json.dumps(
            get_dashboard_data(),
            indent=4,
            default=str
        )
    )
