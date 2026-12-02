
import sqlite3

DATABASE_NAME = "scamshield.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_NAME)
    connection.execute("PRAGMA foreign_keys = ON")
    connection.row_factory = sqlite3.Row
    return connection


def get_db():
    connection = get_connection()
    try:
        yield connection
    finally:
        connection.close()


def save_analysis(
    submission_id,
    prediction,
    risk_score,
    risk_level,
    explanation=None
):
    connection = get_connection()

    try:
        cursor = connection.cursor()

        # Save the analysis
        cursor.execute("""
            INSERT INTO analyses (
                submission_id,
                prediction,
                risk_score,
                risk_level,
                explanation
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            submission_id,
            prediction,
            risk_score,
            risk_level,
            explanation
        ))

        # Update submission status after successful analysis
        cursor.execute("""
            UPDATE submissions
            SET status = 'analyzed'
            WHERE id = ?
        """, (submission_id,))

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()
