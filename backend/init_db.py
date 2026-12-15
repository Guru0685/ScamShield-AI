
from backend.database import get_connection
from backend.hindsight_memory import ensure_memory_tables


def initialize_database():
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_type TEXT NOT NULL,
            content_type TEXT NOT NULL,
            title TEXT,
            content TEXT,
            status TEXT DEFAULT 'submitted',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            indicator_type TEXT NOT NULL,
            normalized_value TEXT NOT NULL,
            display_value TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(indicator_type, normalized_value)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS submission_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id INTEGER NOT NULL,
            indicator_id INTEGER NOT NULL,
            FOREIGN KEY(submission_id) REFERENCES submissions(id),
            FOREIGN KEY(indicator_id) REFERENCES indicators(id),
            UNIQUE(submission_id, indicator_id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            submission_id INTEGER NOT NULL,
            prediction TEXT NOT NULL,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            explanation TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(submission_id) REFERENCES submissions(id)
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS relationships (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_submission_id INTEGER NOT NULL,
            target_submission_id INTEGER NOT NULL,
            relationship_type TEXT NOT NULL,
            evidence_summary TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(source_submission_id) REFERENCES submissions(id),
            FOREIGN KEY(target_submission_id) REFERENCES submissions(id),
            UNIQUE(
                source_submission_id,
                target_submission_id,
                relationship_type
            )
        )
    """)

    connection.commit()
    connection.close()
    ensure_memory_tables()

    print("ScamShield database initialized successfully!")
    print("Database tables created.")


if __name__ == "__main__":
    initialize_database()
