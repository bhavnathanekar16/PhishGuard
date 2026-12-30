import sqlite3
import os


BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATABASE_PATH = os.path.join(
    BASE_DIR,
    "data",
    "phishguard.db"
)


def init_database():
    os.makedirs(
        os.path.dirname(DATABASE_PATH),
        exist_ok=True
    )

    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            risk_score REAL NOT NULL,
            risk_level TEXT NOT NULL,
            phishing_probability REAL NOT NULL,
            legitimate_probability REAL NOT NULL,
            reasons TEXT NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def save_scan(result):
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    reasons = " | ".join(result["reasons"])

    cursor.execute("""
        INSERT INTO scan_history (
            url,
            risk_score,
            risk_level,
            phishing_probability,
            legitimate_probability,
            reasons
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        result["url"],
        result["risk_score"],
        result["risk_level"],
        result["phishing_probability"],
        result["legitimate_probability"],
        reasons
    ))

    connection.commit()
    connection.close()


def get_scan_history(limit=20):
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            url,
            risk_score,
            risk_level,
            phishing_probability,
            legitimate_probability,
            reasons,
            scanned_at
        FROM scan_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    connection.close()

    return [dict(row) for row in rows]


def get_dashboard_stats():
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
    """)
    total_scans = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE risk_level = 'LOW RISK'
    """)
    low_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE risk_level = 'MEDIUM RISK'
    """)
    medium_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE risk_level = 'HIGH RISK'
    """)
    high_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM scan_history
        WHERE risk_level = 'CRITICAL RISK'
    """)
    critical_risk = cursor.fetchone()[0]

    cursor.execute("""
        SELECT AVG(risk_score)
        FROM scan_history
    """)
    average_risk_score = cursor.fetchone()[0]

    connection.close()

    return {
        "total_scans": total_scans,
        "low_risk": low_risk,
        "medium_risk": medium_risk,
        "high_risk": high_risk,
        "critical_risk": critical_risk,
        "average_risk_score": round(
            average_risk_score, 2
        ) if average_risk_score is not None else 0
    }


def clear_scan_history():
    connection = sqlite3.connect(DATABASE_PATH)
    cursor = connection.cursor()

    cursor.execute("DELETE FROM scan_history")

    connection.commit()
    connection.close()


if __name__ == "__main__":
    init_database()

    print("=" * 60)
    print("PHISHGUARD DATABASE")
    print("=" * 60)
    print("Database initialized successfully.")
    print("Database location:")
    print(DATABASE_PATH)
    print("=" * 60)