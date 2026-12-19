import sqlite3
import json

DB_NAME = "investguard.db"


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message TEXT NOT NULL,
            score INTEGER NOT NULL,
            risk TEXT NOT NULL,
            warnings TEXT,
            recommendation TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Existing database migration
    cursor.execute("PRAGMA table_info(scans)")
    columns = [row["name"] for row in cursor.fetchall()]

    if "recommendation" not in columns:
        cursor.execute(
            "ALTER TABLE scans ADD COLUMN recommendation TEXT"
        )

    if "warnings" not in columns:
        cursor.execute(
            "ALTER TABLE scans ADD COLUMN warnings TEXT"
        )

    conn.commit()
    conn.close()


def save_scan(message, score, risk, warnings, recommendation):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans
        (message, score, risk, warnings, recommendation)
        VALUES (?, ?, ?, ?, ?)
    """, (
        message,
        score,
        risk,
        json.dumps(warnings),
        recommendation
    ))

    conn.commit()
    conn.close()


def get_scans():

    conn = get_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT *
        FROM scans
        ORDER BY id DESC
    """)

    records = [dict(row) for row in cursor.fetchall()]

    conn.close()

    return records


def get_summary():

    records = get_scans()

    total = len(records)

    high = sum(
        1 for row in records
        if row["risk"].upper() == "HIGH"
    )

    medium = sum(
        1 for row in records
        if row["risk"].upper() == "MEDIUM"
    )

    low = sum(
        1 for row in records
        if row["risk"].upper() == "LOW"
    )

    return {
        "total": total,
        "high": high,
        "medium": medium,
        "low": low
    }