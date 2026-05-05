import sqlite3


DB_PATH = "data/siem.db"


def create_connection():
    conn = sqlite3.connect(DB_PATH)
    return conn


def create_tables():
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        alert_timestamp TEXT,
        rule TEXT,
        severity TEXT,
        description TEXT,
        user TEXT,
        ip TEXT,
        event_type TEXT
    )
    """)

    conn.commit()
    conn.close()


def insert_alert(alert):
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute("""
    INSERT OR IGNORE INTO alerts (
        alert_id,
        alert_timestamp,
        rule,
        severity,
        description,
        user,
        ip,
        event_type
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        alert["alert_id"],
        alert["alert_timestamp"],
        alert["rule"],
        alert["severity"],
        alert["description"],
        alert["user"],
        alert["ip"],
        alert["event_type"]
    ))

    conn.commit()
    conn.close()


def get_all_alerts():
    conn = create_connection()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM alerts")
    rows = cursor.fetchall()

    conn.close()

    return rows