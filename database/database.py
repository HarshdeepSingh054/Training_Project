import sqlite3
import json
from datetime import datetime

DATABASE_NAME = "scan_history.db"


def initialize_database():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute("""

        CREATE TABLE IF NOT EXISTS scan_history(

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            scan_time TEXT,

            scan_path TEXT,

            suspicious_count INTEGER,

            highest_threat TEXT

        )

    """)

    connection.commit()

    connection.close()


def save_scan(scan_path, suspicious_count, highest_threat):

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute(
        """

        INSERT INTO scan_history

        (

            scan_time,

            scan_path,

            suspicious_count,

            highest_threat

        )

        VALUES

        (?, ?, ?, ?)

        """,
        (
            datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
            scan_path,
            suspicious_count,
            highest_threat,
        ),
    )

    connection.commit()

    connection.close()


def get_scan_history():

    connection = sqlite3.connect(DATABASE_NAME)

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *

        FROM scan_history

        ORDER BY id DESC

        """)

    rows = cursor.fetchall()

    connection.close()

    return [dict(row) for row in rows]


def initialize_quarantine_table():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute("""

        CREATE TABLE IF NOT EXISTS quarantine(

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            original_path TEXT,

            quarantined_name TEXT,

            threat_level TEXT,

            quarantine_time TEXT

        )

    """)

    connection.commit()

    connection.close()


def save_quarantine(original_path, quarantined_name, threat_level):

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    cursor.execute(
        """

        INSERT INTO quarantine(

            original_path,

            quarantined_name,

            threat_level,

            quarantine_time

        )

        VALUES (?, ?, ?, ?)

        """,
        (
            original_path,
            quarantined_name,
            threat_level,
            datetime.now().strftime("%d-%m-%Y %H:%M:%S"),
        ),
    )

    connection.commit()

    connection.close()


def get_quarantine_history():

    connection = sqlite3.connect(DATABASE_NAME)

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""

        SELECT *

        FROM quarantine

        ORDER BY id DESC

        """)

    rows = cursor.fetchall()

    connection.close()

    return [dict(row) for row in rows]


# ==========================================
# SECURITY EVENT HISTORY
# ==========================================


def initialize_security_events_table():

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events(

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            event_time TEXT NOT NULL,

            event_type TEXT NOT NULL,

            source TEXT,

            pid INTEGER,

            process_name TEXT,

            executable_path TEXT,

            local_ip TEXT,

            local_port INTEGER,

            remote_ip TEXT,

            remote_port INTEGER,

            severity TEXT,

            risk_score INTEGER DEFAULT 0,

            reason TEXT,

            details TEXT

        )
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_security_event_pid
        ON security_events(pid)
    """)

    cursor.execute("""
        CREATE INDEX IF NOT EXISTS idx_security_event_time
        ON security_events(event_time)
    """)

    connection.commit()
    connection.close()


def save_security_event(
    event_type,
    source,
    pid=None,
    process_name=None,
    executable_path=None,
    local_ip=None,
    local_port=None,
    remote_ip=None,
    remote_port=None,
    severity="INFO",
    risk_score=0,
    reason=None,
    details=None,
):

    connection = sqlite3.connect(DATABASE_NAME)
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO security_events(

            event_time,
            event_type,
            source,
            pid,
            process_name,
            executable_path,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            severity,
            risk_score,
            reason,
            details

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """,
        (
            datetime.now().astimezone().isoformat(timespec="seconds"),
            event_type,
            source,
            pid,
            process_name,
            executable_path,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            severity,
            risk_score,
            reason,
            json.dumps(details or {}),
        ),
    )

    connection.commit()
    connection.close()


def get_security_events(limit=100):

    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
    """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    events = []

    for row in rows:
        event = dict(row)

        try:
            event["details"] = json.loads(event["details"] or "{}")
        except (json.JSONDecodeError, TypeError):
            event["details"] = {}

        events.append(event)

    return events


# ==========================================
# FETCH EVENTS FOR CORRELATION ENGINE
# ==========================================


def get_events_for_correlation(limit=1000):

    connection = sqlite3.connect(DATABASE_NAME)
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute(
        """
        SELECT *
        FROM security_events
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    )

    rows = cursor.fetchall()
    connection.close()

    events = []

    for row in rows:

        event = dict(row)

        try:
            event["details"] = json.loads(event["details"] or "{}")
        except (json.JSONDecodeError, TypeError):
            event["details"] = {}

        events.append(event)

    return events
