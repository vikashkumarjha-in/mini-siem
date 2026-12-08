import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = BASE_DIR / "data"

DATABASE_PATH = DATA_DIR / "hyperion_veloce.db"

# How long a connection waits for a lock before raising "database is locked".
BUSY_TIMEOUT_MS = 30000

# Serializes all write transactions that happen inside this process.
# FastAPI runs synchronous background tasks in a thread pool, so without this
# several threads try to upgrade their read transaction to a write at the same
# time and SQLite returns "database is locked" even with a busy timeout.
_WRITE_LOCK = threading.RLock()


def get_connection():
    """
    Create a connection to the Hyperion Veloce database.

    The connection runs in autocommit mode (isolation_level=None); callers that
    need a transaction use write_db() so the lock is taken up-front with
    BEGIN IMMEDIATE instead of being upgraded from a read lock.
    """

    DATA_DIR.mkdir(exist_ok=True)

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=BUSY_TIMEOUT_MS / 1000,
        isolation_level=None,
    )

    connection.row_factory = sqlite3.Row

    # WAL lets readers run while a writer holds the lock.
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("PRAGMA synchronous = NORMAL")
    connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


@contextmanager
def read_db():
    """
    Read-only connection. The connection is always closed, even on error.
    """

    connection = get_connection()

    try:
        yield connection
    finally:
        connection.close()


@contextmanager
def write_db():
    """
    Write transaction.

    BEGIN IMMEDIATE grabs the write lock before any statement runs, and the
    process-wide lock keeps request threads from fighting over it. The
    transaction is committed on success and rolled back on any exception.
    """

    with _WRITE_LOCK:
        connection = get_connection()

        try:
            connection.execute("BEGIN IMMEDIATE")

            yield connection

            connection.commit()
        except Exception:
            connection.rollback()

            raise
        finally:
            connection.close()


def initialize_database():
    """
    Create all Hyperion Veloce database tables.
    """

    with _WRITE_LOCK:
        connection = get_connection()

        try:
            cursor = connection.cursor()

            # ---------------------------------------------------------
            # Events
            # ---------------------------------------------------------

            cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                timestamp TEXT,
                host TEXT,
                username TEXT,
                source_ip TEXT,
                source TEXT,
                event_type TEXT,
                action TEXT,
                result TEXT,
                http_status INTEGER,
                raw_log TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

            # ---------------------------------------------------------
            # Alerts
            # ---------------------------------------------------------

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT UNIQUE,
                    rule_id TEXT,
                    rule_name TEXT,
                    source_ip TEXT,
                    severity TEXT,
                    risk_score REAL,
                    risk_level TEXT,
                    description TEXT,
                    event_count INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'New',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Migration: add event_count column if it does not exist (for existing DBs)
            try:
                cursor.execute("ALTER TABLE alerts ADD COLUMN event_count INTEGER DEFAULT 1")
            except sqlite3.OperationalError:
                pass

            # Migration: add http_status column if it does not exist (for existing DBs)
            try:
                cursor.execute("ALTER TABLE events ADD COLUMN http_status INTEGER")
            except sqlite3.OperationalError:
                pass

            # ---------------------------------------------------------
            # Alert evidence
            # ---------------------------------------------------------

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS alert_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_id TEXT,
                    event_id INTEGER,
                    FOREIGN KEY(alert_id) REFERENCES alerts(alert_id),
                    FOREIGN KEY(event_id) REFERENCES events(id)
                )
            """)
        finally:
            connection.close()


def clear_database():
    """
    Clear all data from Hyperion Veloce database tables.
    """

    with write_db() as connection:
        cursor = connection.cursor()

        cursor.execute("DELETE FROM alert_evidence")
        cursor.execute("DELETE FROM alerts")
        cursor.execute("DELETE FROM events")


if __name__ == "__main__":

    initialize_database()

    print("=" * 60)
    print("HYPERION VELOCE DATABASE")
    print("=" * 60)

    print(f"\nDatabase created at:")
    print(DATABASE_PATH)