
import sqlite3
from pathlib import Path

# Database location
BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "instance" / "student_support.db"


# Connect to the SQLite database
def get_db_connection():
    DB_PATH.parent.mkdir(exist_ok=True)

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    # Enable foreign key protection
    conn.execute("PRAGMA foreign_keys = ON")

    return conn


# Create database tables
def init_db():
    conn = get_db_connection()

    try:
        conn.executescript("""

        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('student', 'staff', 'admin')
            ),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );


        CREATE TABLE IF NOT EXISTS students (
            student_id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL UNIQUE,
            course TEXT NOT NULL,

            FOREIGN KEY (user_id)
                REFERENCES users(user_id)
        );


        CREATE TABLE IF NOT EXISTS support_requests (
            request_id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT NOT NULL,

            category TEXT NOT NULL CHECK (
                category IN (
                    'Academic',
                    'Financial',
                    'Wellbeing',
                    'Disability',
                    'Accommodation',
                    'Other'
                )
            ),

            description TEXT NOT NULL,

            status TEXT NOT NULL DEFAULT 'New' CHECK (
                status IN (
                    'New',
                    'In Progress',
                    'Awaiting Student',
                    'Closed'
                )
            ),

            assigned_staff_id INTEGER,
            submission_date TEXT DEFAULT CURRENT_TIMESTAMP,
            last_updated TEXT DEFAULT CURRENT_TIMESTAMP,
            archived_at TEXT,

            FOREIGN KEY (student_id)
                REFERENCES students(student_id),

            FOREIGN KEY (assigned_staff_id)
                REFERENCES users(user_id)
        );


        CREATE TABLE IF NOT EXISTS staff_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id INTEGER NOT NULL,
            staff_id INTEGER NOT NULL,
            note TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (request_id)
                REFERENCES support_requests(request_id),

            FOREIGN KEY (staff_id)
                REFERENCES users(user_id)
        );


        CREATE TABLE IF NOT EXISTS audit_logs (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            request_id INTEGER,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (user_id)
                REFERENCES users(user_id),

            FOREIGN KEY (request_id)
                REFERENCES support_requests(request_id)
        );


        CREATE INDEX IF NOT EXISTS idx_request_student
        ON support_requests(student_id);

        CREATE INDEX IF NOT EXISTS idx_request_staff
        ON support_requests(assigned_staff_id);

        CREATE INDEX IF NOT EXISTS idx_staff_notes_request
        ON staff_notes(request_id);

        """)

        conn.commit()
        print("Database created successfully.")

    finally:
        conn.close()


if __name__ == "__main__":
    init_db()
