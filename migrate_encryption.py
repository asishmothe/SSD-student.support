"""One-time migration of confidential text; run with Flask stopped."""
from database import get_db_connection
from encryption import encrypt_data, decrypt_data


def migrate():
    conn = get_db_connection()
    try:
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY)")
        marker = "fernet_fields_v1"
        if conn.execute("SELECT name FROM schema_migrations WHERE name = ?", (marker,)).fetchone():
            print("Migration already applied; no records changed.")
            return
        # Fixed identifiers, never supplied by users. Include archived cases.
        for table, key, field in (
            ("support_requests", "request_id", "description"),
            ("staff_notes", "note_id", "note"),
        ):
            rows = conn.execute(f"SELECT {key}, {field} FROM {table}").fetchall()
            for row in rows:
                encrypted = encrypt_data(row[field])
                if decrypt_data(encrypted) != row[field]:
                    raise RuntimeError("Encryption verification failed")
                conn.execute(f"UPDATE {table} SET {field} = ? WHERE {key} = ?", (encrypted, row[key]))
            print(f"{table}: {len(rows)} records prepared")
        conn.execute("INSERT INTO schema_migrations (name) VALUES (?)", (marker,))
        conn.commit()
        print("Encryption migration committed successfully")
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    migrate()
