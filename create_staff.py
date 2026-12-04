import re
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash
from database import get_db_connection


def create_staff():

    print("=== Create Staff Account ===")

    full_name = input("Staff full name: ").strip()
    email = input("Staff email: ").strip().lower()
    password = getpass("Password: ")
    confirm_password = getpass("Confirm password: ")

    if not full_name or len(full_name) > 100:
        print("Invalid staff name.")
        return

    if len(email) > 254 or not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+", email
    ):
        print("Invalid email address.")
        return

    if not 12 <= len(password) <= 128:
        print("Password must contain 12 to 128 characters.")
        return

    if password != confirm_password:
        print("Passwords do not match.")
        return

    password_hash = generate_password_hash(
        password, method="scrypt"
    )

    conn = get_db_connection()

    try:
        cursor = conn.execute(
            """
            INSERT INTO users
            (full_name, email, password_hash, role)
            VALUES (?, ?, ?, ?)
            """,
            (full_name, email, password_hash, "staff")
        )

        staff_id = cursor.lastrowid

        conn.execute(
            """
            INSERT INTO audit_logs (user_id, action)
            VALUES (?, ?)
            """,
            (staff_id, "Staff account provisioned locally")
        )

        conn.commit()

        print("Staff account created successfully!")

    except sqlite3.IntegrityError:
        conn.rollback()
        print("Account creation failed. Email may already exist.")

    except sqlite3.Error:
        conn.rollback()
        print("Database error. Account was not created.")

    finally:
        conn.close()


if __name__ == "__main__":
    create_staff()