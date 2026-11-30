
import os
import re
import secrets
import sqlite3
from datetime import timedelta
from flask import (
    Flask,
    render_template,
    request,
    session,
    redirect,
    url_for,
    abort
)
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

from database import init_db, get_db_connection


app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():

    error = None
    success = None

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":

        # Validate CSRF token
        submitted_token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            session["csrf_token"].encode("utf-8")
        ):
            return "Invalid form submission.", 400

        # Receive registration details
        full_name = request.form.get("full_name", "").strip()

        student_id = request.form.get(
            "student_id", ""
        ).strip().upper()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        course = request.form.get("course", "").strip()

        password = request.form.get("password", "")

        confirm_password = request.form.get(
            "confirm_password", ""
        )

        # Server-side input validation
        if not all([
            full_name, student_id, email,
            course, password, confirm_password
        ]):
            error = "All fields are required."

        elif len(full_name) > 100:
            error = "Full name is too long."

        elif not re.fullmatch(
            r"[A-Z0-9-]{3,30}", student_id
        ):
            error = "Invalid student ID."

        elif len(email) > 254 or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+", email
        ):
            error = "Invalid email address."

        elif len(course) > 150:
            error = "Course name is too long."

        elif not 12 <= len(password) <= 128:
            error = "Password must contain 12 to 128 characters."

        elif password != confirm_password:
            error = "Passwords do not match."

        else:

            # Secure password hashing
            password_hash = generate_password_hash(
                password,
                method="scrypt"
            )

            conn = get_db_connection()

            try:

                # Insert user account
                cursor = conn.execute(
                    """
                    INSERT INTO users
                    (full_name, email, password_hash, role)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        full_name,
                        email,
                        password_hash,
                        "student"
                    )
                )

                user_id = cursor.lastrowid

                # Insert student information
                conn.execute(
                    """
                    INSERT INTO students
                    (student_id, user_id, course)
                    VALUES (?, ?, ?)
                    """,
                    (student_id, user_id, course)
                )

                # Record registration activity
                conn.execute(
                    """
                    INSERT INTO audit_logs
                    (user_id, action)
                    VALUES (?, ?)
                    """,
                    (user_id, "Student account registered")
                )

                conn.commit()

                success = "Registration successful!"

                session["csrf_token"] = secrets.token_hex(32)

            except sqlite3.IntegrityError:

                conn.rollback()

                error = (
                    "Registration failed. "
                    "Email or student ID may already exist."
                )

            except sqlite3.Error:

                conn.rollback()

                app.logger.exception("Registration failed")

                error = "Registration is temporarily unavailable."

            finally:

                conn.close()

    return render_template(
        "register.html",
        error=error,
        success=success,
        csrf_token=session["csrf_token"]
    )



# Dummy hash to reduce account enumeration through timing
DUMMY_HASH = generate_password_hash(
    secrets.token_hex(32),
    method="scrypt"
)


# Student login

@app.route("/login", methods=["GET", "POST"])
def login():

    error = None

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    if request.method == "POST":

        submitted_token = request.form.get("csrf_token", "")

        if not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            session["csrf_token"].encode("utf-8")
        ):
            abort(400)

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if not email or not password:
            error = "Email and password are required."

        elif len(email) > 254 or len(password) > 128:
            error = "Invalid email or password."

        else:

            conn = get_db_connection()

            try:

                user = conn.execute(
                    """
                    SELECT user_id, password_hash, role
                    FROM users
                    WHERE email = ?
                    """,
                    (email,)
                ).fetchone()

                stored_hash = (
                    user["password_hash"]
                    if user else DUMMY_HASH
                )

                valid_password = check_password_hash(
                    stored_hash,
                    password
                )

                if (
                    user
                    and valid_password
                    and user["role"] == "student"
                ):

                    conn.execute(
                        """
                        INSERT INTO audit_logs
                        (user_id, action)
                        VALUES (?, ?)
                        """,
                        (
                            user["user_id"],
                            "Student login successful"
                        )
                    )

                    conn.commit()

                    session.clear()

                    session["user_id"] = user["user_id"]

                    session["csrf_token"] = secrets.token_hex(32)

                    session.permanent = True

                    return redirect(url_for("dashboard"))

                else:
                    error = "Invalid email or password."

            except sqlite3.Error:

                conn.rollback()

                app.logger.exception("Login failed")

                error = "Login is temporarily unavailable."

            finally:
                conn.close()

    return render_template(
        "login.html",
        error=error,
        csrf_token=session["csrf_token"]
    )


# Student dashboard

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        user = conn.execute(
            """
            SELECT users.user_id,
                   users.full_name,
                   users.email,
                   users.role,
                   students.student_id,
                   students.course
            FROM users
            LEFT JOIN students
                ON users.user_id = students.user_id
            WHERE users.user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

    finally:
        conn.close()

    if user is None:
        session.clear()
        return redirect(url_for("login"))

    if user["role"] != "student":
        abort(403)

    if user["student_id"] is None:
        abort(403)

    response = app.make_response(
        render_template(
            "dashboard.html",
            user=user,
            csrf_token=session["csrf_token"]
        )
    )

    response.headers["Cache-Control"] = "no-store"

    return response


# Step 5.10: Secure logout

@app.route("/logout", methods=["POST"])
def logout():

    if "user_id" not in session:
        return redirect(url_for("login"))

    submitted_token = request.form.get("csrf_token", "")
    expected_token = session.get("csrf_token", "")

    if not expected_token or not secrets.compare_digest(
        submitted_token.encode("utf-8"),
        expected_token.encode("utf-8")
    ):
        abort(400)

    user_id = session["user_id"]

    try:
        conn = get_db_connection()

        try:
            conn.execute(
                """
                INSERT INTO audit_logs
                (user_id, action)
                VALUES (?, ?)
                """,
                (user_id, "User logged out")
            )

            conn.commit()

        finally:
            conn.close()

    except sqlite3.Error:
        app.logger.exception("Logout audit failed")

    finally:
        session.clear()

    return redirect(url_for("login"))


# Start Flask application

if __name__ == "__main__":
    init_db()
    app.run()
