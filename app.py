from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from mongo_database import resources_collection
from pymongo.errors import PyMongoError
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
from encryption import encrypt_data, decrypt_data
from cryptography.fernet import InvalidToken


app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Enable secure cookies when deployed using HTTPS
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("HTTPS_ENABLED", "false").lower() == "true"
)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)
app.config["SESSION_REFRESH_EACH_REQUEST"] = False
# Validate SQLite integer identifiers
def valid_database_id(value):
    return (
        isinstance(value, int)
        and 1 <= value <= 9223372036854775807
    )
# Protect authentication against brute-force attacks
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)
# Apply security headers to all HTTP responses
@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    response.headers["Cache-Control"] = "no-store"

    return response
def decrypt_row(row, field):
    """Convert an authorised database row to a decrypted display record."""
    result = dict(row)
    result[field] = decrypt_data(result[field])
    return result


@app.errorhandler(InvalidToken)
def encrypted_data_error(error):
    app.logger.error("Encrypted record could not be decrypted")
    return "Unable to read protected information.", 500, {"Cache-Control": "no-store"}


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
@limiter.limit("5 per minute", methods=["POST"])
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
                    and user["role"] in ("student", "staff", "admin")
                ):

                    conn.execute(
                        """
                        INSERT INTO audit_logs
                        (user_id, action)
                        VALUES (?, ?)
                        """,
                        (
                            user["user_id"],
                            f"{user['role'].capitalize()} login successful"
                        )
                    )

                    conn.commit()

                    session.clear()

                    session["user_id"] = user["user_id"]

                    session["csrf_token"] = secrets.token_hex(32)

                    session.permanent = True

                    if user["role"] == "admin":
                        return redirect(
                            url_for("admin_dashboard")
                        )

                    if user["role"] == "staff":
                        return redirect(
                            url_for("staff_dashboard")
                        )

                    return redirect(
                        url_for("dashboard")
                    )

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

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "student":
            abort(403)

        if user["student_id"] is None:
            abort(403)

        # Retrieve student's own support requests

        support_requests = conn.execute(
            """
            SELECT request_id,
                   category,
                   description,
                   status,
                   submission_date,
                   last_updated
            FROM support_requests
            WHERE student_id = ?
            AND archived_at IS NULL
            ORDER BY request_id DESC
            """,
            (user["student_id"],)
        ).fetchall()

        support_requests = [
            decrypt_row(row, "description") for row in support_requests
        ]

    finally:
        conn.close()

    response = app.make_response(
        render_template(
            "dashboard.html",
            user=user,
            support_requests=support_requests,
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


# Step 6.6: Submit support requests

@app.route("/support-request", methods=["GET", "POST"])
def support_request():

    if "user_id" not in session:
        return redirect(url_for("login"))

    error = None

    allowed_categories = [
        "Academic",
        "Financial",
        "Wellbeing",
        "Disability",
        "Accommodation",
        "Other"
    ]

    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)

    conn = get_db_connection()

    try:

        student = conn.execute(
            """
            SELECT students.student_id
            FROM students
            JOIN users
            ON students.user_id = users.user_id
            WHERE users.user_id = ?
            AND users.role = 'student'
            """,
            (session["user_id"],)
        ).fetchone()

        if student is None:
            abort(403)

        if request.method == "POST":

            submitted_token = request.form.get(
                "csrf_token", ""
            )

            if not secrets.compare_digest(
                submitted_token.encode("utf-8"),
                session["csrf_token"].encode("utf-8")
            ):
                abort(400)

            category = request.form.get(
                "category", ""
            ).strip()

            description = request.form.get(
                "description", ""
            ).strip()

            if category not in allowed_categories:

                error = "Please select a valid category."

            elif not 1 <= len(description) <= 2000:

                error = (
                    "Description must contain "
                    "1 to 2000 characters."
                )

            else:

                cursor = conn.execute(
                    """
                    INSERT INTO support_requests
                    (student_id, category, description, status)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        student["student_id"],
                        category,
                        encrypt_data(description),
                        "New"
                    )
                )

                request_id = cursor.lastrowid

                conn.execute(
                    """
                    INSERT INTO audit_logs
                    (user_id, action, request_id)
                    VALUES (?, ?, ?)
                    """,
                    (
                        session["user_id"],
                        "Support request submitted",
                        request_id
                    )
                )

                conn.commit()

                session["csrf_token"] = secrets.token_hex(32)

                return redirect(url_for("dashboard"))

    except sqlite3.Error:

        conn.rollback()

        app.logger.exception(
            "Support request submission failed"
        )

        error = "Unable to submit request. Please try again."

    finally:

        conn.close()

    response = app.make_response(
        render_template(
            "support_request.html",
            error=error,
            csrf_token=session["csrf_token"]
        )
    )

    response.headers["Cache-Control"] = "no-store"

    return response

# Start Flask application

@app.route("/staff-dashboard")
def staff_dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        user = conn.execute(
            """
            SELECT user_id, full_name, email, role
            FROM users
            WHERE user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "staff":
            abort(403)

        support_requests = conn.execute(
            """
            SELECT
                sr.request_id,
                sr.student_id,
                u.full_name AS student_name,
                sr.category,
                sr.description,
                sr.status,
                sr.submission_date,
                sr.assigned_staff_id
            FROM support_requests AS sr
            JOIN students AS s
                ON sr.student_id = s.student_id
            JOIN users AS u
                ON s.user_id = u.user_id
            WHERE sr.archived_at IS NULL
                AND sr.assigned_staff_id = ?
            ORDER BY sr.submission_date DESC
            """,
            (user["user_id"],)
        ).fetchall()

        support_requests = [
            decrypt_row(row, "description") for row in support_requests
        ]

        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        

        response = app.make_response(
            render_template(
                "staff_dashboard.html",
                user=user,
                support_requests=support_requests,
                csrf_token=session["csrf_token"]
            )
        )

        response.headers["Cache-Control"] = "no-store"

        return response

    finally:
        conn.close()
# Step 8.4: Protected administrator dashboard

@app.route("/admin-dashboard")
def admin_dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        user = conn.execute(
            """
            SELECT user_id, full_name, email, role
            FROM users
            WHERE user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "admin":
            abort(403)

        support_requests = conn.execute(
            """
            SELECT
                sr.request_id,
                sr.student_id,
                u.full_name AS student_name,
                sr.category,
                sr.description,
                sr.status,
                sr.submission_date,
                sr.assigned_staff_id,
                staff.full_name AS staff_name
            FROM support_requests AS sr
            JOIN students AS s
                ON sr.student_id = s.student_id
            JOIN users AS u
                ON s.user_id = u.user_id
            LEFT JOIN users AS staff
                ON sr.assigned_staff_id = staff.user_id
            WHERE sr.archived_at IS NULL
            ORDER BY sr.request_id DESC
            """
        ).fetchall()

        support_requests = [
            decrypt_row(row, "description") for row in support_requests
        ]

        staff_members = conn.execute(
            """
            SELECT user_id, full_name
            FROM users
            WHERE role = ?
            ORDER BY full_name
            """,
            ("staff",)
        ).fetchall()

        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        response = app.make_response(
            render_template(
                "admin_dashboard.html",
                user=user,
                support_requests=support_requests,
                staff_members=staff_members,
                csrf_token=session["csrf_token"]
            )
        )

        response.headers["Cache-Control"] = "no-store"

        return response

    finally:
        conn.close()



# Step 8.6: Assign support requests to staff

@app.route("/assign-request", methods=["POST"])
def assign_request():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:

        admin = conn.execute(
            """
            SELECT user_id, role
            FROM users
            WHERE user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        if admin is None:
            session.clear()
            return redirect(url_for("login"))

        if admin["role"] != "admin":
            abort(403)

        # Validate CSRF token
        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")

        if not expected_token or not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8")
        ):
            abort(400)

        # Validate submitted IDs
        request_id = request.form.get(
            "request_id", type=int
        )

        staff_id = request.form.get(
            "staff_id", type=int
        )

        if not valid_database_id(request_id):
            abort(400)

        if not valid_database_id(staff_id):
            abort(400)

        conn.execute("BEGIN IMMEDIATE")

        # Verify staff account
        staff = conn.execute(
            """
            SELECT user_id
            FROM users
            WHERE user_id = ?
            AND role = 'staff'
            """,
            (staff_id,)
        ).fetchone()

        if staff is None:
            abort(400)

        # Verify support request
        support = conn.execute(
            """
            SELECT request_id, assigned_staff_id
            FROM support_requests
            WHERE request_id = ?
            AND archived_at IS NULL
            AND status != 'Closed'
            """,
            (request_id,)
        ).fetchone()

        if support is None:
            abort(404)

        # Update staff assignment
        conn.execute(
            """
            UPDATE support_requests
            SET assigned_staff_id = ?,
                last_updated = CURRENT_TIMESTAMP
            WHERE request_id = ?
            """,
            (staff_id, request_id)
        )

        # Record assignment in audit logs
        conn.execute(
            """
            INSERT INTO audit_logs
            (user_id, action, request_id)
            VALUES (?, ?, ?)
            """,
            (
                admin["user_id"],
                f"Request assigned to staff ID {staff_id}",
                request_id
            )
        )

        conn.commit()

        return redirect(url_for("admin_dashboard"))

    except sqlite3.Error:

        conn.rollback()

        app.logger.exception("Staff assignment failed")

        return "Unable to assign request.", 500

    finally:
        conn.close()



# Step 9.3: Secure support request details

@app.route("/staff/case/<int:request_id>")
def case_details(request_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if not valid_database_id(request_id):
        abort(400)

    conn = get_db_connection()

    try:
        conn.execute("BEGIN")

        user = conn.execute(
            """
            SELECT user_id, full_name, role
            FROM users
            WHERE user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "staff":
            abort(403)

        case = conn.execute(
            """
            SELECT
                sr.request_id,
                sr.student_id,
                u.full_name AS student_name,
                sr.category,
                sr.description,
                sr.status,
                sr.submission_date,
                sr.last_updated,
                sr.assigned_staff_id
            FROM support_requests AS sr
            JOIN students AS s
                ON sr.student_id = s.student_id
            JOIN users AS u
                ON s.user_id = u.user_id
            WHERE sr.request_id = ?
                AND sr.assigned_staff_id = ?
                AND sr.archived_at IS NULL
            """,
            (request_id, user["user_id"])
        ).fetchone()

        if case is None:
            abort(404)

        case = decrypt_row(case, "description")

        # Retrieve internal staff notes
        notes = conn.execute(
            """
            SELECT
                sn.note_id,
                sn.note,
                sn.created_at,
                u.full_name AS staff_name
            FROM staff_notes AS sn
            JOIN users AS u
                ON sn.staff_id = u.user_id
            WHERE sn.request_id = ?
            ORDER BY sn.note_id DESC
            """,
            (request_id,)
        ).fetchall()

        notes = [decrypt_row(row, "note") for row in notes]


        if "csrf_token" not in session:
            session["csrf_token"] = secrets.token_hex(32)

        response = app.make_response(
            render_template(
                "case_details.html",
                user=user,
                case=case,
                notes=notes,
                csrf_token=session["csrf_token"]
            )
        )

        response.headers["Cache-Control"] = "no-store"

        return response

    finally:
        conn.close()



# Step 9.4: Secure support request status update

@app.route("/staff/case/<int:request_id>/status", methods=["POST"])
def update_case_status(request_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if not valid_database_id(request_id):
        abort(400)

    conn = get_db_connection()

    try:

        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            """
            SELECT user_id, role
            FROM users
            WHERE user_id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "staff":
            abort(403)

        # Validate CSRF token
        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")

        if not expected_token or not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8")
        ):
            abort(400)

        # Validate submitted status
        new_status = request.form.get("status", "").strip()

        allowed_statuses = [
            "New",
            "In Progress",
            "Awaiting Student",
            "Closed"
        ]

        if new_status not in allowed_statuses:
            abort(400)

        # Verify case ownership
        case = conn.execute(
            """
            SELECT request_id, status
            FROM support_requests
            WHERE request_id = ?
                AND assigned_staff_id = ?
                AND archived_at IS NULL
            """,
            (request_id, user["user_id"])
        ).fetchone()

        if case is None:
            abort(404)

        old_status = case["status"]

        if old_status == new_status:
            return redirect(
                url_for("case_details", request_id=request_id)
            )

        # Update request status
        conn.execute(
            """
            UPDATE support_requests
            SET status = ?,
                last_updated = CURRENT_TIMESTAMP
            WHERE request_id = ?
                AND assigned_staff_id = ?
                AND archived_at IS NULL
            """,
            (new_status, request_id, user["user_id"])
        )

        # Record status change in audit logs
        conn.execute(
            """
            INSERT INTO audit_logs
            (user_id, action, request_id)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                f"Status changed from {old_status} to {new_status}",
                request_id
            )
        )

        conn.commit()

        return redirect(
            url_for("case_details", request_id=request_id)
        )

    except sqlite3.Error:

        conn.rollback()

        app.logger.exception("Status update failed")

        return "Unable to update request status.", 500

    finally:
        conn.close()



# Step 9.5: Internal staff notes

@app.route("/staff/case/<int:request_id>/note", methods=["POST"])
def add_case_note(request_id):

    if "user_id" not in session:
        return redirect(url_for("login"))

    if not valid_database_id(request_id):
        abort(400)

    conn = get_db_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        user = conn.execute(
            "SELECT user_id, role FROM users WHERE user_id = ?",
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "staff":
            abort(403)

        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")

        if not expected_token or not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8")
        ):
            abort(400)

        case = conn.execute(
            """
            SELECT request_id
            FROM support_requests
            WHERE request_id = ?
                AND assigned_staff_id = ?
                AND archived_at IS NULL
            """,
            (request_id, user["user_id"])
        ).fetchone()

        if case is None:
            abort(404)

        note = request.form.get("note", "").strip()

        if not 1 <= len(note) <= 2000:
            return "Note must contain 1 to 2000 characters.", 400

        conn.execute(
            """
            INSERT INTO staff_notes
            (request_id, staff_id, note)
            VALUES (?, ?, ?)
            """,
            (request_id, user["user_id"], encrypt_data(note))
        )

        conn.execute(
            """
            UPDATE support_requests
            SET last_updated = CURRENT_TIMESTAMP
            WHERE request_id = ?
            """,
            (request_id,)
        )

        conn.execute(
            """
            INSERT INTO audit_logs
            (user_id, action, request_id)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                "Internal staff note added",
                request_id
            )
        )

        conn.commit()

        return redirect(
            url_for("case_details", request_id=request_id)
        )

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Staff note creation failed")
        return "Unable to save staff note.", 500

    finally:
        conn.close()


# Secure administrator case archiving
@app.route("/archive-request", methods=["POST"])
def archive_request():

    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        conn.execute("BEGIN IMMEDIATE")

        # Verify administrator permissions.
        user = conn.execute(
            "SELECT user_id, role FROM users WHERE user_id = ?",
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "admin":
            abort(403)

        # Validate the CSRF security token.
        submitted_token = request.form.get("csrf_token", "")
        expected_token = session.get("csrf_token", "")

        if not expected_token or not secrets.compare_digest(
            submitted_token.encode("utf-8"),
            expected_token.encode("utf-8")
        ):
            abort(400)

        # Validate the request identifier.
        try:
            request_id = int(request.form.get("request_id", ""))
        except (ValueError, TypeError):
            abort(400)

        if not 1 <= request_id <= 9223372036854775807:
            abort(400)

        # Only closed and non-archived cases may be archived.
        case = conn.execute(
            """
            SELECT request_id, status
            FROM support_requests
            WHERE request_id = ?
            AND archived_at IS NULL
            """,
            (request_id,)
        ).fetchone()

        if case is None:
            abort(404)

        if case["status"] != "Closed":
            return "Only closed requests can be archived.", 400

        # Soft deletion preserves historical case records.
        conn.execute(
            """
            UPDATE support_requests
            SET archived_at = CURRENT_TIMESTAMP,
                last_updated = CURRENT_TIMESTAMP
            WHERE request_id = ?
            """,
            (request_id,)
        )

        # Record the administrative action.
        conn.execute(
            """
            INSERT INTO audit_logs
                (user_id, action, request_id)
            VALUES (?, ?, ?)
            """,
            (
                user["user_id"],
                "Support request archived",
                request_id
            )
        )

        conn.commit()

        return redirect(url_for("admin_dashboard"))

    except sqlite3.Error:
        conn.rollback()
        app.logger.exception("Case archiving failed")
        return "Unable to archive support request.", 500

    finally:
        conn.close()

# Display general support resources from MongoDB
@app.route("/support-resources")
def support_resources():
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db_connection()

    try:
        user = conn.execute(
            "SELECT user_id, role FROM users WHERE user_id = ?",
            (session["user_id"],)
        ).fetchone()

        if user is None:
            session.clear()
            return redirect(url_for("login"))

        if user["role"] != "student":
            abort(403)

    finally:
        conn.close()

    try:
        resources = list(
            resources_collection.find(
                {},
                {
                    "_id": 0,
                    "category": 1,
                    "title": 1,
                    "description": 1
                }
            ).sort("category", 1)
        )

    except PyMongoError:
        app.logger.warning("Support resources unavailable")
        return "Support resources temporarily unavailable.", 503

    response = app.make_response(
        render_template(
            "support_resources.html",
            resources=resources
        )
    )

    response.headers["Cache-Control"] = "no-store"

    return response
# Handle excessive login attempts
@app.errorhandler(429)
def rate_limit_exceeded(error):
    return (
        "Too many login attempts. "
        "Please wait before trying again.",
        429
    )
# Secure application error handling

@app.errorhandler(400)
def bad_request(error):
    return "Invalid request. Please check your input.", 400


@app.errorhandler(403)
def forbidden(error):
    return "Access denied. You do not have permission.", 403


@app.errorhandler(404)
def not_found(error):
    return "The requested resource was not found.", 404


@app.errorhandler(413)
def request_too_large(error):
    return "The submitted request is too large.", 413


@app.errorhandler(500)
def internal_server_error(error):
    return "An unexpected error occurred. Please try again later.", 500


if __name__ == "__main__":
    init_db()
    app.run(debug=False)
