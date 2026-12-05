
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch, MagicMock
from pymongo.errors import PyMongoError
import database
from app import app, limiter
from encryption import encrypt_data, decrypt_data
from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)


class TestApplication(unittest.TestCase):
    """Integration tests using an isolated SQLite database."""

    def setUp(self):
        # Create a temporary database for each test.
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_patch = patch.object(
            database,
            "DB_PATH",
            Path(self.temp_dir.name) / "test.db"
        )
        self.db_patch.start()
        self.addCleanup(self.db_patch.stop)

        # Enable testing and disable HTTPS cookies locally.
        self.config_patch = patch.dict(
            app.config,
            {
                "TESTING": True,
                "SESSION_COOKIE_SECURE": False
            }
        )
        self.config_patch.start()
        self.addCleanup(self.config_patch.stop)

        # Disable rate limiting for functional tests.
        self.limiter_patch = patch.object(
            limiter, "enabled", False
        )
        self.limiter_patch.start()
        self.addCleanup(self.limiter_patch.stop)

        database.init_db()
        self.client = app.test_client()

    def get_csrf_token(self):
        """Retrieve the current session CSRF token."""
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def register_student(self, **changes):
        """Register a fictional student account."""
        self.client.get("/register")

        data = {
            "full_name": "Test Student",
            "student_id": "TEST001",
            "email": "student@example.com",
            "course": "Computer Science",
            "password": "TestPassword123!",
            "confirm_password": "TestPassword123!",
            "csrf_token": self.get_csrf_token()
        }

        data.update(changes)

        return self.client.post("/register", data=data)

    def login_student(self, password="TestPassword123!"):
        """Log in using the fictional student account."""
        self.client.get("/login")

        return self.client.post(
            "/login",
            data={
                "email": "student@example.com",
                "password": password,
                "csrf_token": self.get_csrf_token()
            }
        )

    def count_users(self):
        conn = database.get_db_connection()

        try:
            return conn.execute(
                "SELECT COUNT(*) FROM users"
            ).fetchone()[0]
        finally:
            conn.close()

    def test_registration_success(self):
        response = self.register_student()

        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.count_users(), 1)

    def test_password_hashing(self):
        self.register_student()

        conn = database.get_db_connection()

        try:
            user = conn.execute(
                "SELECT password_hash FROM users"
            ).fetchone()

            self.assertIsNotNone(user)

            stored_hash = user["password_hash"]

            self.assertNotEqual(
                stored_hash, "TestPassword123!"
            )

            self.assertTrue(
                check_password_hash(
                    stored_hash, "TestPassword123!"
                )
            )
        finally:
            conn.close()

    def test_duplicate_registration(self):
        self.register_student()
        self.register_student()

        self.assertEqual(self.count_users(), 1)

    def test_weak_password_rejected(self):
        self.register_student(
            password="123",
            confirm_password="123"
        )

        self.assertEqual(self.count_users(), 0)

    def test_password_mismatch(self):
        self.register_student(
            confirm_password="DifferentPassword123!"
        )

        self.assertEqual(self.count_users(), 0)

    def test_invalid_email(self):
        self.register_student(email="invalid-email")

        self.assertEqual(self.count_users(), 0)

    def test_registration_csrf(self):
        response = self.register_student(
            csrf_token="invalid-token"
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.count_users(), 0)

    def test_login_success(self):
        self.register_student()

        response = self.login_student()

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.headers["Location"].endswith(
                "/dashboard"
            )
        )

        with self.client.session_transaction() as session:
            self.assertIn("user_id", session)

    def test_incorrect_password(self):
        self.register_student()

        response = self.login_student(
            password="IncorrectPassword123!"
        )

        self.assertEqual(response.status_code, 200)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_logout_success(self):
        self.register_student()
        self.login_student()

        response = self.client.post(
            "/logout",
            data={
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.headers["Location"].endswith("/login")
        )


    def create_test_user(self, role):
        """Create a fictional staff or administrator account."""
        conn = database.get_db_connection()

        try:
            cursor = conn.execute(
                """
                INSERT INTO users
                (full_name, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                (
                    f"Test {role}",
                    f"{role}@example.com",
                    generate_password_hash(
                        "TestPassword123!"
                    ),
                    role
                )
            )

            conn.commit()
            return cursor.lastrowid

        finally:
            conn.close()

    def login_as_role(self, role):
        """Authenticate a fictional staff or admin user."""
        self.create_test_user(role)
        self.client.get("/login")

        response = self.client.post(
            "/login",
            data={
                "email": f"{role}@example.com",
                "password": "TestPassword123!",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            response.headers["Location"].endswith(
                f"/{role}-dashboard"
            )
        )

    def test_unauthenticated_access(self):
        protected_pages = [
            "/dashboard",
            "/staff-dashboard",
            "/admin-dashboard",
            "/support-request",
            "/support-resources"
        ]

        for page in protected_pages:
            with self.subTest(page=page):
                response = self.client.get(page)

                self.assertEqual(
                    response.status_code, 302
                )

                self.assertTrue(
                    response.headers["Location"]
                    .endswith("/login")
                )

    def test_student_dashboard_access(self):
        self.register_student()
        self.login_student()

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_student_cannot_access_staff_dashboard(self):
        self.register_student()
        self.login_student()

        response = self.client.get("/staff-dashboard")
        self.assertEqual(response.status_code, 403)

    def test_student_cannot_access_admin_dashboard(self):
        self.register_student()
        self.login_student()

        response = self.client.get("/admin-dashboard")
        self.assertEqual(response.status_code, 403)

    def test_staff_dashboard_access(self):
        self.login_as_role("staff")

        response = self.client.get("/staff-dashboard")
        self.assertEqual(response.status_code, 200)

    def test_staff_cannot_access_admin_dashboard(self):
        self.login_as_role("staff")

        response = self.client.get("/admin-dashboard")
        self.assertEqual(response.status_code, 403)

    def test_staff_cannot_access_student_dashboard(self):
        self.login_as_role("staff")

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 403)

    def test_admin_dashboard_access(self):
        self.login_as_role("admin")

        response = self.client.get("/admin-dashboard")
        self.assertEqual(response.status_code, 200)

    def test_admin_cannot_access_student_dashboard(self):
        self.login_as_role("admin")

        response = self.client.get("/dashboard")
        self.assertEqual(response.status_code, 403)

    def test_admin_cannot_access_staff_dashboard(self):
        self.login_as_role("admin")

        response = self.client.get("/staff-dashboard")
        self.assertEqual(response.status_code, 403)

    def create_test_case(self, assigned_staff_id=None):
        """Create an encrypted fictional support request."""
        self.register_student()

        conn = database.get_db_connection()

        try:
            cursor = conn.execute(
                """
                INSERT INTO support_requests
                (student_id, category, description,
                 status, assigned_staff_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "TEST001",
                    "Accommodation",
                    encrypt_data("Confidential test request"),
                    "New",
                    assigned_staff_id
                )
            )

            conn.commit()
            return cursor.lastrowid

        finally:
            conn.close()

    def get_test_case(self, request_id):
        """Retrieve a case from the temporary database."""
        conn = database.get_db_connection()

        try:
            return conn.execute(
                """
                SELECT * FROM support_requests
                WHERE request_id = ?
                """,
                (request_id,)
            ).fetchone()

        finally:
            conn.close()

    def get_test_notes(self, request_id):
        """Retrieve internal notes from the test database."""
        conn = database.get_db_connection()

        try:
            return conn.execute(
                """
                SELECT * FROM staff_notes
                WHERE request_id = ?
                """,
                (request_id,)
            ).fetchall()

        finally:
            conn.close()

    def submit_test_request(self, **changes):
        self.client.get("/support-request")

        data = {
            "category": "Accommodation",
            "description": "Confidential accommodation issue",
            "csrf_token": self.get_csrf_token()
        }

        data.update(changes)

        return self.client.post(
            "/support-request", data=data
        )

    def test_support_request_submission(self):
        self.register_student()
        self.login_student()

        response = self.submit_test_request()

        self.assertEqual(response.status_code, 302)

        case = self.get_test_case(1)

        self.assertIsNotNone(case)
        self.assertEqual(case["student_id"], "TEST001")
        self.assertEqual(case["status"], "New")
        self.assertEqual(case["category"], "Accommodation")

    def test_support_request_encrypted_storage(self):
        self.register_student()
        self.login_student()
        self.submit_test_request()

        case = self.get_test_case(1)

        self.assertIsNotNone(case)

        self.assertNotEqual(
            case["description"],
            "Confidential accommodation issue"
        )

        self.assertEqual(
            decrypt_data(case["description"]),
            "Confidential accommodation issue"
        )

    def test_invalid_support_category(self):
        self.register_student()
        self.login_student()

        self.submit_test_request(
            category="InvalidCategory"
        )

        self.assertIsNone(self.get_test_case(1))

    def test_empty_support_description(self):
        self.register_student()
        self.login_student()

        self.submit_test_request(description="")

        self.assertIsNone(self.get_test_case(1))

    def test_student_case_privacy(self):
        self.create_test_case()

        self.register_student(
            student_id="TEST002",
            email="second@example.com"
        )

        self.client.get("/login")

        response = self.client.post(
            "/login",
            data={
                "email": "second@example.com",
                "password": "TestPassword123!",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 302)

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            b"Confidential test request",
            response.data
        )

    def test_assigned_staff_case_access(self):
        self.login_as_role("staff")

        with self.client.session_transaction() as session:
            staff_id = session["user_id"]

        request_id = self.create_test_case(staff_id)

        response = self.client.get(
            f"/staff/case/{request_id}"
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"Confidential test request",
            response.data
        )

    def test_unassigned_staff_case_denied(self):
        self.login_as_role("staff")

        request_id = self.create_test_case()

        response = self.client.get(
            f"/staff/case/{request_id}"
        )

        self.assertEqual(response.status_code, 404)

    def test_staff_status_update(self):
        self.login_as_role("staff")

        with self.client.session_transaction() as session:
            staff_id = session["user_id"]

        request_id = self.create_test_case(staff_id)

        response = self.client.post(
            f"/staff/case/{request_id}/status",
            data={
                "status": "In Progress",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 302)

        case = self.get_test_case(request_id)

        self.assertEqual(case["status"], "In Progress")

    def test_staff_note_encryption(self):
        self.login_as_role("staff")

        with self.client.session_transaction() as session:
            staff_id = session["user_id"]

        request_id = self.create_test_case(staff_id)

        response = self.client.post(
            f"/staff/case/{request_id}/note",
            data={
                "note": "Confidential internal note",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 302)

        notes = self.get_test_notes(request_id)

        self.assertEqual(len(notes), 1)

        self.assertNotEqual(
            notes[0]["note"],
            "Confidential internal note"
        )

        self.assertEqual(
            decrypt_data(notes[0]["note"]),
            "Confidential internal note"
        )

    def test_unauthorised_status_update(self):
        self.login_as_role("staff")

        request_id = self.create_test_case()

        response = self.client.post(
            f"/staff/case/{request_id}/status",
            data={
                "status": "Closed",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 404)

        case = self.get_test_case(request_id)

        self.assertEqual(case["status"], "New")

    def assign_test_request(self, request_id, staff_id):
        """Submit an administrator assignment request."""
        return self.client.post(
            "/assign-request",
            data={
                "request_id": request_id,
                "staff_id": staff_id,
                "csrf_token": self.get_csrf_token()
            }
        )

    def archive_test_request(self, request_id):
        """Submit an administrator archive request."""
        return self.client.post(
            "/archive-request",
            data={
                "request_id": request_id,
                "csrf_token": self.get_csrf_token()
            }
        )

    def close_test_case(self, request_id):
        """Prepare a closed case for archive testing."""
        conn = database.get_db_connection()

        try:
            conn.execute(
                """
                UPDATE support_requests
                SET status = 'Closed'
                WHERE request_id = ?
                """,
                (request_id,)
            )

            conn.commit()

        finally:
            conn.close()

    def test_admin_staff_assignment(self):
        self.login_as_role("admin")

        staff_id = self.create_test_user("staff")
        request_id = self.create_test_case()

        response = self.assign_test_request(
            request_id, staff_id
        )

        self.assertEqual(response.status_code, 302)

        case = self.get_test_case(request_id)

        self.assertEqual(
            case["assigned_staff_id"], staff_id
        )

    def test_admin_staff_reassignment(self):
        self.login_as_role("admin")

        first_staff = self.create_test_user("staff")

        conn = database.get_db_connection()

        try:
            cursor = conn.execute(
                """
                INSERT INTO users
                (full_name, email, password_hash, role)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "Second Test Staff",
                    "staff2@example.com",
                    generate_password_hash(
                        "TestPassword123!"
                    ),
                    "staff"
                )
            )

            second_staff = cursor.lastrowid
            conn.commit()

        finally:
            conn.close()

        request_id = self.create_test_case(first_staff)

        response = self.assign_test_request(
            request_id, second_staff
        )

        self.assertEqual(response.status_code, 302)

        case = self.get_test_case(request_id)

        self.assertEqual(
            case["assigned_staff_id"], second_staff
        )

    def test_invalid_staff_assignment(self):
        self.login_as_role("admin")

        request_id = self.create_test_case()

        response = self.assign_test_request(
            request_id, 999999
        )

        self.assertEqual(response.status_code, 400)

        case = self.get_test_case(request_id)

        self.assertIsNone(case["assigned_staff_id"])

    def test_invalid_case_assignment(self):
        self.login_as_role("admin")

        staff_id = self.create_test_user("staff")

        response = self.assign_test_request(
            999999, staff_id
        )

        self.assertEqual(response.status_code, 404)

    def test_student_cannot_assign_case(self):
        request_id = self.create_test_case()
        staff_id = self.create_test_user("staff")

        self.login_student()

        response = self.assign_test_request(
            request_id, staff_id
        )

        self.assertEqual(response.status_code, 403)

        case = self.get_test_case(request_id)

        self.assertIsNone(case["assigned_staff_id"])

    def test_staff_cannot_assign_case(self):
        self.login_as_role("staff")

        with self.client.session_transaction() as session:
            staff_id = session["user_id"]

        request_id = self.create_test_case()

        response = self.assign_test_request(
            request_id, staff_id
        )

        self.assertEqual(response.status_code, 403)

        case = self.get_test_case(request_id)

        self.assertIsNone(case["assigned_staff_id"])

    def test_admin_archive_closed_case(self):
        self.login_as_role("admin")

        request_id = self.create_test_case()
        self.close_test_case(request_id)

        response = self.archive_test_request(request_id)

        self.assertEqual(response.status_code, 302)

        case = self.get_test_case(request_id)

        self.assertIsNotNone(case["archived_at"])
        self.assertEqual(case["status"], "Closed")

    def test_admin_cannot_archive_open_case(self):
        self.login_as_role("admin")

        request_id = self.create_test_case()

        response = self.archive_test_request(request_id)

        self.assertEqual(response.status_code, 400)

        case = self.get_test_case(request_id)

        self.assertIsNone(case["archived_at"])

    def test_duplicate_archive_rejected(self):
        self.login_as_role("admin")

        request_id = self.create_test_case()
        self.close_test_case(request_id)

        first_response = self.archive_test_request(
            request_id
        )

        self.assertEqual(first_response.status_code, 302)

        second_response = self.archive_test_request(
            request_id
        )

        self.assertEqual(second_response.status_code, 404)

    def test_archive_audit_log(self):
        self.login_as_role("admin")

        with self.client.session_transaction() as session:
            admin_id = session["user_id"]

        request_id = self.create_test_case()
        self.close_test_case(request_id)

        response = self.archive_test_request(request_id)

        self.assertEqual(response.status_code, 302)

        conn = database.get_db_connection()

        try:
            logs = conn.execute(
                """
                SELECT * FROM audit_logs
                WHERE request_id = ?
                AND user_id = ?
                AND action = ?
                """,
                (
                    request_id,
                    admin_id,
                    "Support request archived"
                )
            ).fetchall()

            self.assertEqual(len(logs), 1)

        finally:
            conn.close()


    def test_login_csrf_protection(self):
        self.register_student()
        self.client.get("/login")

        response = self.client.post(
            "/login",
            data={
                "email": "student@example.com",
                "password": "TestPassword123!",
                "csrf_token": "invalid-token"
            }
        )

        self.assertEqual(response.status_code, 400)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

    def test_support_request_csrf(self):
        self.register_student()
        self.login_student()

        response = self.submit_test_request(
            csrf_token="invalid-token"
        )

        self.assertEqual(response.status_code, 400)
        self.assertIsNone(self.get_test_case(1))

    def test_assignment_csrf(self):
        self.login_as_role("admin")

        staff_id = self.create_test_user("staff")
        request_id = self.create_test_case()

        response = self.client.post(
            "/assign-request",
            data={
                "request_id": request_id,
                "staff_id": staff_id,
                "csrf_token": "invalid-token"
            }
        )

        self.assertEqual(response.status_code, 400)

        case = self.get_test_case(request_id)
        self.assertIsNone(case["assigned_staff_id"])

    def test_staff_note_csrf(self):
        self.login_as_role("staff")

        with self.client.session_transaction() as session:
            staff_id = session["user_id"]

        request_id = self.create_test_case(staff_id)

        response = self.client.post(
            f"/staff/case/{request_id}/note",
            data={
                "note": "Unauthorised test note",
                "csrf_token": "invalid-token"
            }
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            len(self.get_test_notes(request_id)), 0
        )

    def test_sql_injection_login(self):
        self.register_student()
        self.client.get("/login")

        response = self.client.post(
            "/login",
            data={
                "email": "' OR 1=1 --",
                "password": "IncorrectPassword123!",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 200)

        with self.client.session_transaction() as session:
            self.assertNotIn("user_id", session)

        self.assertEqual(self.count_users(), 1)

    def test_stored_xss_protection(self):
        self.register_student()
        self.login_student()

        payload = "<script>alert('XSS')</script>"

        response = self.submit_test_request(
            description=payload
        )

        self.assertEqual(response.status_code, 302)

        response = self.client.get("/dashboard")

        self.assertEqual(response.status_code, 200)

        self.assertNotIn(
            payload.encode("utf-8"),
            response.data
        )

        self.assertIn(
            b"&lt;script&gt;",
            response.data
        )

    def test_http_security_headers(self):
        response = self.client.get("/")

        self.assertEqual(
            response.headers["X-Content-Type-Options"],
            "nosniff"
        )

        self.assertEqual(
            response.headers["X-Frame-Options"],
            "DENY"
        )

        self.assertEqual(
            response.headers["Referrer-Policy"],
            "no-referrer"
        )

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store"
        )

        self.assertEqual(
            response.headers["Permissions-Policy"],
            "camera=(), microphone=(), geolocation=()"
        )

    def test_session_security_configuration(self):
        self.assertTrue(
            app.config["SESSION_COOKIE_HTTPONLY"]
        )

        self.assertEqual(
            app.config["SESSION_COOKIE_SAMESITE"],
            "Lax"
        )

        self.assertEqual(
            app.config["PERMANENT_SESSION_LIFETIME"]
            .total_seconds(),
            1800
        )

        self.assertFalse(
            app.config["SESSION_REFRESH_EACH_REQUEST"]
        )

    def test_custom_404_error(self):
        response = self.client.get(
            "/nonexistent-test-page"
        )

        self.assertEqual(response.status_code, 404)

        self.assertIn(
            b"The requested resource was not found.",
            response.data
        )

    def test_oversized_case_identifier(self):
        self.login_as_role("staff")

        invalid_id = 9223372036854775808

        response = self.client.get(
            f"/staff/case/{invalid_id}"
        )

        self.assertEqual(response.status_code, 400)

        self.assertIn(
            b"Invalid request.",
            response.data
        )


    def test_mongodb_resource_display(self):
        self.register_student()
        self.login_student()

        mock_collection = MagicMock()

        mock_collection.find.return_value.sort.return_value = [
            {
                "category": "Accommodation",
                "title": "Test Accommodation Support",
                "description": "Contact student support."
            }
        ]

        with patch(
            "app.resources_collection", mock_collection
        ):
            response = self.client.get(
                "/support-resources"
            )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"Test Accommodation Support",
            response.data
        )

        mock_collection.find.assert_called_once()

    def test_mongodb_unavailable(self):
        self.register_student()
        self.login_student()

        mock_collection = MagicMock()

        mock_collection.find.side_effect = PyMongoError(
            "Simulated database failure"
        )

        with patch(
            "app.resources_collection", mock_collection
        ):
            response = self.client.get(
                "/support-resources"
            )

        self.assertEqual(response.status_code, 503)

        self.assertIn(
            b"Support resources temporarily unavailable.",
            response.data
        )

    def test_staff_cannot_access_resources(self):
        self.login_as_role("staff")

        response = self.client.get("/support-resources")

        self.assertEqual(response.status_code, 403)

    def test_admin_cannot_access_resources(self):
        self.login_as_role("admin")

        response = self.client.get("/support-resources")

        self.assertEqual(response.status_code, 403)

    def test_login_rate_limiting(self):
        self.register_student()
        self.client.get("/login")

        limiter.reset()
        self.addCleanup(limiter.reset)

        with patch.object(limiter, "enabled", True):

            for attempt in range(5):
                response = self.client.post(
                    "/login",
                    data={
                        "email": "student@example.com",
                        "password": "WrongPassword123!",
                        "csrf_token": self.get_csrf_token()
                    }
                )

                self.assertEqual(
                    response.status_code, 200
                )

            response = self.client.post(
                "/login",
                data={
                    "email": "student@example.com",
                    "password": "WrongPassword123!",
                    "csrf_token": self.get_csrf_token()
                }
            )

            self.assertEqual(response.status_code, 429)

    def test_secure_cookie_over_https(self):
        with patch.dict(
            app.config,
            {"SESSION_COOKIE_SECURE": True}
        ):
            response = self.client.get(
                "/login",
                base_url="https://localhost"
            )

            cookie = response.headers.get(
                "Set-Cookie", ""
            )

            self.assertIn("; Secure", cookie)
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=Lax", cookie)

    def test_oversized_status_update_id(self):
        self.login_as_role("staff")

        response = self.client.post(
            "/staff/case/9223372036854775808/status",
            data={
                "status": "Closed",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 400)

    def test_oversized_staff_note_id(self):
        self.login_as_role("staff")

        response = self.client.post(
            "/staff/case/9223372036854775808/note",
            data={
                "note": "Test note",
                "csrf_token": self.get_csrf_token()
            }
        )

        self.assertEqual(response.status_code, 400)




if __name__ == "__main__":
    unittest.main()
