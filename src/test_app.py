"""Focused tests for teacher authentication and activity mutation permissions."""

import json
import tempfile
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from unittest.mock import patch

from fastapi import HTTPException, Request, Response

import app


def make_request(cookie: str | None = None) -> Request:
    headers = []
    if cookie:
        headers.append((b"cookie", cookie.encode("ascii")))
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": headers,
            "client": ("testclient", 50000),
            "server": ("testserver", 80),
        }
    )


class TeacherAuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.credentials_path = Path(self.temp_dir.name) / "teachers.json"
        self.credentials_patch = patch.object(app, "TEACHERS_FILE", self.credentials_path)
        self.credentials_patch.start()
        self.original_participants = app.activities["Chess Club"]["participants"].copy()

    def tearDown(self) -> None:
        app.activities["Chess Club"]["participants"] = self.original_participants
        self.credentials_patch.stop()
        self.temp_dir.cleanup()

    def test_login_sets_signed_http_only_cookie(self) -> None:
        self.credentials_path.write_text(
            json.dumps(
                {
                    "teachers": [
                        {
                            "username": "advisor",
                            "password_hash": app.hash_password("correct horse"),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        response = Response()

        result = app.login(
            app.LoginRequest(username="advisor", password="correct horse"),
            make_request(),
            response,
        )

        self.assertEqual(result["username"], "advisor")
        cookie = SimpleCookie()
        cookie.load(response.headers["set-cookie"])
        self.assertTrue(cookie[app.SESSION_COOKIE_NAME]["httponly"])
        token = cookie[app.SESSION_COOKIE_NAME].value
        self.assertEqual(
            app.get_session_username(
                make_request(f"{app.SESSION_COOKIE_NAME}={token}")
            ),
            "advisor",
        )

    def test_only_teacher_sessions_can_mutate_activity_participants(self) -> None:
        student_email = "new.student@mergington.edu"

        with self.assertRaises(HTTPException) as signup_error:
            app.signup_for_activity("Chess Club", student_email, make_request())
        self.assertEqual(signup_error.exception.status_code, 401)
        self.assertNotIn(
            student_email, app.activities["Chess Club"]["participants"]
        )

        with self.assertRaises(HTTPException) as unregister_error:
            app.unregister_from_activity(
                "Chess Club", "michael@mergington.edu", make_request()
            )
        self.assertEqual(unregister_error.exception.status_code, 401)
        self.assertIn(
            "michael@mergington.edu", app.activities["Chess Club"]["participants"]
        )

        token = app.create_session_token("advisor")
        teacher_request = make_request(
            f"{app.SESSION_COOKIE_NAME}={token}"
        )
        app.signup_for_activity("Chess Club", student_email, teacher_request)
        self.assertIn(
            student_email, app.activities["Chess Club"]["participants"]
        )
        app.unregister_from_activity("Chess Club", student_email, teacher_request)
        self.assertNotIn(
            student_email, app.activities["Chess Club"]["participants"]
        )


if __name__ == "__main__":
    unittest.main()
