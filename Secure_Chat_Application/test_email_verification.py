"""
test_email_verification.py — Comprehensive tests for TMEEE Email Verification.
Verifies:
  1. Registration with verification flow creates unverified account (email_verified=0).
  2. Unverified accounts are blocked from signing in (HTTP 403, requires_verification=True).
  3. Wrong OTP attempts decrement attempts and lock out after 5 failures.
  4. Valid 6-digit OTP activates account and allows sign in (HTTP 200).
  5. Clickable verification link (/verify-email?token=...) verifies account.
  6. Resend verification rotates OTP and invalidates previous OTP.
  7. When SMTP/Resend is configured, dev_otp is NEVER returned in API JSON.
"""

import os
import re
import sys
import uuid
import unittest
from unittest.mock import patch

APP_DIR = os.path.dirname(os.path.abspath(__file__))
if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)

from app import app, create_app
from config import config
from database.db import get_db, create_email_verification


class TestEmailVerification(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        create_app()
        app.config["TESTING"] = True

    def setUp(self):
        self._env_patch = patch.multiple(
            config,
            RESEND_API_KEY="",
            SMTP_USER="",
            SMTP_PASSWORD="",
        )
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()

    def _get_csrf(self, client, path="/register"):
        r = client.get(path)
        html = r.get_data(as_text=True)
        m = re.search(r'id="csrf_token"[^>]*value="([^"]+)"', html)
        return m.group(1) if m else ""

    def test_01_otp_verification_and_login_gate(self):
        client = app.test_client()
        csrf = self._get_csrf(client, "/register")
        uid = uuid.uuid4().hex[:6]
        uname = f"ev_{uid}"
        email = f"{uname}@test.tmeee"
        pwd = "VerifyPass123!"

        # 1. Register with verify_flow
        reg_res = client.post(
            "/register",
            json={
                "username": uname,
                "email": email,
                "password": pwd,
                "confirmPassword": pwd,
                "verify_flow": True,
            },
            headers={"X-CSRFToken": csrf},
        )
        self.assertEqual(reg_res.status_code, 201)
        reg_data = reg_res.get_json()
        self.assertTrue(reg_data["ok"])
        self.assertTrue(reg_data["requires_verification"])
        otp = reg_data.get("dev_otp")
        self.assertTrue(otp and len(otp) == 6)

        # 2. Unverified login must be blocked with 403
        lcsrf = self._get_csrf(client, "/login")
        blocked = client.post(
            "/login",
            json={"email": email, "password": pwd},
            headers={"X-CSRFToken": lcsrf},
        )
        self.assertEqual(blocked.status_code, 403)
        b_data = blocked.get_json()
        self.assertFalse(b_data["ok"])
        self.assertTrue(b_data["requires_verification"])

        # 3. Wrong OTP must fail
        wrong = client.post(
            "/api/verify-email",
            json={"email": email, "otp": "000000" if otp != "000000" else "999999"},
            headers={"X-CSRFToken": lcsrf},
        )
        self.assertEqual(wrong.status_code, 400)

        # 4. Correct OTP verifies the account
        ok_res = client.post(
            "/api/verify-email",
            json={"email": email, "otp": otp},
            headers={"X-CSRFToken": lcsrf},
        )
        self.assertEqual(ok_res.status_code, 200)
        self.assertTrue(ok_res.get_json()["ok"])

        # 5. Verified user can now log in cleanly
        ok_login = client.post(
            "/login",
            json={"email": email, "password": pwd},
            headers={"X-CSRFToken": lcsrf},
        )
        self.assertEqual(ok_login.status_code, 200)
        self.assertTrue(ok_login.get_json()["ok"])

        me = client.get("/api/me").get_json()
        self.assertTrue(me["email_verified"])

    def test_02_verification_link_flow(self):
        client = app.test_client()
        csrf = self._get_csrf(client, "/register")
        uid = uuid.uuid4().hex[:6]
        uname = f"evlink_{uid}"
        email = f"{uname}@test.tmeee"
        pwd = "VerifyPass123!"

        reg_res = client.post(
            "/register",
            json={
                "username": uname,
                "email": email,
                "password": pwd,
                "confirmPassword": pwd,
                "verify_flow": True,
            },
            headers={"X-CSRFToken": csrf},
        )
        self.assertEqual(reg_res.status_code, 201)

        with app.app_context():
            db = get_db()
            u = db.execute("SELECT id, email FROM users WHERE username = ?", (uname,)).fetchone()
            verif = create_email_verification(u["id"], u["email"], ttl_seconds=600)
            token = verif["token"]

        # Click verification link
        link_res = client.get(f"/verify-email?token={token}")
        self.assertEqual(link_res.status_code, 302)
        self.assertIn("verified=1", link_res.headers.get("Location", ""))

        lcsrf = self._get_csrf(client, "/login")
        ok_login = client.post(
            "/login",
            json={"email": uname, "password": pwd},
            headers={"X-CSRFToken": lcsrf},
        )
        self.assertEqual(ok_login.status_code, 200)

    def test_03_resend_rotates_and_lockout_enforced(self):
        client = app.test_client()
        csrf = self._get_csrf(client, "/register")
        uid = uuid.uuid4().hex[:6]
        uname = f"evrs_{uid}"
        email = f"{uname}@test.tmeee"
        pwd = "VerifyPass123!"

        r1 = client.post(
            "/register",
            json={"username": uname, "email": email, "password": pwd, "confirmPassword": pwd, "verify_flow": True},
            headers={"X-CSRFToken": csrf},
        ).get_json()
        old_otp = r1["dev_otp"]

        # Exhaust 5 invalid attempts
        wrong_otp = "111111" if old_otp != "111111" else "222222"
        for _ in range(5):
            client.post("/api/verify-email", json={"email": email, "otp": wrong_otp}, headers={"X-CSRFToken": csrf})
        locked = client.post("/api/verify-email", json={"email": email, "otp": old_otp}, headers={"X-CSRFToken": csrf})
        self.assertEqual(locked.status_code, 400)
        self.assertIn("Too many incorrect attempts", locked.get_json()["error"])

        # Resend fresh code
        rs = client.post("/api/resend-verification", json={"email": email}, headers={"X-CSRFToken": csrf})
        self.assertEqual(rs.status_code, 200)
        new_otp = rs.get_json()["dev_otp"]

        # Old OTP should no longer work, new OTP works
        if old_otp != new_otp:
            fail_old = client.post("/api/verify-email", json={"email": email, "otp": old_otp}, headers={"X-CSRFToken": csrf})
            self.assertEqual(fail_old.status_code, 400)
        ok_new = client.post("/api/verify-email", json={"email": email, "otp": new_otp}, headers={"X-CSRFToken": csrf})
        self.assertEqual(ok_new.status_code, 200)

    def test_04_configured_smtp_hides_otp_from_response(self):
        client = app.test_client()
        csrf = self._get_csrf(client, "/register")
        uid = uuid.uuid4().hex[:6]
        uname = f"evsmtp_{uid}"
        email = f"{uname}@test.tmeee"
        pwd = "VerifyPass123!"

        with patch.object(config, "RESEND_API_KEY", "re_test_key"), \
             patch("app.send_verification_email", return_value={"sent": True, "provider": "resend", "error": None}) as mock_send:
            res = client.post(
                "/register",
                json={"username": uname, "email": email, "password": pwd, "confirmPassword": pwd},
                headers={"X-CSRFToken": csrf},
            )
            self.assertEqual(res.status_code, 201)
            data = res.get_json()
            self.assertTrue(data["requires_verification"])
            self.assertTrue(data["email_sent"])
            self.assertNotIn("dev_otp", data)
            mock_send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
