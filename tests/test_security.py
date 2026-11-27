"""Unit tests for the security helpers (validation, crypto, passwords, headers)."""
import unittest

from ssd import security
from ssd.security import ValidationError
from tests.helpers import AppTestCase


class ValidationTests(unittest.TestCase):
    def test_clean_text_trims_and_limits(self):
        self.assertEqual(security.clean_text("  hello   world ", "x", 2, 20), "hello world")
        with self.assertRaises(ValidationError):
            security.clean_text("a", "x", 2, 20)
        with self.assertRaises(ValidationError):
            security.clean_text("a" * 21, "x", 2, 20)

    def test_clean_text_strips_control_characters(self):
        self.assertEqual(security.clean_text("ab\x00c\x07d", "x", 1, 20), "abcd")

    def test_clean_text_keeps_newlines_when_multiline(self):
        self.assertEqual(security.clean_text("line1\r\nline2", "x", 1, 50, multiline=True), "line1\nline2")

    def test_email_validation(self):
        self.assertEqual(security.clean_email(" A@B.com "), "a@b.com")
        for bad in ("nope", "a@b", "a b@c.com", "a..b@c.com", "<script>@x.com"):
            with self.assertRaises(ValidationError):
                security.clean_email(bad)

    def test_email_domain_restriction(self):
        with self.assertRaises(ValidationError):
            security.clean_email("a@gmail.com", allowed_domain="uni.ac.uk")
        self.assertEqual(security.clean_email("a@uni.ac.uk", allowed_domain="uni.ac.uk"), "a@uni.ac.uk")

    def test_student_id(self):
        self.assertEqual(security.clean_student_id("123456"), "123456")
        for bad in ("12345", "12345678901", "abc123", "123 456", "1' OR 1=1"):
            with self.assertRaises(ValidationError):
                security.clean_student_id(bad)

    def test_choice_allow_list(self):
        with self.assertRaises(ValidationError):
            security.clean_choice("Hacking", ("Academic",), "category")


class CryptoAndPasswordTests(AppTestCase):
    def test_encrypt_roundtrip_and_ciphertext_differs(self):
        with self.app.app_context():
            token = security.encrypt("private wellbeing note")
            self.assertNotIn("private", token)
            self.assertEqual(security.decrypt(token), "private wellbeing note")
            self.assertNotEqual(security.encrypt("same"), security.encrypt("same"))  # random IV

    def test_tampered_ciphertext_does_not_crash(self):
        with self.app.app_context():
            self.assertEqual(security.decrypt("not-a-valid-token"), "[unreadable]")

    def test_password_policy(self):
        with self.app.app_context():
            self.assertTrue(security.password_problems("short1"))
            self.assertTrue(security.password_problems("onlyletterslongenough"))
            self.assertTrue(security.password_problems("123456789012345"))
            self.assertTrue(security.password_problems("alexsmith12345", email="alexsmith@x.com"))
            self.assertEqual(security.password_problems("CorrectHorse42Battery"), [])

    def test_hash_is_salted_and_not_plaintext(self):
        a, b = security.hash_password("CorrectHorse42Battery"), security.hash_password("CorrectHorse42Battery")
        self.assertNotEqual(a, b)
        self.assertNotIn("CorrectHorse", a)


class HeaderTests(AppTestCase):
    def test_security_headers_present(self):
        r = self.client.get("/login")
        h = r.headers
        self.assertIn("default-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertEqual(h["Cache-Control"], "no-store")

    def test_session_cookie_flags(self):
        self.make_user("s@x.com")
        r = self.login("s@x.com")
        cookie = [c for c in r.headers.getlist("Set-Cookie") if "ssd_session" in c][0]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)


if __name__ == "__main__":
    unittest.main()
