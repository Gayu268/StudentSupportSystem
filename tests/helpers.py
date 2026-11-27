"""Shared test fixtures: a fresh app + temp databases for every test."""
import re
import shutil
import tempfile
import unittest

from ssd import create_app, users_repo
from ssd.security import hash_password

PASSWORD = "CorrectHorse42Battery"


class AppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.app = create_app({"INSTANCE_PATH": self.tmp, "TESTING": True})
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # ---- helpers -----------------------------------------------------
    def make_user(self, email, role="student", name="Test User", student_id=None, course="BSc Test",
                  must_change=False):
        if role == "student" and student_id is None:
            student_id = str(100000 + abs(hash(email)) % 800000)
        with self.app.app_context():
            return users_repo.create_user(email, name, role, hash_password(PASSWORD),
                                          student_id=student_id, course=course,
                                          must_change_password=must_change)

    def token(self, client, path="/login"):
        # follow_redirects: when already logged in /login redirects to /cases, whose
        # navigation bar contains the logout form (and therefore a CSRF token).
        html = client.get(path, follow_redirects=True).get_data(as_text=True)
        return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)

    def login(self, email, password=PASSWORD, client=None):
        client = client or self.client
        return client.post("/login", data={"csrf_token": self.token(client), "email": email,
                                           "password": password})

    def post(self, path, data=None, client=None):
        """POST with a valid CSRF token taken from the logged-in session."""
        client = client or self.client
        with client.session_transaction() as s:
            tok = s.get("_csrf")
        if not tok:
            tok = self.token(client)
        payload = {"csrf_token": tok}
        payload.update(data or {})
        return client.post(path, data=payload)

    def new_client(self):
        return self.app.test_client()

    def create_case(self, client=None, subject="Need an extension", category="Academic",
                    description="I need more time for my assignment please."):
        client = client or self.client
        r = self.post("/cases/new", {"category": category, "subject": subject,
                                     "description": description}, client)
        self.assertEqual(r.status_code, 302, r.get_data(as_text=True)[:300])
        return int(r.headers["Location"].rstrip("/").split("/")[-1])
