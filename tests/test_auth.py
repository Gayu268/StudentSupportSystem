"""Authentication tests: registration, login, lockout, logout, forced password change."""
from ssd import users_repo
from tests.helpers import PASSWORD, AppTestCase


class RegistrationTests(AppTestCase):
    def register(self, **over):
        data = {"csrf_token": self.token(self.client, "/register"), "full_name": "New Student",
                "student_id": "200001", "course": "BSc Maths", "email": "new@x.com",
                "password": PASSWORD, "confirm": PASSWORD}
        data.update(over)
        return self.client.post("/register", data=data)

    def test_register_creates_student_with_hashed_password(self):
        r = self.register()
        self.assertEqual(r.status_code, 302)
        with self.app.app_context():
            user = users_repo.get_by_email("new@x.com")
            self.assertEqual(user["role"], "student")
            self.assertNotIn(PASSWORD, user["password_hash"])

    def test_cannot_register_as_admin_by_posting_role_field(self):
        self.register(role="admin")
        with self.app.app_context():
            self.assertEqual(users_repo.get_by_email("new@x.com")["role"], "student")

    def test_weak_password_rejected(self):
        r = self.register(password="short1", confirm="short1")
        self.assertEqual(r.status_code, 200)
        self.assertIn("at least 12", r.get_data(as_text=True))

    def test_mismatched_passwords_rejected(self):
        r = self.register(confirm=PASSWORD + "x")
        self.assertIn("do not match", r.get_data(as_text=True))

    def test_duplicate_email_gives_generic_message(self):
        self.register()
        r = self.register(student_id="200002")
        self.assertIn("could not create", r.get_data(as_text=True))

    def test_register_rate_limited(self):
        self.app.config["REGISTER_RATE_LIMIT"] = (2, 60)
        codes = [self.register(email=f"u{i}@x.com", student_id=f"30000{i}").status_code for i in range(4)]
        self.assertEqual(codes[-1], 429)


class LoginTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.make_user("stu@x.com")

    def test_login_success_redirects_and_sets_session(self):
        r = self.login("stu@x.com")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get("/cases").status_code, 200)

    def test_wrong_password_and_unknown_user_look_identical(self):
        a = self.login("stu@x.com", "WrongPassword123").get_data(as_text=True)
        b = self.login("ghost@x.com", "WrongPassword123").get_data(as_text=True)
        self.assertIn("Invalid email or password", a)
        self.assertIn("Invalid email or password", b)

    def test_account_locks_after_repeated_failures(self):
        for _ in range(5):
            self.login("stu@x.com", "WrongPassword123")
        r = self.login("stu@x.com", PASSWORD)  # correct password, but locked
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.client.get("/cases").status_code, 302)  # still logged out

    def test_login_rate_limit(self):
        self.app.config["LOGIN_RATE_LIMIT"] = (3, 60)
        codes = [self.login("ghost@x.com", "x").status_code for _ in range(5)]
        self.assertEqual(codes[-1], 429)

    def test_logout_requires_post_and_clears_session(self):
        self.login("stu@x.com")
        self.assertEqual(self.client.get("/logout").status_code, 405)
        self.post("/logout")
        self.assertEqual(self.client.get("/cases").status_code, 302)

    def test_session_is_new_after_login(self):
        before = self.token(self.client)
        self.login("stu@x.com")
        with self.client.session_transaction() as s:
            self.assertNotEqual(s.get("_csrf"), before)  # session cleared on login (fixation defence)

    def test_deactivated_user_loses_access_immediately(self):
        self.login("stu@x.com")
        with self.app.app_context():
            users_repo.set_active(users_repo.get_by_email("stu@x.com")["id"], False)
        self.assertEqual(self.client.get("/cases").status_code, 302)

    def test_forced_password_change(self):
        self.make_user("temp@x.com", must_change=True)
        r = self.login("temp@x.com")
        self.assertIn("change-password", r.headers["Location"])
        self.assertIn("change-password", self.client.get("/cases").headers["Location"])
        r = self.post("/change-password", {"current": PASSWORD, "new": "BrandNewPassw0rd!", "confirm": "BrandNewPassw0rd!"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.client.get("/cases").status_code, 200)


class CsrfTests(AppTestCase):
    def test_post_without_token_rejected(self):
        self.make_user("stu@x.com")
        self.login("stu@x.com")
        self.assertEqual(self.client.post("/cases/new", data={"category": "Academic"}).status_code, 400)

    def test_post_with_wrong_token_rejected(self):
        self.make_user("stu@x.com")
        self.login("stu@x.com")
        r = self.client.post("/cases/new", data={"csrf_token": "forged", "category": "Academic"})
        self.assertEqual(r.status_code, 400)
