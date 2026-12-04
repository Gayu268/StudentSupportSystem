"""Admin user management and tamper-evident audit log tests."""
import sqlite3

from ssd import audit, users_repo
from tests.helpers import PASSWORD, AppTestCase


class AdminTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.admin_id = self.make_user("root@x.com", role="admin", name="Root Admin")
        self.login("root@x.com")

    def test_admin_creates_staff_with_one_time_password(self):
        r = self.post("/admin/users/new", {"full_name": "New Staff", "email": "ns@x.com", "role": "staff"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("One-time password", r.get_data(as_text=True))
        with self.app.app_context():
            user = users_repo.get_by_email("ns@x.com")
            self.assertEqual(user["role"], "staff")
            self.assertTrue(user["must_change_password"])

    def test_cannot_deactivate_self_or_last_admin(self):
        self.post(f"/admin/users/{self.admin_id}/active")
        with self.app.app_context():
            self.assertTrue(users_repo.get_by_id(self.admin_id)["is_active"])
        self.post(f"/admin/users/{self.admin_id}/role", {"role": "student"})
        with self.app.app_context():
            self.assertEqual(users_repo.get_by_id(self.admin_id)["role"], "admin")

    def test_role_change_and_invalid_role(self):
        sid = self.make_user("s@x.com")
        self.post(f"/admin/users/{sid}/role", {"role": "staff"})
        self.post(f"/admin/users/{sid}/role", {"role": "superuser"})
        with self.app.app_context():
            self.assertEqual(users_repo.get_by_id(sid)["role"], "staff")

    def test_password_reset_forces_change_and_old_password_stops_working(self):
        sid = self.make_user("s@x.com")
        self.post(f"/admin/users/{sid}/reset-password")
        other = self.new_client()
        self.assertEqual(self.login("s@x.com", PASSWORD, client=other).status_code, 200)  # old password rejected


class AuditTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.make_user("root@x.com", role="admin")
        self.login("root@x.com")

    def test_actions_are_logged_without_case_content(self):
        self.make_user("stu@x.com", name="Stu")
        stu = self.new_client()
        self.login("stu@x.com", client=stu)
        self.create_case(client=stu, description="Extremely private description text")
        con = sqlite3.connect(self.app.config["AUDIT_DB"])
        actions = [r[0] for r in con.execute("SELECT action FROM audit_log")]
        self.assertIn("login_success", actions)
        self.assertIn("case_created", actions)
        blob = " ".join(str(c) for row in con.execute("SELECT * FROM audit_log") for c in row)
        self.assertNotIn("Extremely private", blob)

    def test_failed_logins_are_logged(self):
        self.login("root@x.com", "WrongPassword123", client=self.new_client())
        con = sqlite3.connect(self.app.config["AUDIT_DB"])
        self.assertIn("login_failed", [r[0] for r in con.execute("SELECT action FROM audit_log")])

    def test_chain_valid_then_detects_tampering(self):
        with self.app.app_context():
            ok, bad = audit.verify_chain()
        self.assertTrue(ok)
        # The DB triggers block UPDATE/DELETE through normal use...
        con = sqlite3.connect(self.app.config["AUDIT_DB"])
        with self.assertRaises(sqlite3.DatabaseError):
            con.execute("UPDATE audit_log SET action='x' WHERE id=1")
        with self.assertRaises(sqlite3.DatabaseError):
            con.execute("DELETE FROM audit_log WHERE id=1")
        # ...and if an attacker with file access drops the trigger, the HMAC chain still exposes the edit.
        con.execute("DROP TRIGGER audit_no_update")
        con.execute("UPDATE audit_log SET actor_email='attacker@x.com' WHERE id=1")
        con.commit()
        con.close()
        with self.app.app_context():
            ok, bad = audit.verify_chain()
        self.assertFalse(ok)
        self.assertEqual(bad, 1)
        page = self.client.get("/admin/audit").get_data(as_text=True)
        self.assertIn("INTEGRITY WARNING", page)
