"""STRIDE-based threat tests (see docs/04_threat_model_stride.md).

Each test class maps to one STRIDE category."""
from tests.helpers import AppTestCase


class StrideTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.make_user("stu@x.com")
        self.make_user("staff@x.com", role="staff")

    # S - Spoofing
    def test_S_forged_session_cookie_is_rejected(self):
        self.client.set_cookie("ssd_session", "eyJ1c2VyX2lkIjoxfQ.forged.signature")
        self.assertEqual(self.client.get("/cases").status_code, 302)

    def test_S_role_cannot_be_supplied_by_client(self):
        self.login("stu@x.com")
        r = self.client.get("/admin/users?role=admin", headers={"X-Role": "admin"})
        self.assertEqual(r.status_code, 403)

    # T - Tampering
    def test_T_hidden_field_tampering_cannot_change_owner_or_status(self):
        self.login("stu@x.com")
        r = self.post("/cases/new", {"category": "Academic", "subject": "Hidden fields", "description": "Trying to set status",
                                     "status": "Closed", "student_user_id": "1", "assigned": "2"})
        cid = int(r.headers["Location"].split("/")[-1])
        page = self.client.get(f"/cases/{cid}").get_data(as_text=True)
        self.assertIn("New", page)

    # R - Repudiation
    def test_R_staff_case_views_are_audited(self):
        self.login("stu@x.com")
        cid = self.create_case()
        staff = self.new_client()
        self.login("staff@x.com", client=staff)
        staff.get(f"/cases/{cid}")
        import sqlite3
        rows = sqlite3.connect(self.app.config["AUDIT_DB"]).execute(
            "SELECT actor_email FROM audit_log WHERE action='case_viewed'").fetchall()
        self.assertEqual(rows, [("staff@x.com",)])

    # I - Information disclosure
    def test_I_errors_do_not_leak_internals(self):
        self.login("stu@x.com")
        body = self.client.get("/cases/99999").get_data(as_text=True)
        self.assertNotIn("Traceback", body)
        self.assertNotIn("sqlite", body.lower())

    def test_I_authenticated_pages_not_cacheable(self):
        self.login("stu@x.com")
        self.assertEqual(self.client.get("/cases").headers["Cache-Control"], "no-store")

    # D - Denial of service
    def test_D_oversized_request_rejected(self):
        self.login("stu@x.com")
        r = self.post("/cases/new", {"category": "Academic", "subject": "big", "description": "x" * 200000})
        self.assertEqual(r.status_code, 413)

    def test_D_overlong_description_rejected_by_validation(self):
        self.login("stu@x.com")
        r = self.post("/cases/new", {"category": "Academic", "subject": "long one", "description": "x" * 5000})
        self.assertIn("at most 4000", r.get_data(as_text=True))

    # E - Elevation of privilege
    def test_E_student_cannot_perform_admin_actions(self):
        self.login("stu@x.com")
        self.assertEqual(self.post("/admin/users/1/role", {"role": "admin"}).status_code, 403)
        self.assertEqual(self.post("/admin/users/new", {"full_name": "x", "email": "a@b.com", "role": "admin"}).status_code, 403)
