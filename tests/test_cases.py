"""Case CRUD, access control, encryption-at-rest and data integrity tests."""
import sqlite3

from tests.helpers import AppTestCase


class CaseWorkflowTests(AppTestCase):
    def setUp(self):
        super().setUp()
        self.make_user("alex@x.com", name="Alex Student")
        self.make_user("sam@x.com", role="staff", name="Sam Staff")
        self.make_user("root@x.com", role="admin", name="Root Admin")
        self.staff = self.new_client()
        self.admin = self.new_client()
        self.login("alex@x.com")
        self.login("sam@x.com", client=self.staff)
        self.login("root@x.com", client=self.admin)

    # ---- Create / Read ----------------------------------------------
    def test_student_creates_and_views_case(self):
        cid = self.create_case()
        page = self.client.get(f"/cases/{cid}").get_data(as_text=True)
        self.assertIn("Need an extension", page)
        self.assertIn("SR-%04d" % cid, page)

    def test_create_validation_errors(self):
        r = self.post("/cases/new", {"category": "Hacking", "subject": "x", "description": "short"})
        self.assertEqual(r.status_code, 200)
        text = r.get_data(as_text=True)
        self.assertIn("valid category", text)
        self.assertIn("at least 5", text)

    def test_sensitive_text_encrypted_at_rest(self):
        self.create_case(subject="Very private subject", description="Highly confidential wellbeing detail")
        raw = sqlite3.connect(self.app.config["CASES_DB"]).execute(
            "SELECT subject_enc, description_enc FROM cases").fetchone()
        for value in raw:
            self.assertNotIn("private", value)
            self.assertNotIn("confidential", value)

    def test_xss_is_escaped_on_output(self):
        cid = self.create_case(subject="Test <script>alert(1)</script>", description="<img src=x onerror=alert(1)> hello")
        page = self.client.get(f"/cases/{cid}").get_data(as_text=True)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertNotIn("<img src=x", page)
        self.assertIn("&lt;script&gt;", page)

    # ---- Update / Delete (student) ----------------------------------
    def test_student_can_edit_while_new_but_not_after(self):
        cid = self.create_case()
        r = self.post(f"/cases/{cid}/edit", {"category": "Financial", "subject": "Updated subject", "description": "Updated description text"})
        self.assertEqual(r.status_code, 302)
        self.assertIn("Updated subject", self.client.get(f"/cases/{cid}").get_data(as_text=True))
        self.post(f"/cases/{cid}/update", {"status": "In Progress", "priority": "Normal", "assigned": ""}, self.staff)
        r = self.post(f"/cases/{cid}/edit", {"category": "Academic", "subject": "Sneaky change", "description": "Trying to edit later"})
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("Sneaky", self.client.get(f"/cases/{cid}").get_data(as_text=True))

    def test_student_withdraw_only_when_new(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/withdraw")
        self.assertEqual(self.client.get(f"/cases/{cid}").status_code, 404)
        cid2 = self.create_case(subject="Second request")
        self.post(f"/cases/{cid2}/update", {"status": "In Progress", "priority": "Normal", "assigned": ""}, self.staff)
        self.post(f"/cases/{cid2}/withdraw")
        self.assertEqual(self.client.get(f"/cases/{cid2}").status_code, 200)

    # ---- Access control (IDOR / EoP) --------------------------------
    def test_student_cannot_see_another_students_case(self):
        cid = self.create_case()
        self.make_user("eve@x.com", name="Eve")
        eve = self.new_client()
        self.login("eve@x.com", client=eve)
        self.assertEqual(eve.get(f"/cases/{cid}").status_code, 404)
        self.assertEqual(self.post(f"/cases/{cid}/comment", {"body": "hi there"}, eve).status_code, 404)
        self.assertEqual(self.post(f"/cases/{cid}/withdraw", client=eve).status_code, 404)
        self.assertNotIn("Need an extension", eve.get("/cases").get_data(as_text=True))

    def test_student_cannot_use_staff_endpoints(self):
        cid = self.create_case()
        for path, data in ((f"/cases/{cid}/update", {"status": "Closed", "priority": "Low", "assigned": ""}),
                           (f"/cases/{cid}/archive", {}), (f"/cases/{cid}/delete", {}), (f"/cases/{cid}/restore", {})):
            self.assertEqual(self.post(path, data).status_code, 403, path)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        self.assertEqual(self.client.get("/admin/audit").status_code, 403)

    def test_staff_cannot_use_admin_endpoints(self):
        self.assertEqual(self.staff.get("/admin/users").status_code, 403)

    def test_staff_cannot_see_cases_assigned_to_others(self):
        cid = self.create_case()
        with self.app.app_context():
            from ssd import users_repo
            admin_id = users_repo.get_by_email("root@x.com")["id"]
        self.post(f"/cases/{cid}/update", {"status": "In Progress", "priority": "Normal", "assigned": str(admin_id)}, self.admin)
        self.assertEqual(self.staff.get(f"/cases/{cid}").status_code, 404)

    def test_unauthenticated_users_are_redirected(self):
        anon = self.new_client()
        for path in ("/cases", "/cases/1", "/cases/new", "/admin/users"):
            self.assertEqual(anon.get(path).status_code, 302, path)

    # ---- Staff workflow ---------------------------------------------
    def test_staff_updates_status_priority_assignment(self):
        cid = self.create_case()
        with self.app.app_context():
            from ssd import users_repo
            sam = users_repo.get_by_email("sam@x.com")["id"]
        r = self.post(f"/cases/{cid}/update", {"status": "Awaiting Student", "priority": "Urgent", "assigned": str(sam)}, self.staff)
        self.assertEqual(r.status_code, 302)
        page = self.staff.get(f"/cases/{cid}").get_data(as_text=True)
        self.assertIn("Awaiting Student", page)
        self.assertIn("Urgent", page)

    def test_invalid_status_and_assignee_rejected(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/update", {"status": "Hacked", "priority": "Normal", "assigned": "9999"}, self.staff)
        self.assertNotIn("Hacked", self.staff.get(f"/cases/{cid}").get_data(as_text=True))

    def test_internal_notes_hidden_from_student(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/comment", {"body": "SECRET staff assessment", "visibility": "internal"}, self.staff)
        self.post(f"/cases/{cid}/comment", {"body": "Visible reply to student", "visibility": "student"}, self.staff)
        student_page = self.client.get(f"/cases/{cid}").get_data(as_text=True)
        self.assertNotIn("SECRET staff assessment", student_page)
        self.assertIn("Visible reply to student", student_page)
        self.assertIn("SECRET staff assessment", self.staff.get(f"/cases/{cid}").get_data(as_text=True))

    def test_student_cannot_forge_internal_visibility(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/comment", {"body": "my reply here", "visibility": "internal"})
        self.assertIn("my reply here", self.client.get(f"/cases/{cid}").get_data(as_text=True))  # stored as student-visible

    def test_student_reply_moves_awaiting_student_back_to_in_progress(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/update", {"status": "Awaiting Student", "priority": "Normal", "assigned": ""}, self.staff)
        self.post(f"/cases/{cid}/comment", {"body": "Here is the info you asked for"})
        self.assertIn("In Progress", self.client.get(f"/cases/{cid}").get_data(as_text=True))

    def test_student_cannot_comment_on_closed_case(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/update", {"status": "Closed", "priority": "Normal", "assigned": ""}, self.staff)
        self.post(f"/cases/{cid}/comment", {"body": "late reply"})
        self.assertNotIn("late reply", self.client.get(f"/cases/{cid}").get_data(as_text=True))

    # ---- Archive / delete -------------------------------------------
    def test_archive_restore_delete_lifecycle(self):
        cid = self.create_case()
        self.post(f"/cases/{cid}/delete", client=self.admin)  # not archived yet -> refused
        self.assertEqual(self.admin.get(f"/cases/{cid}").status_code, 200)
        self.post(f"/cases/{cid}/archive", client=self.staff)
        self.assertEqual(self.client.get(f"/cases/{cid}").status_code, 404)  # hidden from student
        self.post(f"/cases/{cid}/restore", client=self.admin)
        self.assertEqual(self.client.get(f"/cases/{cid}").status_code, 200)
        self.post(f"/cases/{cid}/archive", client=self.staff)
        self.post(f"/cases/{cid}/delete", client=self.admin)
        self.assertEqual(self.admin.get(f"/cases/{cid}").status_code, 404)

    # ---- Search / injection -----------------------------------------
    def test_search_and_filters(self):
        cid = self.create_case()
        page = self.staff.get("/cases?q=Alex").get_data(as_text=True)
        self.assertIn("SR-%04d" % cid, page)
        page = self.staff.get("/cases?q=Nobody").get_data(as_text=True)
        self.assertNotIn("SR-%04d" % cid, page)
        self.assertEqual(self.staff.get("/cases?status=Bogus&category=Bogus&page=abc").status_code, 200)

    def test_sql_injection_attempts_are_harmless(self):
        self.create_case()
        for payload in ("' OR '1'='1", "'; DROP TABLE cases;--", "%", "_"):
            self.assertEqual(self.staff.get("/cases", query_string={"q": payload}).status_code, 200)
        # Use a fresh (logged-out) client: a logged-in client would just be redirected.
        self.assertEqual(self.login("alex@x.com' OR '1'='1", "x", client=self.new_client()).status_code, 200)
        self.assertEqual(self.staff.get("/cases").status_code, 200)  # tables still intact
