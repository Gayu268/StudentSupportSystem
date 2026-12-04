"""Command line management tool.

  python manage.py bootstrap          create the first admin (if none exists)
  python manage.py create-admin       create another admin (prompts for password)
  python manage.py seed-demo          add demo staff/students/cases (random passwords)
  python manage.py verify-audit       check the audit log chain
"""
import argparse
import getpass
import secrets
import sys

from ssd import audit, cases_repo, create_app, users_repo
from ssd.security import hash_password, password_problems


def _temp_password():
    return secrets.token_urlsafe(12) + str(secrets.randbelow(10))


def bootstrap(app):
    with app.app_context():
        if users_repo.count_all():
            print("Users already exist - nothing to do.")
            return
        password = _temp_password()
        users_repo.create_user("admin@studentsupport.local", "System Administrator", "admin",
                               hash_password(password), must_change_password=True)
        print("\n=== FIRST ADMIN CREATED (shown once) ===")
        print("Email:    admin@studentsupport.local")
        print(f"Password: {password}")
        print("You must change this password at first login.\n")


def create_admin(app):
    email = input("Admin email: ").strip().lower()
    name = input("Full name: ").strip()
    password = getpass.getpass("Password: ")
    with app.app_context():
        problems = password_problems(password, email, name)
        if problems or users_repo.get_by_email(email):
            print("Not created:", " ".join(problems) or "email already exists")
            sys.exit(1)
        users_repo.create_user(email, name, "admin", hash_password(password))
        print("Admin created.")


def seed_demo(app):
    with app.app_context():
        people = [("staff1@demo.local", "Sam Staff", "staff", None, None),
                  ("student1@demo.local", "Alex Student", "student", "100001", "BSc Computer Science"),
                  ("student2@demo.local", "Jo Learner", "student", "100002", "BA Education")]
        print("\n=== DEMO ACCOUNTS (random passwords, shown once) ===")
        ids = {}
        for email, name, role, sid, course in people:
            if users_repo.get_by_email(email):
                print(f"{email} already exists - skipped")
                continue
            password = _temp_password()
            ids[email] = users_repo.create_user(email, name, role, hash_password(password), sid, course)
            print(f"{role:8} {email:22} {password}")
        if "student1@demo.local" in ids:
            cases_repo.create_case(ids["student1@demo.local"], "Academic", "Extension request",
                                   "I would like to discuss an extension for my assignment.")
            cases_repo.create_case(ids["student1@demo.local"], "Wellbeing", "Feeling overwhelmed",
                                   "I am finding it hard to keep up and would like to talk to someone.")
        print()


def verify(app):
    with app.app_context():
        ok, bad = audit.verify_chain()
        print("Audit chain OK" if ok else f"AUDIT CHAIN BROKEN at row {bad}")
        sys.exit(0 if ok else 2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", choices=["bootstrap", "create-admin", "seed-demo", "verify-audit"])
    args = parser.parse_args()
    application = create_app()
    {"bootstrap": bootstrap, "create-admin": create_admin, "seed-demo": seed_demo,
     "verify-audit": verify}[args.command](application)
