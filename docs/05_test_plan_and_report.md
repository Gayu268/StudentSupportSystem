# 5. Test Plan and Report (SSDLC: Testing)

## 5.1 Approach
Automated tests use Python's built-in `unittest` and Flask's test client (an in-process "end-to-end" style test of routes, sessions, CSRF, database and templates). Every test gets a fresh temporary instance directory (new databases and keys), so tests are independent.

Run: `python -m unittest discover -s tests -v`

| Test file | Level | Covers |
|---|---|---|
| `test_security.py` | Unit | validators, encryption round-trip, password policy/hashing, security headers, cookie flags |
| `test_auth.py` | Integration | registration rules, login, lockout, rate limit, logout, session fixation, forced password change, CSRF |
| `test_cases.py` | Integration / CRUD | create, read, update, withdraw, archive, restore, delete; RBAC; IDOR; encryption at rest; XSS; SQL injection; search/filter |
| `test_admin_audit.py` | Integration | user management, last-admin guard, password reset, audit content, chain tamper detection |
| `test_stride.py` | Threat tests | one or more tests per STRIDE category |

## 5.2 Results (last run)
```
Ran 65 tests in ~18s
OK
```
| Area | Tests | Result |
|---|---|---|
| Input validation & helpers | 7 | Pass |
| Crypto, passwords, headers | 6 | Pass |
| Authentication & CSRF | 16 | Pass |
| Case CRUD, access control | 20 | Pass |
| Admin & audit | 7 | Pass |
| STRIDE threat tests | 9 | Pass |

(Re-run before submission and paste your own console output / screenshot here as evidence.)

## 5.3 Manual test checklist (do these in a browser and screenshot)
1. Register a student -> log in -> submit a request -> see it listed.
2. Log in as staff -> open the case -> post an internal note and a student-visible reply -> confirm the student does not see the internal note.
3. Change status to *Awaiting Student* -> student replies -> status becomes *In Progress*.
4. Student opens another student's case URL -> 404.
5. Admin -> Users -> create staff user -> log in with the one-time password -> forced password change.
6. Admin -> Audit log -> "Integrity check passed".
7. Enter `<script>alert(1)</script>` as a subject -> displayed as text, no popup.
8. Fail login 5 times -> account locked (message is generic).

## 5.4 Known gaps / future testing
Browser-based E2E tests (Playwright), load testing, dependency scanning (`pip audit`), static analysis (`bandit`), and coverage measurement (`coverage run -m unittest`).
