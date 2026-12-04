# Student Support Case Management System

COM7033 Secure Software Development - Assessment 1 (Software Artefact)

A secure Flask web application that lets students submit support requests
(academic, financial, wellbeing, disability, accommodation, other) and lets
Student Support staff manage those cases, replacing the email + spreadsheet process.

## Purpose and business goal
| Role | What they can do |
|---|---|
| **Student** | Register, submit a request, edit/withdraw it while it is *New*, track status, reply to staff |
| **Staff** | See unassigned + own cases, change status/priority/assignee, write internal (staff-only) notes or student-visible replies, archive |
| **Administrator** | Everything staff can, plus manage users and roles, reset passwords, restore/permanently delete archived cases, review the tamper-evident audit log |

## Quick start
**Windows:** double-click `run.bat` (needs Python 3.10+; the window stays open so you can read errors).
**macOS/Linux:** `./run.sh`
**Manual:**
```bash
python -m venv venv && source venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python manage.py bootstrap      # creates first admin, prints a one-time password
python manage.py seed-demo      # optional demo staff/students (random passwords, printed once)
python app.py                   # http://127.0.0.1:5000
```
Run the tests: `python -m unittest discover -s tests -v` (65 tests, no extra packages needed).

## Security features (and the threat each addresses)
| Control | Where | Threat (STRIDE) |
|---|---|---|
| scrypt salted password hashing, 12+ char policy | `security.py`, `auth.py` | Spoofing |
| Account lockout (5 fails / 15 min) + per-IP rate limiting + generic login errors + timing equalisation | `auth.py`, `security.py` | Spoofing / DoS |
| New session on login, HttpOnly + SameSite cookies, 30 min idle / 8 h absolute timeout | `__init__.py`, `config.py` | Spoofing / session hijack |
| CSRF token on every state-changing request | `security.py` | Tampering / spoofing |
| Server-side allow-list validation of every input | `security.py`, views | Tampering / injection |
| Parameterised SQL only | `*_repo.py` | Tampering (SQL injection) |
| Jinja auto-escaping, no inline scripts, strict CSP | templates, `security.py` | Tampering (XSS) |
| Field-level AES (Fernet) encryption of subject, description and comments | `security.py`, `cases_repo.py` | Information disclosure |
| Three separate databases (users / cases / audit), 0600 file permissions | `db.py` | Information disclosure |
| Role-based + object-level access control; unauthorised objects return 404 | `security.py`, `cases.py` | Elevation of privilege / IDOR |
| HMAC hash-chained, append-only audit log (DB triggers + `verify-audit`) | `audit.py` | Repudiation |
| Request size limit, pagination, rate limits | `config.py` | Denial of service |
| Security headers (CSP, X-Frame-Options, nosniff, no-store, HSTS in prod) | `security.py` | Info disclosure / clickjacking |
| Secrets from environment / git-ignored instance folder; debug off | `config.py`, `app.py` | Information disclosure |

Full analysis: `docs/` (requirements, plan & risks, design & trust boundaries, STRIDE, test plan, deployment, evaluation).

## Project layout
```
app.py              entry point              manage.py     admin CLI (bootstrap, seed-demo, verify-audit)
ssd/                application package     templates/ static/   UI
  __init__.py  app factory, request hooks    tests/        65 unit tests (incl. STRIDE tests)
  config.py db.py security.py audit.py       docs/         SSDLC documents
  auth.py cases.py admin.py                  .github/      CI workflow
  users_repo.py cases_repo.py
```

## Production notes
Set `SSD_ENV=production`, `SSD_SECRET_KEY`, `SSD_ENCRYPTION_KEYS` (see `.env.example`), serve over HTTPS
behind a reverse proxy and run with gunicorn (`docs/06_deployment_guide.md`). **Back up the encryption key
separately from the databases - without it, case data cannot be decrypted.**

## Before you submit (checklist - brief section "Before You Submit")
- [ ] Create the GitHub repo and push with a genuine, incremental commit history (`docs/GIT_WORKFLOW.md`)
- [ ] Complete `docs/AI_USE_STATEMENT.md` honestly and add your AI chat evidence to your appendix
- [ ] Read and be able to explain every file - you may be asked to demonstrate it
- [ ] Zip the project WITHOUT `instance/`, `venv/` or `.env`
