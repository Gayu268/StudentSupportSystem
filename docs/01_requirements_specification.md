# 1. Requirements Specification (SSDLC: Requirements Analysis)

## 1.1 Stakeholders
| Stakeholder | Interest |
|---|---|
| Students | Easy, private way to ask for help and see progress |
| Support staff | Efficient triage and case handling, confidential notes |
| Administrators | User management, oversight, accountability |
| University / DPO | UK GDPR & Data Protection Act 2018 compliance, reputation |
| Attackers (threat actors) | Curious students, malicious insiders, external attackers |

## 1.2 Business requirements (derived from the scenario)
| ID | Requirement | Role |
|---|---|---|
| BR1 | Submit a support request with category, subject, description | Student |
| BR2 | View own requests and their status; reply to staff | Student |
| BR3 | Edit or withdraw a request until staff start work | Student |
| BR4 | See and triage new cases; assign to staff; set status/priority | Staff |
| BR5 | Record staff-only internal notes and student-visible replies | Staff |
| BR6 | Archive finished cases (soft delete) | Staff/Admin |
| BR7 | Create/deactivate users, change roles, reset passwords | Admin |
| BR8 | Restore or permanently delete archived cases (retention) | Admin |
| BR9 | Audit every sensitive action; review audit log | Admin |
| BR10 | Replace email/spreadsheet with a single controlled system | All |

## 1.3 Data classification (scenario dataset)
| Attribute | Classification | Reason / control |
|---|---|---|
| Student ID, name, course | Personal (Confidential) | Identifies a person - access controlled, separate users DB |
| Support category | Confidential | "Disability"/"Wellbeing" reveals special-category inference |
| Request description, subject | **Highly sensitive** (may contain special-category data) | Encrypted at rest, own-or-assigned access only |
| Internal staff notes | **Highly sensitive** | Encrypted, never sent to students (enforced in query) |
| Case status, priority, dates, assignee | Internal | Role-based access |
| Password hash | Secret | scrypt, never displayed or logged |
| Audit log | Integrity-critical | Append-only + HMAC chain |

## 1.4 Security requirements (derived from business requirements)
| ID | Security requirement | From | CIA |
|---|---|---|---|
| SR1 | Authenticate every user; strong password policy; hashed storage | BR1-9 | C |
| SR2 | Lock out / throttle repeated failed logins | BR1-9 | C, A |
| SR3 | Role-based access control with least privilege | BR2, BR4, BR7 | C, I |
| SR4 | Object-level authorisation (students own cases only; staff scope) | BR2, BR4 | C |
| SR5 | Staff-only notes must never reach students | BR5 | C |
| SR6 | Encrypt sensitive free text and keep identity/case/audit data in separate stores | BR1, BR5 | C |
| SR7 | Validate every input server-side; parameterised queries; output escaping | BR1-9 | I |
| SR8 | CSRF protection and secure session management with timeouts | BR1-9 | I, C |
| SR9 | Integrity rules: students can edit only while New; delete is soft first | BR3, BR6 | I |
| SR10 | Tamper-evident audit log of logins, case views, changes, admin actions | BR9 | I (accountability) |
| SR11 | Limit request size / rate to protect availability | BR10 | A |
| SR12 | No secrets in source control; debug disabled; generic error pages | all | C |

## 1.5 Ethical, legal and professional requirements
* **UK GDPR / DPA 2018:** lawful basis (public task / legitimate interest), data minimisation (only needed attributes), purpose limitation, storage limitation (archive + admin delete supports retention schedules), integrity & confidentiality (encryption, access control), accountability (audit log). Disability and wellbeing data may be *special category* data (Art. 9) - hence the strongest controls.
* **Confidentiality:** a student's disclosure must not be visible to peers or unrelated staff; staff see only unassigned or own cases.
* **Transparency:** students are told their data is encrypted and access is logged; safety banner points to emergency services because the service is not 24/7.
* **Staff accountability:** every case view by staff is logged, discouraging inappropriate curiosity.
* **Secure coding practice:** OWASP ASVS/Top 10 principles, documented code, automated tests, version control.

## 1.6 Traceability: scenario -> business need -> threat -> mitigation
| Scenario issue | Business need | Threat (STRIDE ID in doc 04) | Mitigation (requirement -> code) |
|---|---|---|---|
| "relies on email and spreadsheets ... security concerns" | BR10 single controlled system | T-I1 data sprawl | Central app, encryption (SR6) -> `cases_repo.py` |
| "poor auditing" | BR9 | T-R1 deniable actions | Audit chain (SR10) -> `audit.py` |
| "inconsistent case management" | BR4, BR6 | T-T3 inconsistent edits | Status workflow & integrity rules (SR9) -> `cases.py` |
| Sensitive categories (Wellbeing, Disability) | BR1, BR5 | T-I2 exposure to peers/staff | RBAC + object auth + 404 (SR3-5) -> `cases.py` |
| Staff-only notes | BR5 | T-I3 leak to student | Query excludes `internal` for students (SR5) -> `cases_repo.list_comments` |
| Admin oversight | BR7 | T-E1 privilege escalation | Admin-only routes, role from DB, last-admin guard (SR3) -> `admin.py` |
