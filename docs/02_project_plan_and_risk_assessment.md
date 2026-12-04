# 2. Project Plan and Risk Assessment (SSDLC: Planning)

## 2.1 Milestones (adjust to your real dates before the 7 Dec 2026 deadline)
| Week | Milestone | Deliverable |
|---|---|---|
| 1 | Analyse scenario, requirements, data classification | Doc 01 |
| 1 | Plan + preliminary threat analysis; create GitHub repo | Doc 02, repo |
| 2 | Design: architecture, DFD, trust boundaries, DB schema, STRIDE | Docs 03, 04 |
| 2-3 | Implement core: config, DB, auth | `ssd/` |
| 3-4 | Implement cases, comments, admin, audit | `ssd/` |
| 4 | UI polish, validation, error handling | templates, CSS |
| 5 | Testing (unit + STRIDE), fix defects | Doc 05, tests |
| 5 | Deployment guide, evaluation, README | Docs 06, 07 |
| 6 | Final checks, AI statement, zip, submit | Moodle |

## 2.2 Resources
Python 3.12, Flask, SQLite, `cryptography`, VS Code, Git/GitHub, GitHub Actions (CI), unittest.

## 2.3 Preliminary risk register
| ID | Risk | Likelihood | Impact | Response |
|---|---|---|---|---|
| R1 | Breach of sensitive student disclosures | Medium | Very high | Encryption, RBAC, audit, separate DBs |
| R2 | Credential guessing / stuffing | High | High | Hashing, lockout, rate limit, policy |
| R3 | Insider misuse by staff | Medium | High | Need-to-know scope, view auditing |
| R4 | Loss of encryption key -> data unreadable | Low | Very high | Key backup procedure (doc 06) |
| R5 | Project overruns the deadline | Medium | High | Pass-threshold features first, weekly commits |
| R6 | Dependency vulnerabilities | Medium | Medium | Few dependencies, pinned ranges, `pip audit` |
