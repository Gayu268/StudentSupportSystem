# 3. Design Document (SSDLC: Design)

## 3.1 Architecture
Layered monolith: **Presentation** (Jinja templates + CSS) -> **Application** (Flask blueprints: `auth`, `cases`, `admin`) -> **Security services** (`security.py`, `audit.py`) -> **Data access** (`*_repo.py`) -> **Storage** (3 SQLite files).

## 3.2 Data flow diagram with trust boundaries
```mermaid
flowchart LR
  subgraph TB1["Untrusted: Internet / user device"]
    S[Student browser]
    F[Staff browser]
    A[Admin browser]
  end
  subgraph TB2["Trust boundary 2: Application server"]
    V[Validation + CSRF + rate limit]
    Z[AuthN / AuthZ / sessions]
    L[Business logic: auth, cases, admin]
    C[Crypto: Fernet encrypt/decrypt]
    U[Audit writer]
  end
  subgraph TB3["Trust boundary 3: Data tier (files 0600)"]
    D1[(users.db)]
    D2[(cases.db - encrypted text)]
    D3[(audit.db - append only)]
  end
  K[[Key material: env vars / instance dir]]
  S & F & A -->|HTTPS| V --> Z --> L
  L --> C --> D2
  L --> D1
  L --> U --> D3
  K -.-> C
```
| Boundary | Crossing data | Controls |
|---|---|---|
| TB1 -> TB2 | All requests | TLS (prod), CSRF token, size limit, rate limit, allow-list validation, CSP/headers |
| TB2 internal | Identity -> permission | Role read from DB each request, object-level checks |
| TB2 -> TB3 | SQL, ciphertext | Parameterised queries, field encryption, separate DBs, least-privilege file permissions |
| Keys | Secrets | Never in git; env vars in production; MultiFernet for rotation |

## 3.3 Database design and justification
* **Why SQLite:** zero-config, ACID, file-level permissions, appropriate for the pilot scale (hundreds of concurrent users at most) and the assessment. Because all access is through `*_repo.py`, migrating to PostgreSQL is a contained change (see doc 07 for scalability).
* **Why three databases:** (1) a SQL-injection or logic flaw in case queries cannot reach password hashes; (2) the audit store has different retention/backup rules and is append-only; (3) the scenario explicitly asks for separate databases.
* **Cross-database references** are by ID only; names are joined in application code (`users_repo.get_many`).
* **Integrity:** CHECK constraints on enumerations (category/status/priority/role), foreign key with cascade for comments, UNIQUE email and student ID, triggers blocking audit UPDATE/DELETE.
* **Encrypted columns:** `subject_enc`, `description_enc`, `body_enc`. *Trade-off:* encrypted text cannot be searched by SQL, so search covers case reference, student ID and name only.

### Entities
`users(id, email, full_name, student_id, course, role, password_hash, is_active, must_change_password, failed_logins, locked_until, created_at, last_login_at)`
`cases(id, student_user_id, category, subject_enc, description_enc, status, priority, assigned_staff_id, submitted_at, updated_at, archived, archived_at)`
`comments(id, case_id, author_user_id, author_role, visibility, body_enc, created_at)`
`audit_log(id, ts, actor_id, actor_email, actor_role, action, target, detail, ip, prev_mac, mac)`
(Extra attributes beyond the scenario dataset: priority, archived state, role, lockout fields, comment visibility.)

## 3.4 Access control matrix
| Action | Student | Staff | Admin |
|---|---|---|---|
| Create case | own | - | - |
| View case | own (not archived) | unassigned + own | all |
| Edit case text | own, status New | - | - |
| Withdraw (soft delete) | own, status New | - | - |
| Change status/priority/assignee | - | in scope | all |
| Internal note | - | yes | yes |
| Archive | - | in scope | all |
| Restore / permanent delete | - | - | yes (delete only if archived) |
| User management / audit log | - | - | yes |

## 3.5 Key secure design decisions
1. **Deny by default:** every route is either public (login/register/home) or decorated with `login_required` / `roles_required`.
2. **Server is the authority:** role and active flag are loaded from the DB per request; hidden form fields cannot set owner, status or role.
3. **404 instead of 403 for other people's objects** so case IDs cannot be probed.
4. **No self-service privilege:** registration always creates `student`.
5. **Fail safely:** generic errors; undecryptable data shows "[unreadable]" and is logged rather than crashing.
6. **Auditability:** accountability for reads as well as writes.
