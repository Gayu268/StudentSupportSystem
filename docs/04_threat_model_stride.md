# 4. STRIDE Threat Model

Scope: the three trust boundaries in doc 03. "Test" refers to tests in `tests/`.

| ID | STRIDE | Threat | Asset | Mitigation (requirement) | Test |
|---|---|---|---|---|---|
| T-S1 | **S**poofing | Credential guessing / stuffing | Accounts | scrypt, policy, lockout, per-IP rate limit (SR1-2) | `test_account_locks_after_repeated_failures`, `test_login_rate_limit` |
| T-S2 | Spoofing | Account enumeration via error text/timing | User list | Generic message, dummy hash check, vague registration error | `test_wrong_password_and_unknown_user_look_identical` |
| T-S3 | Spoofing | Forged / fixated session | Sessions | Signed cookie, session cleared at login, HttpOnly/SameSite, timeouts (SR8) | `test_S_forged_session_cookie_is_rejected`, `test_session_is_new_after_login` |
| T-S4 | Spoofing | Cross-site request forgery | Any state change | CSRF token + SameSite (SR8) | `CsrfTests` |
| T-T1 | **T**ampering | SQL injection | All DBs | Parameterised queries, allow-lists (SR7) | `test_sql_injection_attempts_are_harmless` |
| T-T2 | Tampering | Stored/reflected XSS in case text | Staff browsers | Auto-escaping, CSP `script-src 'self'` (SR7) | `test_xss_is_escaped_on_output` |
| T-T3 | Tampering | Hidden-field tampering (status, owner, role) | Case integrity | Server-side field handling, DB CHECKs (SR9) | `test_T_hidden_field_tampering...`, `test_cannot_register_as_admin...` |
| T-T4 | Tampering | Editing a case after staff started work | Evidence integrity | Edit only while New (SR9) | `test_student_can_edit_while_new_but_not_after` |
| T-R1 | **R**epudiation | Staff deny viewing/changing a case | Accountability | Hash-chained append-only audit incl. case views (SR10) | `test_R_staff_case_views_are_audited` |
| T-R2 | Repudiation | Log tampering | Audit log | DB triggers + HMAC chain + admin verification | `test_chain_valid_then_detects_tampering` |
| T-I1 | **I**nformation disclosure | Database file stolen | Case text | Field-level encryption, 0600 perms, separate stores (SR6) | `test_sensitive_text_encrypted_at_rest` |
| T-I2 | Information disclosure | Student reads another student's case (IDOR) | Case data | Object-level checks, 404 (SR4) | `test_student_cannot_see_another_students_case` |
| T-I3 | Information disclosure | Internal notes leak to student | Staff notes | Query-level exclusion; student comments forced to `student` visibility (SR5) | `test_internal_notes_hidden_from_student`, `test_student_cannot_forge_internal_visibility` |
| T-I4 | Information disclosure | Verbose errors / cached pages | Internals | Generic error pages, `no-store`, debug off | `test_I_errors_do_not_leak_internals` |
| T-I5 | Information disclosure | Secrets in repo | Keys | `.gitignore`, env vars, production start refuses missing keys (SR12) | manual review |
| T-D1 | **D**enial of service | Request flooding / huge bodies | Availability | `MAX_CONTENT_LENGTH`, rate limits, pagination, input length caps (SR11) | `test_D_oversized_request_rejected` |
| T-D2 | Denial of service | Lock-out of a victim account | Availability | Time-limited lockout (15 min), not permanent | `test_account_locks...` (residual risk in doc 07) |
| T-E1 | **E**levation of privilege | Student calls staff/admin endpoints | Authorisation | `roles_required`, role from DB (SR3) | `test_student_cannot_use_staff_endpoints`, `test_E_student_cannot_perform_admin_actions` |
| T-E2 | Elevation of privilege | Admin lockout / last admin removed | Admin function | Guards on self/last admin | `test_cannot_deactivate_self_or_last_admin` |
| T-E3 | Elevation of privilege | Deactivated/demoted user keeps access | Authorisation | User re-loaded from DB each request | `test_deactivated_user_loses_access_immediately` |

Residual risks are discussed in `docs/07_evaluation_report.md`.
