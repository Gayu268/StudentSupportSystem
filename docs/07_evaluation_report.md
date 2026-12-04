# 7. Evaluation Report (SSDLC: Evaluation and Maintenance)

## 7.1 Effectiveness of the controls
| Risk | Control | Effectiveness | Evidence |
|---|---|---|---|
| Unauthorised reading of cases | RBAC, object checks, 404 | High within the application | tests T-I2, T-E1 |
| Data theft from disk | Field encryption + file permissions | High for text fields; metadata (category, dates, names) is *not* encrypted | T-I1 test |
| Account takeover by guessing | scrypt, policy, lockout, rate limit | Medium-high; no MFA | T-S1 tests |
| Web attacks (XSS/CSRF/SQLi) | escaping + CSP, CSRF tokens, parameterised SQL | High | T-T1, T-T2, T-S4 tests |
| Insider denial of actions | Audit chain incl. views | High detectability (not prevention) | T-R1, T-R2 |

## 7.2 Residual risks
1. **No multi-factor authentication.** A phished password still grants access. *Improvement:* TOTP (e.g. `pyotp`) or university SSO (OIDC/SAML).
2. **Key management is basic.** Keys live in environment/instance files; compromise of the server exposes both data and keys. *Improvement:* KMS/HSM (AWS KMS, Azure Key Vault), envelope encryption per record.
3. **Privileged insider/admin** can still read all cases (logged, not prevented). *Improvement:* break-glass approval, category-based staff teams.
4. **Account-lockout DoS:** an attacker can lock a known victim for 15 minutes. Chosen trade-off: availability for a short time vs. protection of credentials. CAPTCHA or per-IP + per-account throttling could reduce it.
5. **Rate limiter is in-memory** (per process) - resets on restart and does not span workers. *Improvement:* Redis-backed limiter (Flask-Limiter).
6. **No email verification / SSO:** anyone can register as a "student" with any ID. Mitigated by optional `SSD_ALLOWED_EMAIL_DOMAIN`; staff should verify identity out-of-band. *Improvement:* SSO.
7. **Metadata is not encrypted** (names, student IDs, categories). Needed for search and filtering.
8. **Student ID and name are held in plain text** in `users.db`; protected by separation, permissions and access control only.
9. **Third-party dependencies** (Flask, cryptography) require patching; add Dependabot / `pip audit` to CI.

## 7.3 Trade-offs: usability vs performance vs security
| Decision | Security gain | Cost |
|---|---|---|
| 30 min idle timeout | Limits unattended-session risk | Users re-login |
| Generic login/registration errors | Prevents enumeration | Less helpful messages |
| Encrypted text, no full-text search | Confidentiality | Staff cannot keyword-search descriptions |
| scrypt | Slows offline cracking | ~50-100 ms CPU per login |
| Staff see only unassigned + own cases | Need-to-know | Cover/hand-over needs an admin or reassignment |
| Students cannot edit after work starts | Integrity of the record | Must add a comment instead |

## 7.4 Scalability
SQLite handles a pilot (hundreds of users). For a whole university: PostgreSQL with row-level security, connection pooling, Redis for sessions/rate limits, several app instances behind a load balancer, centralised log shipping for the audit trail. The repository modules isolate SQL so this migration is contained.

## 7.5 Ethical reflection
The system holds some of the most sensitive information a student can disclose. Design choices favour confidentiality and accountability over convenience: least privilege, logged access, honest user-facing notice that the service is not 24/7, and data retention controls. A real deployment needs a Data Protection Impact Assessment, a retention schedule, staff training, and a process for subject-access and erasure requests (the admin delete function supports erasure; a student data-export feature is future work).

## 7.6 Maintenance plan
Monthly dependency updates, quarterly access reviews, daily `verify-audit`, yearly key rotation, periodic penetration test.
