# Git and GitHub workflow

Your marker looks for **real, incremental history** (>= 8 detailed commits for a Distinction; branching and frequent commits for 80+). Commits must reflect work you actually do - do not squash everything into one commit and do not fabricate dates.

## One-time setup
1. Create an empty repository on github.com (no README), e.g. `student-support-system`. Make it **private** until marking; share access/URL as your module instructions say.
2. In the project folder:
```bash
git init -b main
git config user.name  "Your Name"
git config user.email "you@example.com"
git remote add origin https://github.com/<your-username>/student-support-system.git
```
3. Check `git status` shows **no** `instance/`, `venv/`, `*.db`, `*.key` or `.env` files (they are in `.gitignore`).

## Branching strategy
* `main` - always working, tagged at milestones (`v0.1`, `v1.0`).
* `develop` - integration branch.
* `feature/<name>` - one per feature (`feature/auth`, `feature/cases`, `feature/audit`). Merge into `develop` with a pull request, then `develop` -> `main` at milestones. CI (`.github/workflows/tests.yml`) runs the tests on every push/PR.

## Suggested commit sequence (do each step yourself, reading the code as you go)
1. `docs: add requirements specification and data classification` (docs/01)
2. `docs: add project plan, risk register and design/STRIDE documents` (docs/02-04)
3. `chore: project skeleton, requirements, .gitignore, config loading`
4. `feat(db): three separate SQLite databases with constraints and audit triggers`
5. `feat(security): encryption, CSRF, validation, rate limiting, headers`
6. `feat(auth): registration, login with lockout, logout, password change`
7. `feat(cases): create/view/edit/withdraw student workflow`
8. `feat(cases): staff triage, internal notes, archive/restore/delete`
9. `feat(admin): user management and tamper-evident audit log`
10. `feat(ui): templates and stylesheet`
11. `test: unit, integration and STRIDE tests`
12. `docs: README, deployment guide, evaluation report, AI statement`
13. `ci: GitHub Actions test workflow`

Push after each: `git add <files> && git commit -m "..." && git push -u origin <branch>`.
Create the final zip with: `git archive --format=zip -o submission.zip HEAD` (this automatically excludes untracked secrets and `instance/`).
