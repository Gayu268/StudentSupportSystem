# 6. Deployment Guide (SSDLC: Deployment)

## 6.1 Local / development
See README Quick start. Development secrets are generated into `instance/` (git-ignored, 0600).

## 6.2 Production checklist
1. Linux server, non-root service user, OS patches enabled.
2. `python -m venv venv && venv/bin/pip install -r requirements-prod.txt`
3. Generate secrets **once** and store them in a secrets manager / root-only env file:
   ```bash
   python -c "import secrets; print(secrets.token_hex(32))"                       # SSD_SECRET_KEY
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # SSD_ENCRYPTION_KEYS
   ```
4. Environment: `SSD_ENV=production SSD_SECRET_KEY=... SSD_ENCRYPTION_KEYS=...` (the app refuses to start without them; cookies become `Secure`; HSTS enabled).
5. Run `python manage.py bootstrap`, log in, and change the admin password.
6. Serve with gunicorn **behind a TLS reverse proxy** (nginx/Caddy). Example:
   `venv/bin/gunicorn --bind 127.0.0.1:8000 --workers 1 --threads 4 app:app`
   (one worker because the rate limiter is in-process; see doc 07).
7. nginx: redirect HTTP->HTTPS, `client_max_body_size 64k;`, forward `X-Forwarded-For`, and make sure the app's `request.remote_addr` reflects the real client (wrap with `werkzeug.middleware.proxy_fix.ProxyFix` if needed).
8. File permissions: `instance/` owned by the service user, mode 700; `*.db` mode 600.
9. **Backups:** nightly copy of `instance/*.db` (use `sqlite3 .backup`) AND a separate, offline copy of the encryption keys. Test a restore.
10. **Key rotation:** prepend a new key: `SSD_ENCRYPTION_KEYS=newkey,oldkey`; new writes use `newkey`, old data still decrypts. Re-encrypt old rows, then drop `oldkey`.
11. Monitoring: run `python manage.py verify-audit` from cron daily and alert on a non-zero exit code.

## 6.3 Optional containerisation
```bash
docker build -t student-support .
docker run -d -p 127.0.0.1:8000:8000 -v ssd_data:/app/instance \
  -e SSD_SECRET_KEY=... -e SSD_ENCRYPTION_KEYS=... student-support
docker exec -it <container> python manage.py bootstrap
```
The image runs as an unprivileged user and only `/app/instance` is writable.
