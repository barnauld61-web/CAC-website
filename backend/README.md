# CAC secure portal — backend starter

This repository now includes a Flask backend for the CAC management portal.

## Included
- CEO/admin sign-in, using environment-provided initial credentials.
- Password hashing (Werkzeug); passwords are never displayed to administrators.
- Admin-created worker and student accounts.
- Student approval workflow.
- Worker attendance IN/OUT with server-side timestamps and personal history.
- Basic login throttling and CSRF tokens.
- CEO overview of users, pending students and latest attendance events.

## Not yet included
- Public student self-registration, password reset, account deactivation UI, audit export, MFA, payment provider integration, or production monitoring.
- Payment records are only a placeholder; Flutterwave is not connected.
- This starter has not been security-audited or deployed. Do not use it for real employee/student records until deployment hardening and testing are completed.

## Run locally
Python 3.11+ recommended.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export CAC_ADMIN_USERNAME="choose-a-private-admin-name"
export CAC_ADMIN_PASSWORD="choose-a-unique-password-of-at-least-16-characters"
export COOKIE_SECURE=0  # local HTTP testing only; use 1 behind HTTPS in production
python app.py
```

Open http://127.0.0.1:5000/login. The first run creates the initial admin account from the environment variables. Never commit secrets to GitHub or send them in chat.

## Production deployment requirements
- Deploy this Flask app on a Python-capable host, not GitHub Pages.
- Use HTTPS and set COOKIE_SECURE=1.
- Use a persistent database volume or managed PostgreSQL; local SQLite on ephemeral hosting can lose data.
- Set SECRET_KEY, CAC_ADMIN_USERNAME and CAC_ADMIN_PASSWORD as private host environment variables.
- Add backups, monitoring, MFA, stronger rate limiting, security review and tests before production use.
