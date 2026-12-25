# CAC Portal backend starter

This adds a separate Flask backend for CAC staff/student portal functions. GitHub Pages only serves the static public website; it does not run this backend.

## Included
- CEO login and protected dashboard
- Student self-registration with CEO approval
- CEO worker account creation and activation/deactivation
- Worker sign-in/sign-out with server-side UTC timestamps and personal attendance history
- Password hashing, CSRF protection, login rate limiting and secure session-cookie settings
- PostgreSQL support through DATABASE_URL; SQLite is for local testing only

## Not yet included or deployed
- The backend is a starter and has not been deployed or independently security-audited.
- The public homepage is not yet connected to this backend.
- Flutterwave checkout, payment verification and webhooks are not implemented.
- Configure HTTPS, a persistent PostgreSQL database, backups, strong secrets, monitoring and a persistent rate-limit store before production use.
- Attendance IP/device metadata is diagnostic, not proof of identity. Times are stored in UTC.

## Local setup
1. Install Python 3.11 or newer.
2. Install dependencies with pip install -r requirements.txt.
3. Set SECRET_KEY to a long random value, CEO_USERNAME, and CEO_PASSWORD (at least 16 characters). Optionally set DATABASE_URL.
4. Initialize: flask --app app init-db
5. Create CEO account: flask --app app create-ceo
6. Run: flask --app app run

Never commit real passwords, API keys or production secrets to GitHub, and do not send them in chat.
