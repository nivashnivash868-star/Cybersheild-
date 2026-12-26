# CyberShield AI — owner and live-data upgrade

This source archive is based on the uploaded main ZIP. No repository or deployment service was changed.

## Start locally (real accounts, no sample telemetry)

1. Install Python 3.11+ and Node.js compatible with the existing Vite version.
2. In `backend/`, create/activate your virtual environment, then run `pip install -r requirements.txt`.
3. In `frontend/`, run `npm ci` and `npm run build`.
4. Copy the root `.env.example` to **backend/.env** for standalone local development. Set the following values privately:

   ```dotenv
   ENVIRONMENT=development
   DEMO_MODE=false
   OWNER_EMAIL=nivashnivash868@gmail.com
   BOOTSTRAP_ADMIN_EMAIL=nivashnivash868@gmail.com
   BOOTSTRAP_ADMIN_NAME=Nivash
   BOOTSTRAP_ADMIN_PASSWORD=<your-private-strong-12+-character-temporary-password>
   SECRET_KEY=<random-32+-character-secret>
   SQLITE_URL=sqlite:///./cybershield.db
   PUBLIC_BASE_URL=http://localhost:8000
   MFA_ENFORCED=true
   OUTBOX_WORKER_ENABLED=true
   ```

   Generate a secret with `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
   Replace placeholders without angle brackets. Do not commit or email the .env file.
   Use a fresh database for the clean demo; existing database users still need their existing passwords. The bootstrap password is only used to create the missing owner, not to overwrite an existing account. Old non-owner Super Admin sessions cannot access the platform. Back up existing data before upgrading. After initial owner creation, remove BOOTSTRAP_ADMIN_PASSWORD from the environment.

5. From `backend/`, run `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`. Open http://localhost:8000/?admin=1, set up MFA and replace the temporary password. For production, use HTTPS and PostgreSQL, keep MFA on, use secure cookies and preserve the secret key. Do not enable DEMO_MODE for live operations.

## Invite employees or analysts

Super Admin → Administration → Users. Enter a person's name, work email, role, optional department, and a unique temporary password (minimum 12 characters). On creation the server hashes the password and creates a notification outbox row; Employee roles get a linked directory entry. The worker processes configured email deliveries in a recurring loop. The table displays QUEUED, SENDING, SENT (provider accepted), FAILED or NOT_CONFIGURED. Share the temporary password privately, never in email. The recipient gets the login email, role and sign-in/install links. Privileged roles enroll in MFA before accessing their portal; the first login forces a password change.

To resend, click Resend invite. To revoke credentials, click Set password or Sign out. Delete requires typing the user's email and deletes their account, sessions and reset tokens, cancels pending invitations, and archives any linked directory entry. Historical audit and incident evidence remain. The current owner account cannot be deleted or granted to someone else through the UI/API. Security Administrators can see accounts but only the owner can create, modify or delete them. The Employees page routes account creation to Administration.

## Real invitation email configuration

Set these **server-side** values from your email provider. You need an authenticated SMTP account, verified sender, reachable server and correct public URL. No provider keys are included.

```dotenv
SMTP_HOST=<your-provider-smtp-host>
SMTP_PORT=587
SMTP_SECURITY=starttls
SMTP_USERNAME=<provider-username>
SMTP_PASSWORD=<provider-password-or-app-password>
SMTP_FROM=<verified-sender-email>
PUBLIC_BASE_URL=https://<your-real-app-domain>
OUTBOX_WORKER_ENABLED=true
```

Alternatively use SSL port 465 and SMTP_SECURITY=ssl if your provider supplies that configuration. For local testing only, use the existing Mailpit developer stack with ENVIRONMENT=development and SMTP_SECURITY=none. Mailpit does not deliver internet mail. Production invitation delivery requires the correct public HTTPS URL. With a missing transport a NOT_CONFIGURED status is shown; configure and resend. Provider acceptance is not a guarantee a message arrived or was read. No external email was sent during development/testing; SMTP was mocked in tests.

## Remaining integrations and limitations

- Monitoring pages poll the actual API every 5–10 seconds; actual events and reports exclude records marked simulated. A running backend and properly configured authorized Zetaris log sources or user-submitted analysis are needed to populate real data. The application does not magically monitor devices without collectors.
- Reports include counts, categories, sources, daily time series and real CSV export. Current detection engines and incident workflow remain intact. Synthetic test coverage does not establish production AI accuracy; validate against representative labeled telemetry.
- Phone intelligence is case-scoped, audited and owner-only. Libphonenumber gives numbering-country, calling code, number type and original carrier allocation where available, not current subscriber identity or GPS. Internal 90-day case observations are unverified, and report fingerprints are HMACs rather than plaintext phone numbers. No third-party caller identity/reputation provider or live device-location tracking is connected.
- Installation is a PWA on supported browsers; no APK is generated. Offline navigation explains that the app is offline instead of caching sensitive records. Public HTTPS is required (localhost is accepted for development).
- Rate limiting is in-process. Multi-instance production should use shared distributed limiting and a persistent background worker. A scheduled/serverless host is not an always-running worker; plan deployment accordingly. No penetration test, external SMTP delivery, production database, device collector or hosting deployment was performed.
- This is a development upgrade, not a certified security product.

## Tests

From `backend/`, install `requirements-dev.txt` and run `python -m pytest -q`. Tests use a temporary database, fictional users, mocked transports and synthetic fixture telemetry. Frontend: `npm ci && npm run build`.
