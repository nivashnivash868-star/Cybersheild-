# CyberShield AI on Vercel

Deploy this repository from the root, with the Vite frontend and the same-origin FastAPI function. Production intentionally fails closed if PostgreSQL or SECRET_KEY is missing.

1. Connect a dedicated PostgreSQL database (for example a free Neon database through Vercel Storage) to the CyberShield project. Use DATABASE_URL or SUPABASE_DATABASE_URL for its private connection string. Do not copy database credentials into a public repository.
2. In project Environment Variables, configure ENVIRONMENT=production, DEMO_MODE=false, SECRET_KEY (random 32+ characters), OWNER_EMAIL (the owner's email), BOOTSTRAP_ADMIN_EMAIL (same as owner), BOOTSTRAP_ADMIN_NAME, BOOTSTRAP_ADMIN_PASSWORD (unique private temporary password of 12+ characters), and PUBLIC_BASE_URL (actual deployed HTTPS origin). MFA and Secure cookies are mandatory in production. Redeploy after setting variables. Sign in, enroll MFA, and change the initial password, then remove the bootstrap password from the environment.
3. Configure an authenticated SMTP provider and public app URL for real invitations. Vercel Functions do not run the always-on outbox service. Keep OUTBOX_WORKER_ENABLED=false for the Vercel function and run the documented worker separately on persistent infrastructure, or implement a suitable authenticated scheduled job. A dashboard poll alone is not a continuous collector.
4. Configure real Zetaris sources separately; do not turn on DEMO_MODE in production. Test health and account sign-in after connecting the DB.

The application frontend opens even before database setup. The API returns a clear 503 setup message instead of silently using a temporary SQLite database or fabricated login.
