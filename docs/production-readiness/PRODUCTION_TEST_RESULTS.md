# Production test results

## Executed

- Backend source compilation completed with the repository Python 3.12 virtual environment.
- 62 targeted readiness, environment, security-header, and FastAPI control-plane tests passed.
- 49 auth lifecycle and R2 environment tests passed.
- 29 R2 round-trip and onboarding document-upload tests passed.
- 43 environment, M-Pesa, OTP, audit-signing, and encryption tests passed.
- 33 Google OIDC/environment tests passed.
- Full Alembic chain reached the single head `20261201_merge_document_password_heads` on isolated SQLite.
- Docker Compose was validated locally with synthetic required variables; no real services were deployed.

## Not executed

- Nginx syntax validation because nginx is not installed in this workspace.
- Real PostgreSQL migration and restore.
- Real Redis startup.
- Worker restart and failover.
- Google OAuth callback.
- Daraja production calls.
- Resend provider acceptance or inbox delivery.
- VPS DNS, TLS, external connectivity, smoke tests, backup restore, or reboot recovery.

No external result is represented as successful. The requested VPS credentials and access were not
available in the workspace.
