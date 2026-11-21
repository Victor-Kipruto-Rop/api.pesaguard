# Production environment

Use `/opt/pesaguard/runtime/api.env`, mode `0600`, outside the repository. Generate secrets offline
and never commit them.

Required groups:

- `PESAGUARD_ENVIRONMENT=production`
- `PESAGUARD_API_URL=https://api.pesaguard.co.ke`
- `PESAGUARD_APP_URL=https://app.pesaguard.co.ke`
- `PESAGUARD_CORS_ALLOWED_ORIGINS=https://app.pesaguard.co.ke,https://www.pesaguard.co.ke,https://docs.pesaguard.co.ke,https://status.pesaguard.co.ke`
- `DATABASE_URL_DOCKER`, `REDIS_URL_DOCKER`, Redis password, PostgreSQL passwords and least-privilege database roles
- `JWT_SECRET_KEY`, `OTP_HMAC_SECRET`, `PESAGUARD_PAYLOAD_ENCRYPTION_KEY`
- Google OIDC client ID, secret, and exact HTTPS callback
- Daraja production base URL and credentials
- Resend API key, sender identities, webhook secret, and reply-to
- `PESAGUARD_DOCUMENT_STORAGE=r2`
- Cloudflare R2 account ID, access-key ID, secret-access key, private bucket name, and optional custom endpoint
- correlation, tracing, and monitoring secrets as applicable

Never set SMS provider credentials. SMS and TextBee are unsupported.
