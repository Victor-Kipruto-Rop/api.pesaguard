# Security controls

Tenant-owned state is queried with tenant context. Platform review routes require `manage:all_tenants`. Customer messages use verified owner/contact accounts and approved user-facing content. Never send raw provider errors, credentials, evidence files, permanent storage URLs, internal notes, OTPs, or bearer refresh tokens in email/logs. Assisted request tracking tokens remain encrypted and fragment-scoped. Dynamic status responses must be private/no-store.

Review [repository guardrails](../../../../AGENTS.md) and validate provider secrets/cookies/CORS in production configuration.
