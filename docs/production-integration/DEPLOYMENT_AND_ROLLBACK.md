# Deployment and Rollback

Deployment status: NOT_STARTED/NOT_VERIFIED.

Before release:

1. Review the immutable source commit.
2. Validate environment variables and migrations.
3. Deploy the API and workers.
4. Deploy public, app, docs, and status artifacts.
5. Verify DNS, TLS, CORS, health, and live navigation.
6. Retain the previous artifact or container revision for rollback.

Do not deploy the status `dist/` while root-owned files prevent a clean build without explicit ownership remediation.
