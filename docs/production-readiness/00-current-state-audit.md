# PesaGuard production readiness: current-state audit

Audit date: 2026-11-19
Repositories inspected:
- `Victor-Kipruto-Rop/api.pesaguard`
- `Victor-Kipruto-Rop/public.pesaguard`

## Repository and release state

### Backend
- Backend public-submission implementation is isolated on `feat/public-site-production-readiness`, tracked by draft PR #134. Latest reviewed feature-branch head at this audit: `1d5c0b641d86124019ff63733daee21303e0f785`; the current PR head also includes subsequent documentation reconciliation commits.
- PR #134 is open, draft, and unmerged. The branch is reported mergeable, but automated verification has not run successfully.
- The implementation adds `POST /contact`, `POST /sales/enquiries`, `POST /sales/demo-requests`, and `POST /support/tickets`.
- Submissions are normalized and persisted in PostgreSQL with a unique idempotency constraint. Internal and requester notification intents are queued in the existing communications outbox within the same database transaction.
- The four public POST routes and their OPTIONS preflights are exempted from bearer authentication. CORS, payload limits, correlation IDs and distributed rate limiting remain enabled.
- Migration `20261119_public_submissions` merges the two observed migration heads. The Alembic graph test is committed but has not executed successfully.
- GitHub Actions runs #879 (push) and #880 (pull_request) completed as `startup_failure` with zero jobs, empty workflow names and `path: BuildFailed`. Earlier runs #866 and #867 showed the same startup pattern. These are workflow startup failures, not test assertion failures and not evidence of passing tests.
- Test fixture cleanup and notification assertions were scoped to the records belonging to the public-submission tests to avoid deleting or counting unrelated communications rows in a shared test database.

### Public website
- Public website PR #30 was merged into `main` at `f46fc9f7328a28612a1aa5e632e1fc2bb3ef653f`.
- The merged Render Blueprint defines a Next.js web service with lint, typecheck, Vitest and build gates, `/robots.txt` health check, and `autoDeploy: false`.
- The Blueprint originally selected the feature branch `feat/production-deployment-readiness`, even though PR #30 was merged to `main`. Follow-up draft PR #31 changes the Blueprint to use `main`; it is not merged.
- No PesaGuard public website service exists in the current Render workspace inventory. The Blueprint's Starter plan is paid and has not been applied.
- Website forms call the four backend paths and expect `status: received` plus a stable reference. The reviewed frontend field names and select values align with the backend validator, including string serialization for branch count.

## Verified Render inventory

Workspace: `tea-cu8bg1lsvqrc73b8o2vg`.

### Existing PesaGuard services
- Production API `srv-danb7bbtqb8s73ba9bcg` exists, is Free plan, Oregon, deploys from `main`, and has no Render health-check path configured. Its latest inspected live deployment is from commit `caddc86006f634b74829f07904f0501e3c97ce1c`.
- Staging API `srv-dbri2luc6qcc73dvo410` exists, is Free plan, Oregon, deploys from `fix/onboarding-daraja-integration`, has auto-deploy disabled, and uses `/livez`. It is not deployed from the public-submissions feature branch.
- PesaGuard onboarding staging static site `srv-dbri563bc2fs73d5d6a0` exists, but it is not the public website service.

### Existing data services
- Staging PostgreSQL `dpg-dbn6nce7bikc73ah72kg-a` is available, PostgreSQL 18, Free plan, Oregon, and expires 2026-12-07.
- The Render query connection cannot inspect this database because its IP allowlist is empty and the hosted Render connector has no allowlistable source IP. The database was not modified to allow unrestricted access.
- The only listed Key Value instance matching a PesaGuard-related search is `pesaguard-datasource-staging-redis` (`red-dbefqmpsrm7s73c10df0`), which belongs to the datasource project. It must not be reused as PesaGuard's Redis. A second Free Key Value creation was rejected because the workspace already has one Free-tier Key Value instance.
- No dedicated PesaGuard staging Redis, production Redis, production PostgreSQL, public website service, or communications worker appears in the current workspace inventory.

### Production API log evidence
- Logs from 2026-11-18 show Redis rate-limiter connection timeouts and distributed rate-limiter requests being rejected safely.
- Logs from the earlier production audit show unresolved `redpanda:9092` DNS lookup failures.
- These are infrastructure/configuration blockers. Do not remove rate limiting, health requirements or transaction messaging to hide them.

## External configuration and approvals required

- GitHub Actions execution must be restored. Latest PR run created zero jobs; check repository Actions policy, billing/usage restrictions, and runner availability.
- Staging API must be deliberately moved to a verified staging release branch and receive the same staging PostgreSQL URL and a dedicated PesaGuard staging Redis URL.
- The staging database schema/migration state must be inspected from an authorized network path. Do not open its IP allowlist to `0.0.0.0/0` merely to use the hosted connector.
- Configure `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL`, `RESEND_API_KEY`, and `RESEND_FROM_EMAIL` as Render secrets after the operator confirms the internal mailbox and sender domain.
- Deploy the communications worker against the same staging database as the API and verify real Resend delivery to operator-controlled mailboxes.
- Production PostgreSQL, Redis, background workers and public website hosting require paid Render resources. Obtain explicit cost approval before provisioning.
- Cloudflare DNS/TLS changes require zone access and explicit change approval.
- Production migration and release require separate approval after staging verification.

## Release safety
- No production migration was run.
- No production DNS change was made.
- No paid infrastructure was provisioned.
- No production customer submission was created.
- No production deployment from PR #134 was made.
- Staging and production remain isolated.
