# PesaGuard production readiness: current-state audit

Audit date: 2026-11-19
Repositories inspected:
- `Victor-Kipruto-Rop/api.pesaguard`
- `Victor-Kipruto-Rop/public.pesaguard`

## Verified repository state

### Backend
- Default branch is `main`; backend implementation is isolated on `feat/public-site-production-readiness` and tracked by draft PR #134. Consult the PR for the current head commit.
- The canonical ASGI app mounts the Flask dashboard app and has `/livez` and dependency-aware `/health` endpoints.
- The Flask app already has a distributed rate limiter, CORS handling, correlation IDs, SQLAlchemy primary database sessions and communications outbox infrastructure.
- The four public website submission paths were not found in the inspected backend source: `POST /contact`, `POST /sales/enquiries`, `POST /sales/demo-requests`, and `POST /support/tickets`.
- The existing communications package includes a durable notification/outbox model, notification service, Resend provider and worker processing code. Reuse these components.
- Existing migration history includes two branch heads at the point inspected: `20261113_textbee_two_way_sms` and `20261106_status_resend_events`. A new migration must merge both heads rather than silently selecting one.
- The global Flask request security hook applies payload-size checks, auth and distributed rate limiting. The feature branch now exempts only the four public POST routes and their OPTIONS preflights while retaining rate limiting and CORS.
- Existing production logs previously recorded Redis rate-limiter unavailability and Redpanda DNS failures. These must be resolved at the infrastructure/configuration layer, not hidden by removing checks.

### Public website
- Branch `feat/production-deployment-readiness` points at `375bd832bc7ac20ab4712d25d467a8a82a092326`.
- PR #30 is open and currently mergeable. It is no longer a draft.
- The website contains contact, sales enquiry, demo and support forms. The contact form expects a response containing `status: received` and a `reference`.
- The typed sales/support form sends `full_name`, `work_email`, `organization`, and its respective business/support fields. It expects the same response contract.
- The website package provides lint, typecheck, Vitest, Playwright and production build scripts.
- The existing Render Blueprint requests a paid Starter web service in Singapore. No paid resource should be created without explicit approval.

## Verified Render inventory
- Production API service `srv-danb7bbtqb8s73ba9bcg` exists, is on the Free plan, runs in Oregon, deploys from `main`, and has no configured Render health-check path.
- Staging API service `srv-dbri2luc6qcc73dvo410` exists, is on the Free plan in Oregon, deploys from `fix/onboarding-daraja-integration`, and uses `/livez`.
- Staging PostgreSQL `dpg-dbn6nce7bikc73ah72kg-a` exists, is available, PostgreSQL 18, Free plan, Oregon, and expires 2026-12-07.
- The workspace's listed Key Value resource is `pesaguard-datasource-staging-redis`, not a dedicated PesaGuard production Redis. It is Free plan in Oregon.
- No production PostgreSQL, dedicated production Redis, PesaGuard public website service, or PesaGuard communications worker appeared in the current Render resource inventory.

## External dependencies requiring owner action
- Render billing approval before provisioning paid production PostgreSQL, Redis, website hosting or a background worker.
- Resend API key and verified sender/domain configuration entered directly as Render secrets.
- Cloudflare zone access and approval before DNS/TLS changes.
- Explicit production migration and release approval.
- Internal recipient address configured as `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL`.

## Release safety
- No production database migration has been run.
- No production DNS change has been made.
- No paid infrastructure has been provisioned.
- No production customer submission has been created.
- Staging and production must remain isolated.
