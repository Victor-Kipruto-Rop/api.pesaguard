# Request Management Repository Audit

**Audit date:** 2026-11-24  
**Scope:** local source, schemas, tests, and repository documentation. No staging or production service was changed or inspected with credentials.

**Current workspace status:** The embedded Next.js dashboard has been removed from the public website. Public request tracking and contact APIs remain, but the public website no longer provides a Contact Inbox or assisted-onboarding operations UI.

## Repositories inspected

| Repository | Existing architecture and relevance |
|---|---|
| `api.pesaguard` | Python 3.12 API. FastAPI hosts the API surface and mounts Flask blueprints in `pesaguard_backend_pipeline`. SQLAlchemy models and Alembic migrations use PostgreSQL; Redis backs fail-closed public rate limits; RQ workers and the transactional communications outbox deliver email. This is the owner of request persistence and lifecycle contracts. |
| `public.pesaguard` | Next.js App Router marketing site. Existing `/contact`, `/contact/sales`, `/contact/support`, `/request-demo`, and assisted-onboarding pages submit to the API. The embedded operations dashboard has been removed; no public-site Contact Inbox or assisted-onboarding operations UI is available. |
| `app.pesaguard` | React/Vite tenant dashboard. It authenticates and operates on tenant data; it is not the existing public-enquiry operations console. |
| `operations.pesaguard` | Docker/Make orchestration, deployment contracts, monitoring, and recovery procedures. Its README explicitly excludes application source code. It should not become a second request application. |
| `infra.pesaguard` | AWS/Terraform infrastructure and observability. Its architecture documents no application services deployed in ECS yet; request business logic and SQL migrations do not belong here. |
| `docs.pesaguard.co.ke` | Static documentation site with generated API contract checks. It is an appropriate publication target after the API behavior is implemented and its contract snapshot is regenerated. |
| `status.pesaguard` | Static status UI plus a separate status API/worker. It is unrelated to customer request records and should not own request status. |

`pesaguard-android`, `pesaguard-datasource`, and a repository literally named `pesaguard-infrastructure` were not present in the workspace. The infrastructure checkout present is `infra.pesaguard`. No `.env` files were opened. Several repositories already had unrelated local changes; those changes were left intact.

## Existing request functionality

### Public intake

- `POST /contact` and legacy `POST /public/contact` persist general enquiries.
- `POST /sales/enquiries` and `/sales/demo-requests` persist Sales enquiries.
- `POST /support/tickets` persists Support enquiries.
- `POST /auth/onboarding/public/assisted-requests` persists the specialized assisted-onboarding workflow.
- Intake code validates payload sizes and choices, requires idempotency keys, applies Redis-backed rate limits, and queues requester and team email through the existing communications/outbox path.

### Persistence and lifecycle

- `PublicContactEnquiry` is the current shared record for general, Sales, and Support submissions. It stores a unique public reference, type, details, status, priority, assignment, SLA timestamps, and follow-up fields.
- `PublicContactMessage` holds customer-visible conversation messages; `PublicContactInternalNote` is a separate private record; `PublicContactActivity` and `ActionAuditRecord` support operational history and audit.
- `PublicContactEmailEvent` records signed provider delivery events. The existing Resend webhook handles outbound delivery and inbound email replies.
- The generic enquiry lifecycle is `new`, `open`, `assigned`, `in_progress`, `waiting_for_customer`, `resolved`, `closed`. Support has escalation/resolution actions; Sales has stage, activity, demo scheduling, and follow-up workflows.
- The database also has `AssistedOnboardingRequest`, encrypted request details, a hashed tracking token, expiry, append-only request events, and a distinct onboarding case/conversion lifecycle.
- Alembic inspection reports one current head: `20261227_add_missing_runtime_tables`. No migration was applied.

### Operations and communication

- `/api/v1/admin/contact` exposes statistics, filtered/paginated lists, details, assignment, notes, replies, escalation, resolution, notification retry, and email-event visibility.
- The former dashboard Contact Inbox consumed those routes and supported filters, search, pagination, status updates, Sales workflows, Support escalation/resolution, replies, private notes, and delivery status. Its UI has been removed; no public-site Contact Inbox is currently available.
- The API continues to require a `platform-admin` role plus `manage:all_tenants` for generic Contact Inbox endpoints. This is a safe but coarse restriction, not the specialist Support/Security/Compliance RBAC described in the target specification.
- Existing centralized email, transactional outbox, Resend-first delivery, SMTP fallback policy, retry handling, and delivery webhooks should be reused. Provider acceptance is not final delivery.
- Existing Support SLA calculation uses configurable business hours and priority targets. Statistics are real database counts, but do not yet cover the target request analytics dimensions.

### Existing customer access and file handling

- Generic Contact, Sales, and Support requests have no authenticated/guest web tracking portal or customer-facing request-message API. Replies are handled through email.
- Assisted onboarding has a secure token-based tracking endpoint and customer additional-information endpoint; this is specific to that workflow and is not an OTP-based shared request portal.
- Existing support submissions do not accept attachments. The API has a private Cloudflare R2 adapter and evidence-document workflow for onboarding, but no discovered request-attachment malware scanning integration.
- Support `tenant_reference` is treated as customer-provided text, not an authorization scope. Generic request records are platform operations data, not tenant-owned financial records.

## Key gaps against the requested product

1. There is no single category-driven public intake and request-tracking experience spanning all requested categories.
2. Generic customer tracking requires reference plus email verification and a short-lived scoped session; it does not exist. Assisted-onboarding token tracking is not a substitute for this contract.
3. Generic request status history is not a dedicated append-only history model; internal audit coverage exists but the requested customer-visible activity timeline is not implemented.
4. Department assignment and configurable category routing are absent; generic assignment is to a platform administrator only.
5. Specialist staff RBAC for Sales, Support, Security, Fraud/Risk, and Compliance is absent. Existing global administration remains platform-admin-only.
6. There are no customer request attachment records or request-specific private download authorization; malware scanning is not configured.
7. Category/department/status analytics, request export controls, saved views, and configurable SLA policies are incomplete.
8. The proposed public `/assistance`, `/assistance/submit`, `/track-request`, and `/track-request/[reference]` routes do not exist. Existing contact and assisted-onboarding routes cover only parts of the requested experience.
9. No evidence was found for request-specific automated retention/deletion policy or customer satisfaction collection.

## Verification performed

- Ran `PYTHONPATH=. .venv312/bin/python -m pytest -q pesaguard_backend_pipeline/tests/test_public_contact.py pesaguard_backend_pipeline/tests/test_support_sla.py`: **37 passed**.
- Ran `.venv312/bin/python -m alembic heads`: one head reported; this did not apply migrations.
- Inspected current source, migration definitions, relevant README sections, dashboard routes, and operations/infrastructure ownership documentation.

No staging integration, real email delivery, production migration, upload scanning, restore, or production readiness check was performed. These remain unverified.

## Request-tracking implementation update (2026-11-24)

The implementation adds OTP-based tracking for the existing Contact, Sales, and Support records, customer-visible conversation/status history, controlled lifecycle transitions, and a public BFF flow. It reuses the central OTP, mailer/outbox, and the then-existing Contact Inbox rather than creating duplicate request/authentication/notification systems. The Contact Inbox UI has since been removed. The detailed implementation, modified files, migration, API paths, test evidence, security-review scope, and blockers are in [REQUEST_TRACKING_IMPLEMENTATION_REPORT.md](./REQUEST_TRACKING_IMPLEMENTATION_REPORT.md).

Still absent by design: request attachment upload/download until scanning and durable private storage are available; specialist departmental RBAC and routing; and generated historical status events for pre-migration requests. No staging/production checks or deployment were run.
