# PesaGuard production readiness master tracker

Last updated: 2026-11-19

Statuses: NOT_STARTED, IN_PROGRESS, BLOCKED, IMPLEMENTED, TESTING, VERIFIED, DEPLOYED, COMPLETE.

| ID | Phase | Task | Repository/resource | Status | Evidence / next action |
|---|---|---|---|---|---|
| AUD-01 | 0 | Inspect backend and website repositories | Both | VERIFIED | Updated live-state audit in 00-current-state-audit.md and 06-live-environment-reconciliation.md |
| AUD-02 | 0 | Verify Render resource inventory | Render | VERIFIED | Production API and current staging resources inspected; no PesaGuard production DB/Redis/site/communications worker found |
| API-01 | 1 | Implement four public submission endpoints | api.pesaguard | IMPLEMENTED | Routes, form-aligned validation, persistence, idempotency and transactional outbox enqueue are committed on PR #134 |
| API-02 | 1 | Register public endpoints and exempt only these routes from auth | api.pesaguard | IMPLEMENTED | Only four POST paths and their OPTIONS preflights are exempt; global rate limiting and CORS remain active |
| API-03 | 1 | Verify persistence, idempotency and outbox transaction | api.pesaguard | BLOCKED | Tests and staging smoke script committed; latest GitHub Actions runs #879 and #880 are startup_failure with zero jobs; no successful test execution |
| CI-01 | 1 | Restore GitHub Actions execution | GitHub | BLOCKED | Latest run #853 reports path BuildFailed, empty workflow name and zero jobs. Inspect repository Actions policy, usage/billing restrictions and runner availability |
| DB-01 | 2 | Merge current Alembic heads and add submissions migration | api.pesaguard | IMPLEMENTED | Migration merges both observed heads; graph test committed but not executed |
| DB-02 | 2 | Verify and migrate staging PostgreSQL | Render | BLOCKED | Existing temporary Free DB expires 2026-12-07; connector cannot query because IP allowlist is empty; use an authorized network path and preserve least privilege |
| DB-03 | 2 | Provision production PostgreSQL and backups | Render | BLOCKED | No production PostgreSQL exists in verified inventory; paid resource requires explicit approval and a valid Render payment method |
| RED-01 | 3 | Provision dedicated PesaGuard staging and production Redis | Render | BLOCKED | Existing matching Key Value belongs to datasource project; account already has one Free Key Value instance and rejected a second Free instance. Dedicated PesaGuard Redis requires an approved paid plan and Render billing information |
| KAF-01 | 4 | Resolve production Redpanda/Kafka DNS and verify transaction events | api.pesaguard / Render | BLOCKED | Production logs show unresolved redpanda:9092; configure real broker endpoint and verify producer/consumer without bypassing messaging |
| MAIL-01 | 5 | Verify Resend domain, sender and secrets | Resend / Render | BLOCKED | Runbook defines required settings; owner must supply verified sender and operator-controlled mailboxes |
| WRK-01 | 6 | Deploy communications worker | Render | BLOCKED | No PesaGuard communications worker appears in workspace inventory; staging worker must share the API database and prove delivery |
| WEB-01 | 7 | Merge public website deployment Blueprint | public.pesaguard | VERIFIED | PR #30 merged to main; PR #31 merged at cf1efda and Render Blueprint now targets main |
| WEB-02 | 7 | Deploy public website | Render | BLOCKED | No PesaGuard public website service exists; Blueprint requires paid Starter plan, Render billing information and deployment approval |
| DNS-01 | 8 | Configure apex, www, API and TLS | Cloudflare | BLOCKED | Requires Cloudflare zone access and approved change; do not point DNS at an unprovisioned service |
| E2E-01 | 9 | Run staging website-to-DB-to-email integration | Both / staging | BLOCKED | Requires current API branch deployed to staging, verified DB migration, dedicated Redis, worker and Resend configuration |
| REL-01 | 10 | Controlled production release and smoke tests | Production | BLOCKED | Requires all critical staging checks, production dependencies, backup/restore evidence and explicit release approval |
| OPS-01 | 11 | Security, monitoring, restore and incident runbooks | Both | IN_PROGRESS | Finish service-specific alerting, backup/restore evidence and incident ownership after infra is available |

## Completion policy
A task is COMPLETE only when implementation and verification evidence exist. A commit, PR merge, Blueprint plan, or deployment request alone is not proof of completion. Production readiness remains blocked until every critical release gate is verified.


## Billing gate (2026-11-19)
A provisioning attempt for a dedicated production PostgreSQL instance (0.5 CPU / 1 GB RAM, 5 GB disk) and separate 256 MB production/staging Key Value instances was rejected by Render with HTTP 402: payment information is required. Inventory was rechecked afterward; no resources were created. Add a valid payment method at https://dashboard.render.com/billing before retrying. Indicative Render list prices at audit time: web/worker starter $7/month; PostgreSQL 0.5 CPU/1 GB $19/month plus $0.30/GB beyond the included 1 GB; Key Value 256 MB $10/month. Actual totals depend on all required services, storage and bandwidth. No billing bypass or alternative resource reuse is permitted.
