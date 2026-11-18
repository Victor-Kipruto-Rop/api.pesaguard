# PesaGuard production readiness master tracker

Last updated: 2026-11-19

Statuses: NOT_STARTED, IN_PROGRESS, BLOCKED, IMPLEMENTED, TESTING, VERIFIED, DEPLOYED, COMPLETE.

| ID | Phase | Task | Repository/resource | Status | Evidence / next action |
|---|---|---|---|---|---|
| AUD-01 | 0 | Inspect backend and website repositories | Both | VERIFIED | Current-state audit recorded in 00-current-state-audit.md |
| AUD-02 | 0 | Verify Render resource inventory | Render | VERIFIED | Production API and staging resources inspected; no dedicated production DB/Redis/site/worker found |
| API-01 | 1 | Implement four public submission endpoints | api.pesaguard | IMPLEMENTED | Routes, persistence, idempotency and outbox enqueue implemented; see PR #134 and 01-public-submission-endpoints.md |
| API-02 | 1 | Register public endpoints and exempt only these routes from auth | api.pesaguard | IMPLEMENTED | Dashboard registers blueprint and exempts only four exact POST paths; global rate limiting remains active |
| API-03 | 1 | Verify persistence, idempotency and outbox transaction | api.pesaguard | BLOCKED | Tests added; GitHub Actions runs ended startup_failure with zero jobs. Rerun CI and staging tests before merge |
| DB-01 | 2 | Merge current Alembic heads and add submissions migration | api.pesaguard | IMPLEMENTED | Migration down_revision includes both observed heads; validate complete graph before applying |
| DB-02 | 2 | Provision production PostgreSQL and backups | Render | BLOCKED | Requires paid resource authorization |
| RED-01 | 3 | Provision dedicated production Redis | Render | BLOCKED | Existing listed Redis is for datasource staging; requires cost approval and service wiring |
| KAF-01 | 4 | Resolve production Redpanda/Kafka DNS and verify transaction events | api.pesaguard / Render | BLOCKED | Inspect broker service and environment; do not remove transaction dependencies |
| MAIL-01 | 5 | Verify Resend domain, sender and secrets | Resend / Render | BLOCKED | Requires owner credentials and DNS verification |
| WRK-01 | 6 | Deploy communications worker | Render | BLOCKED | Requires worker service and production dependencies |
| WEB-01 | 7 | Validate PR #30, scripts and website build | public.pesaguard | IN_PROGRESS | PR #30 open, mergeable; run CI/build before merge |
| WEB-02 | 7 | Deploy public website | Render | BLOCKED | Blueprint requires paid Starter plan; requires cost authorization |
| DNS-01 | 8 | Configure apex, www, API and TLS | Cloudflare | BLOCKED | Requires Cloudflare zone access and approved change |
| E2E-01 | 9 | Run staging website-to-DB-to-email integration | Both / staging | NOT_STARTED | Requires API routes merged/deployed and staging notification config |
| REL-01 | 10 | Controlled production release and smoke tests | Production | BLOCKED | Requires verified staging, backup, secrets and explicit release approval |
| OPS-01 | 11 | Security, monitoring, restore and incident runbooks | Both | IN_PROGRESS | Complete after integration and infrastructure verification |

## Completion policy
A task is COMPLETE only when implementation and verification evidence exist. A commit or deployment request alone is not proof of completion. Production readiness remains blocked until every critical release gate is verified.
