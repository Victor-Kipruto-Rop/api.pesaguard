# Security Implementation Tracker

This is a living engineering tracker for `Victor-Kipruto-Rop/api.pesaguard`.
A control is complete only when implementation, regression tests, and required
environment verification are recorded. Existing code or documentation alone is
not proof of a working production control.

## Release rule

**Production security remains NOT VERIFIED** until required CI checks pass,
staging verification is complete, infrastructure controls are confirmed, and
engineering/security/finance owners approve the release. Do not enable live
financial traffic on the basis of this tracker.

## Phase 1 — Immediate correctness and operational foundations

- [x] Identify and fix Redis key-type collision between token-bucket hashes and
  distinct-attempt sets by assigning separate namespaces.
- [x] Ensure a rate-limit reset clears both the token bucket and distinct-attempt
  state.
- [x] Bound distinct-attempt tracking to 1,000 values per client/endpoint in
  both Redis (atomic Lua operation) and in-memory fallback to prevent high-cardinality growth.
- [x] Add focused regression tests for key separation and reset behavior.
- [x] Add a production secret-rotation runbook covering signing, encryption,
  backup, provider, database, Redis, monitoring, and CI credentials.
- [x] Add API baseline security headers, HSTS for HTTPS requests, and no-store
  cache controls for authentication/admin responses; regression tests added.
- [x] Use constant-time comparison for the administrative API token.
- [x] Disable the legacy static-user login route in staging/production so only
  database-backed, persisted-session authentication can be used.
- [x] Encrypt newly registered webhook signing secrets and sensitive webhook
  delivery payload fields at rest, avoid persisting receiver response bodies,
  and redact raw delivery exception strings.
- [x] Reject webhook destination URL credentials, fragments, malformed ports,
  and nonstandard ports; repeat URL validation at delivery.
- [x] Require an independent payload encryption key in staging/production and
  add a dry-run-first migration for legacy plaintext webhook secrets.
- [x] Add a scheduled/PR dependency vulnerability audit workflow.
- [x] Require Alertmanager receiver authentication in staging/production and wire
  Compose's environment-backed secret mount into all four alert routes.
- [ ] Run focused tests and the full CI suite on the branch.
- [ ] Verify the Redis-backed integration test against a real Redis service.
- [ ] Merge only after review and passing checks.

## Phase 2 — Identity, authentication, and authorization

- [ ] Inventory every public, tenant, internal, and administrative route.
- [ ] Verify password hashing, email verification, reset-token expiry, single use,
  and account-enumeration resistance.
- [ ] Verify MFA enrollment, challenge, recovery, lockout, and replay protections.
- [ ] Verify access-token expiry, refresh rotation/reuse detection, session
  revocation, logout, and privilege-change session rotation.
- [x] Change session lifecycle reads to fail closed in production/staging rather than falling back to an active-only legacy query; regression test added (execution pending).
- [x] Reject user JWTs without a persisted session ID in staging/production and reject issuing such tokens; regression tests added (execution pending).
- [x] Restrict the insecure bootstrap JWT secret override to explicit development/test environments; regression test added (execution pending).
- [x] Prevent API authentication from being disabled in staging as well as production; regression test added (execution pending).
- [ ] Verify every route's role/permission and object-level authorization.
- [ ] Verify webhook DNS-rebinding defenses with an IP-pinned TLS transport or
  controlled egress proxy; URL validation alone is not sufficient.
- [ ] Add cross-tenant regression tests for all tenant-owned resources.
- [ ] Verify PostgreSQL RLS/constraints where supported and prove tenant context
  cannot be forged by request input.
- [ ] Verify support/admin access is least-privileged, time-bounded, and audited.

## Phase 3 — API, callbacks, and transaction integrity

- [x] Run focused API boundary/security, authorization, idempotency, webhook,
  and M-Pesa tests: 85 passed, 1 Redis-dependent test skipped; external Redis
  verification remains outstanding.
- [ ] Verify API-key entropy, one-time display, hashing, scopes, expiry, rotation,
  and revocation.
- [ ] Verify per-tenant/per-key rate limits and production fail-closed behavior.
- [ ] Verify request schema/size limits, safe error responses, and resource caps.
- [ ] Verify Daraja callback authentication, constant-time secret comparison,
  source allowlisting, replay handling, idempotency, and conflict quarantine.
- [ ] Verify transaction writes, audit records, and outbox operations are atomic
  where required.
- [ ] Test concurrent duplicate/conflicting callbacks against PostgreSQL.
- [ ] Verify webhook signatures, timestamp/replay protection, retries, and SSRF
  protections for outbound integrations.

## Phase 4 — Data, cryptography, and secrets

- [ ] Verify TLS on every public and private service link.
- [ ] Verify encryption-at-rest requirements for database, disks, artifacts, and
  backups against provider guarantees.
- [ ] Verify payload/provider encryption key loading and failure behavior.
- [ ] Establish an approved production secret store and named secret owners.
- [ ] Rotate credentials shared outside the approved store.
- [ ] Verify key rotation and recovery for payloads, signing tokens, and backups.
- [ ] Verify data minimization, retention, deletion, and privacy-request workflows.
- [ ] Verify logs, Sentry, traces, CSVs, and exports redact sensitive fields.

## Phase 5 — Infrastructure and supply chain

- [ ] Verify production network exposure, TLS, CORS, security headers, and debug
  mode settings.
- [ ] Verify PostgreSQL and Redis are not publicly exposed unnecessarily.
- [ ] Verify container non-root execution, resource limits, patching, and image
  scanning.
- [ ] Verify dependency, SAST, secret, and container scans are blocking for
  actionable high-severity findings.
- [ ] Verify branch protection, required checks, protected deployment environment,
  least-privilege workflow permissions, and deployment approval.
- [ ] Verify no credentials or sensitive local artifacts remain in repository
  history; rotate any exposed secrets.

## Phase 6 — Monitoring, backups, and response

- [ ] Verify Sentry receives a controlled test event and release/environment tags.
- [ ] Verify OpenTelemetry traces reach the configured collector/backend.
- [ ] Verify Redis, PostgreSQL, queue, callback, backup, and scheduler alerts.
- [ ] Verify Alertmanager receiver authentication and rejected-secret behavior.
- [ ] Verify encrypted backup creation and successful isolated restore.
- [ ] Record measured recovery point/time objectives and test disaster recovery.
- [ ] Complete incident-response, credential-compromise, and vulnerability
  disclosure procedures.
- [ ] Verify audit logs are access-controlled and tamper-evident as required.

## Phase 7 — Independent verification and release decision

- [ ] Run the full backend suite and integration tests with PostgreSQL, Redis,
  and Kafka/Redpanda.
- [ ] Run tenant-isolation, concurrency, API security, and production-shaped load
  tests in staging.
- [ ] Run an external security assessment/penetration test before expanding live
  financial traffic.
- [ ] Preserve CI, scan, restore, staging-smoke, and alert-delivery evidence.
- [ ] Obtain engineering, security, and finance/data-owner sign-off.

## Current evidence and blockers

- Infrastructure/DR focused verification on 2026-12-05: production startup
  validation now rejects PostgreSQL URLs without `sslmode=require`,
  `verify-ca`, or `verify-full`; backup/restore and WAL/restore drills pass
  hermetic suites (7 disaster-recovery tests and 20 backup/DR tests), and
  monitoring exposes memory, disk, pool, Redpanda lag, and backup metrics.
  Enabling live PostgreSQL TLS certificates, managed database/Redis/Redpanda,
  off-site encrypted backups, timed restoration, regional failover, and
  rollback evidence remain environment tasks, not code assumptions.
- A focused API/integration security pass added bounded handling for unknown-length
  request bodies, staging fail-closed rate limiting, strict transaction-create
  field allowlisting, trusted organization binding for machine identities, and
  sanitized webhook/on-call error reporting. The focused security and OpenAPI
  contract tests passed; the broader route authorization, distributed-service,
  provider, and deployment verification items below remain incomplete.
- Repository's existing production certification document reports production
  status as NOT VERIFIED and lists CI billing, staging configuration, secret
  management, and integration/recovery verification as gates.
- GitHub API reports the `main` branch is not protected and has no required
  status checks. Enable branch protection/rulesets with required CI and review
  before accepting security changes into `main`.
- Recent Actions runs fail before starting any steps because of the reported
  GitHub billing lock; the current PR's checks have not produced a passing run.
- Render has no provisioned managed Redis service, and the production GitHub
  staging environment/deployment secrets remain unconfigured.
- PR #106 merged the Redis key-type fix, focused tests, rotation runbook, webhook encryption, and Alertmanager authentication. Follow-up branch `security/webhook-ip-pinning-2026-10` adds an IP-pinned HTTPS transport to close the DNS-rebinding gap.
- Focused tests were added for Redis key separation/reset and bounded distinct
  state, session-lifecycle fail-closed behavior, auth/secret environment
  restrictions, API security headers, Alertmanager receiver authentication,
  webhook secret/payload encryption, and destination
  URL validation. They have not yet been executed by this
  tool session; a passing result must not be inferred from test code alone.
- Render currently has no provisioned managed Redis service; provisioning was
  blocked by Render billing requirements. Sentry initialization was previously
  blocked by a malformed `SENTRY_DSN`.
- A production release requires resolving those environment blockers and running
  the required deployment and integration checks.
- Audit-trail focused verification on 2026-12-05: `test_action_audit.py`,
  transaction route tests, and targeted dashboard tests for legacy audit-feed
  access, Super Admin request-management actions, action-ledger access, and
  export privacy passed (70 tests); Ruff passed for the changed Python files.
  A wider combined run also exposed an existing dashboard setup-status fixture failure
  caused by duplicate organization membership data; this is outside the audit
  changes and remains unresolved. PostgreSQL migration behavior, production
  signing-key provisioning, immutable storage durability, and deployment
  verification remain unverified.
- Global enforcement regression pass on 2026-12-05: default-deny/authorization
  (27 tests), tenant/financial/lifecycle/migration integrity (31 tests), audit
  and traceability (16 passed, 1 skipped), idempotency/concurrency (5 passed,
  6 skipped), scheduled workflows (15 tests), workflow APIs (35 tests),
  fail-closed/release controls (19 tests), and tenant-scoped exports and
  reconciliation (6 tests) passed. This found and fixed duplicate conflicting
  audit entries for scheduled reconciliation, aligned investigation notifications
  with initial assignment state, and brought fixtures in line with organization
  ownership and MFA requirements. PostgreSQL concurrency cases were skipped
  because `PESAGUARD_POSTGRES_TEST_URL` is not configured. This focused pass
  does not complete the route-by-route object-authorization inventory or
  production verification.
