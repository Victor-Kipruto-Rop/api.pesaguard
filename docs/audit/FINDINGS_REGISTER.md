# PesaGuard remediation findings register

**Baseline:** `main@4a9037f7ee805f1a6e7413f5728eb2f7f056f984`  
**Implementation branch:** `fix/comprehensive-production-readiness`  
**Product scope:** M-Pesa Daraja only.

Statuses: `OPEN`, `IN_PROGRESS`, `FIXED_UNVERIFIED`, `VERIFIED`, `BLOCKED`, `ACCEPTED_RISK`.

| ID | Severity | Finding | Planned phase | Status |
|---|---|---|---:|---|
| PG-001 | Critical | Webhook tenant attribution must come from trusted integration configuration, never callback payload or caller headers. | 1, 3 | FIXED_UNVERIFIED |
| PG-002 | Critical | Tenant boundaries require systematic enforcement and negative tests across every data and processing surface. | 1 | IN_PROGRESS |
| PG-003 | Critical | Daraja callback trust/authentication guarantees must be accurate and verified; no unsupported signature guarantee may be claimed. | 1, 3 | OPEN |
| PG-004 | Critical | Money validation must reject non-finite values and avoid binary floating-point conversion in validation and reconciliation scoring. | 2, 4 | FIXED_UNVERIFIED |
| PG-005 | Critical | Idempotency and transaction uniqueness must remain correct under concurrent callbacks and retries. | 2 | OPEN |
| PG-006 | High | Reconciliation similarity scores must not be represented as probabilities without calibration and ground-truth evidence. | 4 | OPEN |
| PG-007 | High | DQ dimensions without executable measurement rules must not receive passing scores by default. | 5 | FIXED_UNVERIFIED |
| PG-008 | High | Tenant and schema validation must consult authoritative registries/contracts, not merely field presence. | 1, 5 | FIXED_UNVERIFIED |
| PG-009 | High | Provenance and lineage must be connected to the production ingestion path and verified after persistence. | 5 | FIXED_UNVERIFIED |
| PG-010 | High | Frozen lineage dataclasses must not expose mutable nested collections. | 5 | FIXED_UNVERIFIED |
| PG-011 | High | Application entry points and middleware ownership need a canonical architecture and end-to-end route verification. | 6 | IN_PROGRESS |
| PG-012 | High | PostgreSQL, Redis, Redpanda/Kafka and worker behavior require real integration evidence. | 7, 8 | OPEN |
| PG-013 | High | CI must not mask missing tests or integration checks with no-op steps or continue-on-error. | 8 | IN_PROGRESS |
| PG-014 | Medium | Infrastructure image tags, duplicate configuration and documentation paths need consolidation. | 6, 7 | OPEN |
| PG-015 | Medium | Active product documentation and adapter scope must consistently describe M-Pesa Daraja only. | 6 | OPEN |
| PG-016 | High | Reconciliation certification requires an approved ground-truth dataset and recorded finance sign-off. | 4, 9 | OPEN |
| PG-017 | High | Backup restoration, disaster recovery, stress, spike and soak claims need executable evidence. | 8, 9 | OPEN |
| PG-018 | High | Secrets lifecycle, scanning and rotation procedures require documented ownership and verifiable controls. | 1, 8 | OPEN |
| PG-019 | High | Existing production certification claims require a revision-specific re-run against current source and evidence. | 0, 9 | OPEN |
| PG-020 | High | Tenant DQ wording must not imply global registry verification when it only validates trusted callback context. | 1, 5 | FIXED_UNVERIFIED |
| PG-021 | High | GitHub Actions jobs are blocked before execution because the connected account is locked due to billing; alternative CI is required until restored. | 8 | BLOCKED |

## Implementation and evidence log

| Date | Implementation | Evidence / verification |
|---|---|---|
| 2026-11-02 | Created isolated remediation branch from baseline `main`. | `fix/comprehensive-production-readiness`; production untouched. |
| 2026-11-02 | Added finite positive Decimal validation, deterministic amount handling and reconciliation ranking-signal semantics. | Regression tests added; NOT RUN. |
| 2026-11-02 | Added trusted M-Pesa shortcode routing from active tenant-scoped PaymentProvider registrations; payload tenant fields and caller headers are not authoritative. | Routing tests added; NOT RUN. |
| 2026-11-02 | Added transaction/provenance atomicity, idempotent quarantine, rollback on provenance errors and immutable lineage metadata. | Regression tests added; NOT RUN. |
| 2026-11-02 | Changed unmeasured DQ dimensions to NULL/not_measured, added persisted dimension status and a migration marking historical values legacy_unverified. | Migration and tests NOT RUN. |
| 2026-11-02 | Made unsupported schema versions explicit DQ consistency failures before quarantine. | Regression test added; NOT RUN. |
| 2026-11-02 | Canonical ASGI app now mounts the dedicated Daraja webhook gateway at `/webhook`. | Route mount test added; full ASGI callback dispatch test still required. |
| 2026-11-02 | Daraja tenant routing now requires an active `iam_tenants` record and an active `iam_platforms` record in addition to an active M-Pesa provider mapping. Tenant creation rejects inactive platforms. | Unknown, suspended-tenant and suspended-platform regression tests added; NOT RUN. |
| 2026-11-02 | DQ measurement status is derived from the dimensions declared by the executed rule set rather than a hardcoded measured-dimension list. | Regression test added; NOT RUN. |
| 2026-11-02 | Added a single-head Alembic graph regression test confirming the DQ migration merges both pre-existing heads. | Test added; NOT RUN. |
| 2026-11-02 | Added GitLab CI stages, isolated local Postgres/Redis/Redpanda Compose services, a Windows PowerShell local verification runner and CI instructions. Changed local `.env.example` API/CORS origins to localhost. | Configuration committed; GitLab pipeline and local runner NOT RUN. |
| 2026-11-02 | Inspected GitHub Actions job pages for unit tests, service integration, Docker build, dependency audit, secret scan, Python scan, frontend scan and Sourcery. All show the account billing-lock message and that jobs were not started. | External runner/account blocker confirmed; no test result can be inferred from those failed workflow statuses. |

## Release rule

Do not mark a finding `VERIFIED` based on source inspection or added tests alone. Record the exact commit SHA, test command, environment, exit status, test summary and independent review evidence. Keep the remediation PR unmerged until all critical release gates are satisfied.
