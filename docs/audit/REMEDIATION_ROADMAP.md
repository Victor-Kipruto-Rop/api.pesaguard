# PesaGuard comprehensive remediation programme

**Baseline branch:** `main`  
**Baseline commit:** `4a9037f7ee805f1a6e7413f5728eb2f7f056f984`  
**Implementation branch:** `fix/comprehensive-production-readiness`  
**Product scope:** M-Pesa Daraja transaction ingestion, reconciliation and financial intelligence only.

## Operating rules

- Keep `main` and all production systems unchanged until a reviewed pull request is approved.
- Do not deploy, run live callbacks, change DNS, rotate production credentials, or mutate production databases as part of this programme.
- Inspect existing branches and pull requests before implementing overlapping work.
- Preserve transaction history and use reviewed, reversible migrations.
- Add regression tests before or alongside each defect fix.
- Never weaken tests, silently skip checks, or describe mocked tests as infrastructure integration.
- Mark every test as PASS, FAIL, BLOCKED, NOT RUN or NOT APPLICABLE with its execution environment.
- Do not enable automated financial matching based solely on an uncalibrated similarity score.
- No phase is complete until its acceptance criteria and independent review are recorded.

## Phases and exit criteria

| Phase | Scope | Exit criteria |
|---|---|---|
| 0. Discovery and baseline | Inventory source, entry points, migrations, dependencies, workflows, branches, PRs, tests and deployment surfaces. Reconcile stale certification claims with current code. | Baseline SHA recorded; architecture map; findings register; test baseline with environment; overlapping branch/PR disposition. |
| 1. Security and tenant isolation | Trusted tenant context, fail-closed tenant resolution, authorization, per-tenant data access, callback trust boundaries, replay protection, secrets and audit. | Cross-tenant negative tests across API, DB, workers, cache, events, reports and exports; callback trust model documented; no untrusted tenant assignment. |
| 2. Financial integrity | Decimal-only money handling, finite/range validation, canonical transaction identity, concurrent idempotency, ledger invariants and atomic writes. | Decimal edge-case tests; concurrency tests against PostgreSQL; uniqueness and lifecycle constraints; no duplicate financial effects. |
| 3. Daraja integration | Verify official Safaricom Daraja contracts; C2B validation/confirmation handling; integration-to-tenant mapping; timeouts, retry semantics and callback acknowledgements. | Sandbox contract tests and replay/retry tests; no invented provider signature contract; documented operational configuration. |
| 4. Reconciliation | Deterministic matching, explicit outcomes, reversal/partial/duplicate handling, ambiguity controls, algorithm versioning and ground-truth evaluation. | Approved labelled dataset; precision/recall/FPR/FNR report; auto-match gate based on finance-approved thresholds. |
| 5. Data quality and lineage | Truthful measured/not-measured dimensions, authoritative tenant/schema checks, quarantine, provenance integration and immutable lineage snapshots. | No unmeasured dimension presented as 100%; persisted provenance for accepted and quarantined records; traceability tests. |
| 6. Architecture consolidation | Canonical Flask/FastAPI lifecycle, module ownership, duplicate entry points/docs/infra, dependency and configuration cleanup. | Architecture decision records; no ambiguous production entry point; import/startup and regression tests. |
| 7. Infrastructure and event processing | PostgreSQL, Redis, RQ, Kafka/Redpanda, outbox/inbox, retries, DLQ, Docker and migrations. | Reproducible local stack; real service integration tests; event loss/duplicate/retry behavior measured. |
| 8. CI/CD and operations | Mandatory quality/security gates, secret scanning, observability, performance tests, backup/restore and runbooks. | CI gates cannot silently pass missing frontend/integration steps; reproducible build; restore-drill evidence. |
| 9. Independent certification | Full regression, security, financial, integration and operational review; resolve or formally accept remaining findings. | Evidence-backed certification report; unresolved risks listed; human sign-off; no unsupported production-ready claim. |

## Required implementation record

For each finding record:
- ID and severity
- affected file/module and current behavior
- impact and reproducible scenario
- proposed correction
- regression test(s)
- implementation commit
- test command, environment and result
- independent review result
- residual risk and status

## Release gate

Production readiness is **not established** by this roadmap or by a passing unit-test suite. It requires all critical findings to be resolved, infrastructure-backed tests to pass, reconciliation to meet an approved finance-owned evaluation threshold, recovery procedures to be exercised, and named owners to sign off.

## Current execution note

The implementation branch now includes: (a) finite positive `Decimal` validation in the DQ amount rule; (b) active M-Pesa shortcode-to-tenant routing through the tenant-scoped `PaymentProvider` registry, with fail-closed handling for unknown and ambiguous mappings; (c) removal of caller-supplied `X-Tenant-ID` as authority for C2B webhook observability context; and (d) finite positive `Decimal` monetary comparison in the legacy reconciliation scorer, with invalid amount evidence explicitly exposed and scores labelled as ranking signals rather than probabilities. Regression tests have been added for these changes. M-Pesa provenance evaluation now runs inside the same SQLAlchemy transaction as transaction acceptance: accepted transactions and provenance commit together; DQ failures commit quarantine without accepting a transaction; provenance errors roll back acceptance and request retry. Regression tests for atomic persistence, quarantine, rollback and tenant spoofing have been added but **not yet executed**. Schema compatibility now uses an explicit supported-version allowlist (defaulting to `DATA_SCHEMA_VERSION`, overridable with `DATA_SUPPORTED_SCHEMA_VERSIONS`) rather than accepting arbitrary minor versions. The compatibility result is handled as a `(status, note)` pair, and unsupported versions are quarantined. Lineage entries now freeze nested metadata and lineage chains store entries as tuples; regression tests were added for both behaviors. These changes are code-inspection only and their tests remain NOT RUN. The DQ result now marks dimensions without executable rules (`uniqueness`, `accuracy`, `timeliness`) as `not_measured` with null scores; `completeness`, `validity` and `consistency` are scored only because current executable rules cover them. A new Alembic migration makes persisted score columns nullable, adds `dq_dimension_status`, and marks historical score status `legacy_unverified`; migration execution and consumer compatibility tests remain NOT RUN. Tenant routing validates the callback shortcode against an active tenant-scoped M-Pesa `PaymentProvider` registration. The canonical IAM registry exists as `TenantRecord` (`iam_tenants`) and `PlatformIdentity` (`iam_platforms`). Daraja callback routing now requires an active provider mapping, an active tenant record and an active platform record. Other API, worker, cache, report, export and event-consumer surfaces still require tenant-isolation review. The broader tenant-isolation and financial-integrity phases remain open. DQ provider validation is now constrained to M-Pesa/Safaricom/Daraja labels; Africa's Talking is no longer accepted by this M-Pesa-only ingestion rule. This is partial implementation, not completion of the programme.


### Final follow-up correction (2026-11-02)

Unsupported schema versions now become explicit DQ consistency failures (`schema_compatibility`) before quarantine; their recorded quality status and metrics therefore no longer say `pass`. The tenant rule is now named `tenant_context_present` and describes only the trusted integration context supplied by shortcode routing. It does not claim that a central tenant master registry has been queried. The registry-backed tenant existence control remains open for other product/API surfaces. New regression coverage for unsupported-schema quarantine was added, but remains NOT RUN.


## CI runner blocker and alternative verification path (2026-11-02)

Inspection of the GitHub Actions job pages for the unit-test, service-integration, Docker-build, dependency-audit, secret-scan, Python-scan, frontend-scan and Sourcery jobs confirmed that they were not started because the connected GitHub account is locked due to a billing issue. This is an account/runner blocker, not evidence that test assertions or image builds failed. A GitLab pipeline has been added at `.gitlab-ci.yml`; it has not been executed and requires a GitLab project/mirror plus a runner. Its Docker-in-Docker build requires a runner that permits privileged Docker services. A disposable local test stack is available at `infra/docker/docker-compose.test.yml`, with a Windows PowerShell runner at `scripts/ci-local.ps1`. Use `.\scripts\ci-local.ps1 -Integration` from PowerShell to install development dependencies, start isolated services, compile, lint, migrate a disposable PostgreSQL database and execute unit plus selected service-integration tests. These configurations are not verification evidence until executed and results are recorded.

The DQ migration's `down_revision` intentionally merges the two current prior heads (`20261018_tenant_workflows` and `20261007_api_key_sync_idem`). A migration graph regression test now asserts the repository returns to one Alembic head. The migration and test have not been executed.

Daraja routing now checks both the active tenant registry and active platform lifecycle record. Tenant provisioning also rejects a suspended or decommissioned platform. Tests were added for unknown tenant records, suspended tenant records and suspended platform records; they remain NOT RUN.
