# Release blockers and final handoff

Assessment date: 2026-11-02  
Branch: fix/comprehensive-production-readiness  
Pull request: https://github.com/Victor-Kipruto-Rop/api.pesaguard/pull/114  
Baseline: main@4a9037f7ee805f1a6e7413f5728eb2f7f056f984

## Decision

NOT APPROVED FOR MERGE OR PRODUCTION DEPLOYMENT.

This branch contains remediation work, but the latest observed CI checks on PR head 80382fa6482cefd5bf12d17b611282efcacdd67b all report failure. The available GitHub connector lists failed jobs and check-run summaries but cannot retrieve the corresponding step logs/annotations (the log endpoint returns BlobNotFound and step summaries are empty). The failures must not be guessed at or waived.

Keep the PR draft until the gates below have objective evidence.

## Implemented in this branch

- Tenant routing for M-Pesa callbacks through active tenant-scoped PaymentProvider shortcode registrations. This is integration ownership routing, not cryptographic sender authentication and not proof of a global tenant registry.
- Finite positive Decimal validation and Decimal-based amount evidence in reconciliation ranking.
- Atomic provenance gate within the event acceptance database transaction, durable quarantine on data-quality rejection, and rollback on provenance persistence errors.
- Deterministic quarantine IDs for repeated identical rejected callbacks.
- Explicit schema version allowlist through DATA_SUPPORTED_SCHEMA_VERSIONS.
- Explicit not_measured/SQL NULL data-quality dimensions where executable rules do not exist; legacy scores are marked legacy_unverified.
- Alembic migration 20261102_dq_measurement_semantics.
- Deeply immutable lineage metadata and tuple-backed lineage entries.
- M-Pesa/Safaricom/Daraja-only provider validation in this ingestion DQ rule set.
- Canonical ASGI mount for the dedicated Daraja webhook gateway at /webhook.
- Regression tests added for the above controls. Tests have not been run locally in this work session.

## CI evidence

Latest observed workflow runs for exact PR head 80382fa6482cefd5bf12d17b611282efcacdd67b:

| Workflow | Run ID | Result |
|---|---:|---|
| PesaGuard CI | 41450355974 | FAILED |
| Docker Image CI | 41450355880 | FAILED |
| Security dependency audit | 41450355877 | FAILED |
| Dependency and Security Scan | 41450356081 | FAILED |
| Sourcery AI Review | 41450356408 | FAILED |

Earlier failed jobs were re-run, but they also failed. The current connector response does not expose actionable failed-step output, so no root cause is asserted here. The latest head must be re-tested after CI failures are diagnosed and corrected.

## Mandatory blockers

### A. CI and test execution
- Retrieve full GitHub Actions logs and annotations from GitHub UI or a local authenticated gh session.
- Diagnose each failed step separately; do not disable or soften security, test, Docker, or integration gates merely to obtain green status.
- Run python -m compileall -q pesaguard_backend_pipeline.
- Run ruff check --select E9,F821 .
- Run the complete pytest suite with the environment defined in .github/workflows/ci.yml.
- Run the Alembic migration chain against a disposable PostgreSQL 15 database and verify upgrade plus downgrade/re-upgrade behavior.
- Obtain green checks on the current PR head.

### B. Data-quality migration and consumers
- Search all API, dashboard, analytics, report, export and model code for consumers of dq_completeness, dq_validity, dq_accuracy, dq_timeliness, dq_consistency, dq_uniqueness and dimension_scores.
- Update consumers to display/aggregate NULL as not measured, never as zero or one.
- Validate the new migration against the actual schema shape in a disposable database, including exact revision ancestry.
- Verify historical status values are preserved and clearly labelled legacy_unverified.

### C. Tenant isolation
- Confirm every tenant-facing query and mutation is tenant-scoped.
- Add cross-tenant negative tests for API routes, ORM access, event consumers, background jobs, Redis keys, reports and exports.
- Establish the canonical tenant registry contract. Current callback routing proves only that an active tenant-scoped M-Pesa provider registration owns a shortcode.
- Do not trust tenant IDs from callback payloads or caller-supplied headers.
- Confirm authorization at every object boundary.

### D. Daraja integration
- Exercise validation and confirmation callbacks through the canonical ASGI entry point.
- Verify reverse-proxy path and source-IP behavior.
- Validate Daraja sandbox payload contracts and provider-supported acknowledgement/retry semantics against current Safaricom documentation or sandbox evidence.
- Do not claim callback signature verification unless a documented provider mechanism is implemented and tested.
- Keep callback ingestion observational; it must not initiate, confirm, refund or settle payments.

### E. Financial and operational controls
- Run PostgreSQL concurrent duplicate callback tests and prove one accepted transaction/outbox intent per idempotency identity.
- Verify quarantine races, transaction rollback and retry behavior against PostgreSQL (SQLite tests are not sufficient).
- Evaluate reconciliation against a finance-approved labelled dataset; establish precision/recall and human-review thresholds before enabling automated matching.
- Verify Redis/Kafka outage handling, consumer replay, dead-letter recovery and outbox delivery.
- Build the production Docker image and scan it.
- Perform backup/restore and disaster-recovery drills.
- Run load, soak and failure-injection tests.
- Complete independent security and financial review with named human sign-off.

## Safe local verification sequence

Run from a clean checkout of the remediation branch, using isolated test credentials and a disposable database only:

```powershell
git status --short
git switch fix/comprehensive-production-readiness
python -m compileall -q pesaguard_backend_pipeline
ruff check --select E9,F821 .
python -m pip install -r pesaguard_backend_pipeline/requirements-dev.txt
$env:PYTHONPATH = "."
$env:DATABASE_URL = "postgresql://pesaguard:pesaguard@localhost:5432/pesaguard_test"
$env:REDIS_URL = "redis://localhost:6379/0"
$env:DARAJA_SHARED_SECRET = "local-test-only-secret"
$env:JWT_SECRET_KEY = "local-test-jwt-secret-with-at-least-32-bytes"
alembic -c pesaguard_backend_pipeline/alembic.ini upgrade head
pytest -v --tb=short --durations=10
```

This is a starting point, not proof of success. Confirm the repository working directory and Alembic configuration before execution. Never point it at production credentials or a production database.

## Production boundary

No production deployment, production database mutation, DNS update, credential rotation, payment movement, settlement, refund, or live Daraja callback test was performed as part of this remediation. Keep the branch isolated and the PR draft until all mandatory blockers are closed with evidence.


## Latest verification after handoff commit

The handoff documentation commits moved the PR head to 1054b66ce9c284e0b827e4c59ab4e5c194748f49 and triggered another Actions run. All five workflows have now completed with failure on that head:

| Workflow | Run ID | Result |
|---|---:|---|
| PesaGuard CI | 41450613063 | FAILED |
| Docker Image CI | 41450613146 | FAILED |
| Security dependency audit | 41450612927 | FAILED |
| Dependency and Security Scan | 41450613184 | FAILED |
| Sourcery AI Review | 41450612980 | FAILED |

The connected GitHub interface again did not provide job step summaries or retrievable logs/annotations. This confirms the checks are red, but not why. The repository owner must open the workflow run links in GitHub or use an authenticated local GitHub CLI session to inspect the failed steps. No attempt was made to bypass or disable these gates.
