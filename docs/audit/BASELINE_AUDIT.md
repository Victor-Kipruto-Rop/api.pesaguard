# Baseline repository audit

**Inspected ref:** `main`  
**Inspected commit:** `4a9037f7ee805f1a6e7413f5728eb2f7f056f984`  
**Date:** 2026-11-02  
**Implementation branch:** `fix/comprehensive-production-readiness`

This is a source-level inspection using GitHub repository contents. No local checkout, Python execution, test run, Docker build, database connection or deployment was performed during this inspection.

## Repository baseline

- Default branch: `main`.
- Main commit: `4a9037f7ee805f1a6e7413f5728eb2f7f056f984`.
- Main was not modified.
- The repository contains multiple application entry points, data-processing modules, migration infrastructure, test suites, Docker/Compose definitions and CI workflows.
- The repository has a large number of historical feature branches. Several open pull requests cover tenant isolation, webhook transport, report exports and GitLab image publishing. Those branches are not automatically safe to merge: some are based on older main commits or diverged significantly.
- The current `.github/workflows/ci.yml` includes PostgreSQL and Redis services and a separate integration workflow, but this inspection did not establish that those jobs are green or that every test category is exercised.

## Findings confirmed by current source inspection

### PG-001 / PG-002: tenant trust boundary

- `pesaguard_backend_pipeline/app.py` obtains the C2B confirmation tenant from process-wide `TENANT_ID`.
- Request observability context also reads caller-supplied `X-Tenant-ID` or a process-wide tenant variable in the inspected main revision.
- `provenance.py` previously accepted tenant identifiers from payload data and used an `unknown` fallback.
- The implementation branch now resolves the C2B tenant from an active, tenant-scoped `PaymentProvider` registration matching the callback's `BusinessShortCode`/`business_short_code`. Unknown, inactive, malformed and multiply-owned shortcodes fail closed. The callback route no longer uses process-wide `TENANT_ID` or caller-supplied `X-Tenant-ID` to establish webhook ownership.
- A regression test suite covers valid ownership, inactive/unknown registrations, generic-provider exclusion, ambiguous ownership and malformed shortcode values. Tests have been added but not executed.
- `DataProvenance.evaluate/process` now requires trusted tenant context and rejects conflicting payload tenant aliases.
- The canonical `IngestionService` enables the provenance gate for M-Pesa envelopes. `EventStore.mark_processed` evaluates the original callback payload with trusted tenant context inside the same database session used for transaction acceptance.
- A passing event writes its provenance record in the same commit as the transaction, processed/idempotency record, transformation/lineage evidence and outbox intent. A DQ failure commits a deterministic, retry-idempotent quarantine record without a transaction or processed record and returns a distinct `QUARANTINED` result. Repeated identical rejected callbacks converge on the same quarantine record instead of growing duplicate rows. A provenance exception rolls back the acceptance transaction and returns `ERROR`, allowing the webhook handler to request a retry.
- Tests were added for accepted atomic persistence, DQ quarantine, provenance failure rollback and tenant spoof rejection. Tests have not been executed; PG-009 is therefore `FIXED_UNVERIFIED`, not verified.

### PG-004: finite money parsing

- `dq_rules.py` previously converted amounts to Python `float`; positive infinity could pass the positive-amount check.
- The implementation branch now uses finite positive `Decimal` validation in DQ and `reconciliation_scoring.py`. The scorer no longer uses binary floating-point for amount comparison; invalid/missing amounts contribute no amount evidence and are surfaced in the explanation. The score is explicitly identified as a ranking signal, not a probability.
- Regression tests have been added for both paths but have not yet been executed.

### PG-007: data-quality dimensions

- `DataQualityResult.dimension_scores` assigns 1.0 to every dimension without a failing rule.
- Current rule set covers transaction ID completeness, amount/currency/provider validity, reference/tenant consistency and schema-version presence.
- It does not independently measure uniqueness, accuracy or timeliness, yet those dimensions are reported as 1.0 when no failure is recorded.
- Correcting this requires an explicit measured/not-measured contract and a compatible persistence/migration strategy; it is not safe to change only the Python property while database columns and consumers assume non-null numeric values.

### PG-008: authoritative tenant and schema validation

- `_rule_tenant_exists` verifies that a tenant-like field is present, not that it resolves to an active tenant in an authoritative registry.
- `_rule_schema_version_present` checks presence rather than compatibility against the supported provider contract.
- The ingestion connector layer has its own contract validation; the relationship between that boundary and the DQ rule set needs consolidation.

### PG-009: provenance integration

- A repository-wide code search for `record_webhook_provenance` found the function definition but no production caller in the inspected main revision.
- The provenance module therefore needs explicit integration into the canonical ingestion transaction boundary, with atomic persistence and clear failure handling.

### PG-011: application lifecycle

- Multiple Flask/FastAPI entry points exist. The programme must identify the supported production entry point and ensure middleware, authentication, tenant context and error handling are consistent.

### PG-013: CI evidence

- The current CI workflow runs compile checks, Ruff fatal-error checks, Docker Compose validation, pytest and a restore drill.
- The existence of workflow definitions is not evidence that the latest main commit or this PR has passed them.
- The GitHub combined status lookup for the current implementation head returned no status entries at the time of inspection. This is recorded as **no check evidence available**, not as a pass.

## Stale or contradictory certification-document claims

`docs/operations/PRODUCTION_CERTIFICATION.md` contains claims that do not match the inspected main source:

1. It reports that `provenance.py` calls `build_lineage` with an unsupported `raw_payload_hash` keyword. The current main source inspected here calls `build_lineage(event_id, transaction_id, tenant_id, provider_id)`, which matches the current `data_lineage.py` signature.
2. It reports an import-time write to `__meta__.py` and a `spy-model-v1-0-payload-verified` runtime exception in `metrics.py`. The inspected main source around the cited lines contains Prometheus metric registration; the unique string appears only in the certification document in repository code search.
3. It says no tests reference provenance/data quality, while `pesaguard_backend_pipeline/tests/test_data_quality_layer.py` exists and covers the DQ/provenance layer.

These discrepancies do not prove that the entire certification document is invalid. They mean it must be re-run against the exact current revision and updated with reproducible commands and artifacts before it is used as a release decision.

## Daraja callback contract

The current Safaricom Developers Portal C2B page documents the Validation URL and Confirmation URL callback flow and callback payload. The publicly visible page inspected did not establish a cryptographic callback-signature header or verification algorithm. Therefore:

- Do not treat `X-Daraja-Signature` as a provider guarantee without written/official confirmation.
- Do not claim that a custom HMAC based on the consumer secret is Safaricom callback authentication unless Safaricom documents it.
- Design tenant routing around a trusted registered integration/shortcode mapping, and treat IP controls and a high-entropy per-integration callback route secret as supplementary controls where operationally supported.
- Confirm callback authentication and retry semantics with Safaricom before production enablement.

Reference: https://developer.safaricom.co.ke/apis/CustomerToBusiness

## Current verification status

| Check | Status |
|---|---|
| Repository metadata and main SHA inspected | PASS |
| Current source files inspected | PASS |
| Existing branches and open PRs reviewed at high level | PASS |
| Local Python tests | NOT RUN |
| PostgreSQL/Redis/Kafka integration tests | NOT RUN |
| Docker build | NOT RUN |
| Live Daraja sandbox callback | NOT RUN |
| Production deployment or data mutation | NOT PERFORMED |

## Next implementation order

1. Finish trusted integration-to-tenant resolution and wire provenance safely into the canonical ingestion path.
2. Review the Daraja callback authentication model against Safaricom's official written guidance.
3. Extend finite Decimal validation through every monetary parsing/scoring path and database boundary.
4. Correct DQ measured/not-measured semantics with a migration and consumer compatibility.
5. Add PostgreSQL concurrency and tenant-isolation tests, then run them in CI.


## Implementation-branch follow-up (2026-11-02)

The implementation branch has since addressed the baseline DQ and lineage defects in code, with verification still pending:

- `DataQualityResult` now returns `null` and `not_measured` for uniqueness, accuracy and timeliness because no executable rules measure them. Completeness, validity and consistency remain measured by the current rule set.
- `TransactionProvenance` stores nullable score columns plus `dq_dimension_status`. Alembic revision `20261102_dq_measurement_semantics` makes existing score columns nullable, adds the status JSON column, and labels historical score dimensions `legacy_unverified` rather than treating old default values as evidence.
- M-Pesa callback tenant resolution remains based on an active tenant-scoped `PaymentProvider` registration that owns the exact shortcode. This is authoritative for that configured integration, not proof of a global tenant-master registry.
- Schema compatibility is checked against the explicit `DATA_SUPPORTED_SCHEMA_VERSIONS` allowlist. Provider validation is narrowed to the M-Pesa/Safaricom/Daraja integration family.
- Lineage metadata is deeply frozen and lineage entries are tuple-backed.
- Tests and migration have not been executed. Downstream readers, reporting APIs and analytics that consume DQ numeric fields still require compatibility review for nullable values.

The baseline observations above remain a description of `main` `@4a9037f` and are not rewritten as if those fixes were present on the baseline revision.


A subsequent implementation review corrected two semantic issues on the remediation branch: unsupported schema versions are now represented as explicit failed DQ consistency decisions before quarantine, and the tenant rule is named `tenant_context_present` rather than claiming to verify a tenant against a global registry. The trusted shortcode-to-provider mapping establishes tenant scope only for that callback route. A system-wide tenant registry validation remains outstanding. Regression tests were added but not executed.
