# PesaGuard API current-state audit

**Audit window** December 6–7, 2026, Africa/Nairobi  
**Repository** `api.pesaguard` on `chore/pre-restructure-snapshot`  
**Git reference** `312740255c139ebae825afb86be2e797ce1a63c5`  
**Release decision** Hold promotion of this working tree.

The PostgreSQL migration, reconciliation identity, container build context, integration opt-ins, and other local findings have been remediated in the working tree. Promotion still requires a reviewed commit, hosted verification, and recovery evidence. [Remediation verification](#remediation-verification)

## Original audit assessment

A fresh PostgreSQL 16 migration fails at `20261270_auditable_reconciliation_runs`. The same chain reaches the current head on SQLite. PostgreSQL, Redis, and Kafka verification also has a separate CI defect that skips tests after the workflow enables them. A green SQLite run or migration head listing cannot close these release gates.

The next priorities are to keep generated deployment credentials out of container images and make reconciliation results use the same transaction identity as ingestion. Organization control, report expiry, and API compatibility need focused regression checks before promotion.

This audit includes tracked modifications and untracked source, tests, migrations, and documentation. The tree was edited concurrently during the audit. It initially had 198 modified tracked files and 49 untracked files, including 26 migration files. The final inventory counted 199 modified tracked files before this report was added. Checks reflect the local tree at their respective execution times. The currently deployed revision is outside this audit.

## Findings

| ID | Severity | Area | Evidence |
|---|---|---|---|
| PG-01 | Blocker | PostgreSQL migration cannot reach head | Reproduced on disposable PostgreSQL 16 |
| SEC-01 | High | Production Compose build can include scoped credentials | Confirmed build-context configuration |
| FIN-01 | High | Reconciliation evidence can collapse distinct source transactions | Confirmed persistence and query mismatch |
| QA-01 | High | CI integration tests silently skip when enabled | Reproduced with CI-style opt-in variables |
| IAM-01 | High | Manual-match candidate reads can omit organization scope | Conditional path confirmed by inspection |
| DEL-01 | High | AWS and tunnel validation fail with the checked-in CI inputs | Reproduced on both overlays |
| DEL-02 | High | Reconciliation benchmark cannot import the app as invoked by CI | Reproduced with the workflow command |
| QA-02 | High | Authentication fixtures no longer satisfy canonical role constraints | Reproduced in the full-suite test order |
| API-01 | Medium | Manual-match candidate API removes a documented response | Compatibility gate reproduced |
| DATA-01 | Medium | Report download signatures can exceed artifact expiry | Confirmed code-path mismatch |
| DATA-02 | Medium | Risk-rule rollback deletes tenant rule definitions | Confirmed migration behavior |
| DATA-03 | Medium | Monetary risk threshold uses binary float | Confirmed arithmetic path |
| ARCH-01 | Medium | Canonical architecture guard fails | Reproduced |
| REL-01 | Medium | Published package workflow and package layout disagree with runtime | Confirmed configuration mismatch |
| PERF-01 | Medium | Report creation performs storage I/O within the HTTP request | Confirmed request path |
| REL-02 | Medium | Working-tree migrations and modules are missing from the Git revision | Confirmed repository state |

### PG-01 · PostgreSQL migration cannot reach head

The initial reconciliation migration creates `ck_reconciliation_matches_status`. Revision `20261270_auditable_reconciliation_runs` adds a wider check with the same name and leaves the original in place. A fresh, isolated PostgreSQL 16 upgrade failed with `psycopg2.errors.DuplicateObject` on `reconciliation_matches`. The test container was disposable and the migration attempt preceded the PostgreSQL concurrency tests. A fresh SQLite upgrade completed to `20261278_add_risk_rules`. [Original check](../../pesaguard_backend_pipeline/alembic/versions/20260913_add_reconciliation_matches.py#L32) · [Failing revision](../../pesaguard_backend_pipeline/alembic/versions/20261270_auditable_reconciliation_runs.py#L80)

**Resolution.** Replace the existing check before adding the new definition. Verify a fresh PostgreSQL upgrade and an upgrade from the deployed revision against a representative sanitized dataset. The transaction migration can reject incomplete or ambiguous organization backfills, so count and resolve those records in the rehearsal before production rollout. Verify application startup and readiness against the upgraded schema. [Backfill checks](../../pesaguard_backend_pipeline/alembic/versions/20261269_transaction_organization_integrity.py#L42)

### SEC-01 · Production Compose build can include scoped credentials

The production wrapper writes per-service `<service>.env` files under `infra/docker/runtime-env/` in the repository while Compose runs. Git ignores that directory. The Docker ignore rules omit it and exclude filenames beginning with `.env`, which does not match the generated names. Compose uses the repository as a build context and the API and worker Dockerfiles copy that context. A production build through this path can put other services’ scoped credentials in image layers when the builder can read the generated files. Image contents and any historical exposure remain unverified. [Wrapper](../../infra/configure.py#L167) · [Scoped file writer](../../infra/service_env.py#L247) · [Ignore rules](../../.dockerignore#L1) · [Compose build context](../../infra/docker/docker-compose.yml#L279) · [API Dockerfile](../../infra/docker/Dockerfile#L40) · [Worker Dockerfile](../../infra/docker/Dockerfile.worker#L23)

**Resolution.** Generate credentials outside the build context, exclude runtime credential paths in Docker, and narrow Dockerfile copy inputs. Add a build test using synthetic sentinel files. Review provenance for images built through this wrapper and rotate affected credentials if inspection confirms inclusion.

### FIN-01 · Reconciliation evidence can collapse distinct source transactions

Transaction uniqueness allows the same external reference on different source accounts. Reconciliation run persistence uses the tenant, run, and raw `trans_id` to detect an existing result. The results query joins on tenant and raw reference before pairing rows with run items. When a run legitimately includes different source transactions that share a reference, the second result can be treated as a duplicate and a stored outcome can be attached to the wrong run item or counted more than once. The reported amounts and review evidence can therefore disagree with the transactions actually evaluated. [Transaction uniqueness](../../pesaguard_backend_pipeline/models.py#L50) · [Result uniqueness](../../pesaguard_backend_pipeline/models.py#L354) · [Worker duplicate check](../../src/pesaguard/workers/reconciliation/job.py#L229) · [Run results query](../../pesaguard_backend_pipeline/workflow_api.py#L4339)

**Resolution.** Link each new match to the immutable internal transaction ID or run item ID. Use the same key for deduplication, result joins and projections. Backfill only unambiguous historical evidence. Verify distinct outcomes and accurate amount totals for two legitimate sources with the same reference.

### QA-01 · CI integration tests silently skip when enabled

The integration workflow supplies dedicated PostgreSQL, Redis and Kafka opt-ins, but the root test setup deletes environment variables with the `PESAGUARD_` and `REDIS_` prefixes before test modules evaluate their skip conditions. A targeted run with those variables explicitly set produced seven skips, two passing local cases and 15 deselections. This can yield a successful integration job even when the targeted checks never connect. [Root test setup](../../conftest.py#L7) · [Integration job](../../.github/workflows/integration-services.yml#L72)

**Resolution.** Preserve only explicit integration opt-ins in a dedicated harness, with fixture-level validation of disposable endpoints. Require each service job to execute its expected tests and fail on unexpected skips. Update direct PostgreSQL transaction fixtures for required organization relationships. The first concurrency fixture’s raw insert omits `organization_id`, which the new schema makes mandatory. [Concurrency fixture](../../pesaguard_backend_pipeline/tests/test_postgres_concurrency.py#L17) · [Required organization](../../pesaguard_backend_pipeline/alembic/versions/20261269_transaction_organization_integrity.py#L105)

### IAM-01 · Manual-match candidate reads can omit organization scope

The handler scopes by tenant and only applies its organization filter when `organization_id_explicit` is true. The identity layer can resolve a current organization from persisted account context while setting that marker from token claims. On the resulting compatibility path, a tenant member with read permission can reach a tenant-wide query even though their organization is known. The risk concerns pending-payment and transaction evidence across organizations within one tenant. The audit did not observe a deployed disclosure or determine the prevalence of tokens using this path. [Principal construction](../../src/pesaguard/modules/identity/auth_rbac.py#L1499) · [Candidate query](../../src/pesaguard/modules/transactions/presentation/routes.py#L2856) · [Organization-scoped test](../../pesaguard_backend_pipeline/tests/test_transaction_routes.py#L2939)

**Resolution.** Derive the query scope from validated membership. Reserve any intended tenant-wide access for an explicit permission and policy. Verify current and older session types, plus API keys, across two organizations in a single tenant.

### DEL-01 · AWS and tunnel validation fail with the checked-in CI inputs

GitHub Actions and GitLab validate both overlays using `.env.example` without supplying the proxy address and subnet values that the overlays now require. Both commands fail at Compose interpolation. Both passed after supplying synthetic proxy topology values. The required settings are a deployment safeguard and can stay mandatory. [GitHub CI](../../.github/workflows/ci.yml#L106) · [GitLab CI](../../.gitlab-ci.yml#L100) · [Environment template](../../.env.example#L30) · [AWS overlay](../../infra/docker/docker-compose.aws.yml#L1) · [Tunnel overlay](../../infra/docker/docker-compose.tunnel.yml#L1)

**Resolution.** Add a synthetic proxy topology fixture to both CI definitions. Add request-path coverage for the configured trusted peer and forwarding chain.

### DEL-02 · Reconciliation benchmark cannot import the app as invoked by CI

GitHub CI installs the requirements and executes the benchmark as a script without setting the repository root or `src` on its import path. The script inserts the legacy pipeline directory only. The current decision engine imports modules from both package roots. The exact benchmark command failed locally with `ModuleNotFoundError: No module named 'pesaguard_backend_pipeline'`. The baseline job also runs a script extracted from a different checkout, so fixing the current checkout alone would leave that job ambiguous. [Benchmark setup](../../performance/benchmarks/reconciliation.py#L22) · [Workflow](../../.github/workflows/ci.yml#L54)

**Resolution.** Execute the benchmark with explicit import roots for each checkout, and verify both the current and baseline invocations under the same dependency set.

### QA-02 · Authentication fixtures no longer satisfy canonical role constraints

The broad test run’s first five errors shared one cause. An authentication fixture writes the legacy organization membership role `member`, and the current schema accepts only `owner`, `analyst` and `auditor` for organization memberships. Those tests fail during setup before exercising token validation. [Fixture](../../pesaguard_backend_pipeline/tests/test_advanced_features.py#L46) · [Schema constraint](../../pesaguard_backend_pipeline/models.py#L2289)

**Resolution.** Use canonical roles in current-schema fixtures. Test legacy role conversion through the migration path on pre-migration data. Rerun the full suite to triage the distinct failures once the shared setup error is removed.

### API-01 · Manual-match candidate API removes a documented response

The repository’s compatibility checker reports `response_removed` for HTTP 409 on `GET /manual-matching/candidates` when comparing the working-tree contract to the committed contract at `3127402`. The current implementation accepts an internal transaction identifier and returns 404 when the scoped transaction is absent. [Current OpenAPI](../../docs/api/openapi.json#L2954) · [Candidate handler](../../src/pesaguard/modules/transactions/presentation/routes.py#L2828) · [CI contract gate](../../.github/workflows/ci.yml#L130)

**Resolution.** Confirm the compatibility promise with dashboard and API consumers. Preserve and test the previous behavior during transition, or coordinate and record an approved contract change.

### DATA-01 · Report download signatures can exceed artifact expiry

The endpoint reports and audits the earlier of artifact expiry and the normal link lifetime. The R2 signer always receives the full 300 seconds. A link issued near artifact expiry can remain valid beyond the advertised cutoff while the object is still present. [Download handler](../../pesaguard_backend_pipeline/workflow_api.py#L4451) · [Signer](../../pesaguard_backend_pipeline/report_exports.py#L86) · [Expiry cleanup](../../pesaguard_backend_pipeline/report_exports.py#L97)

**Resolution.** Calculate the remaining lifetime once and pass the bounded TTL into the signer. Verify the signed lifetime and returned expiry against the same clock.

### DATA-02 · Risk-rule rollback deletes tenant rule definitions

The latest migration’s downgrade deletes every `risk_rule` workflow record before reinstating the old check constraints. It does not preserve the rules for a subsequent roll-forward. [Risk-rule downgrade](../../pesaguard_backend_pipeline/alembic/versions/20261278_add_risk_rules.py#L26)

**Resolution.** Define a lossless rollback procedure using a verified backup, reversible archive, or forward recovery. Include rule configuration and associated histories in the rehearsal.

### DATA-03 · Monetary risk threshold uses binary float

The cumulative subthreshold rule converts the threshold and monetary inputs to floats and compares the unrounded sum to the threshold. Borderline transactions can therefore be classified differently from an exact minor-unit sum. This affects risk review signals. The scoring path shown here does not post settlement. [Cumulative risk rule](../../src/pesaguard/modules/risk/engine.py#L127)

**Resolution.** Compare and sum fixed-precision amounts, with an explicit currency policy and boundary tests. Dimensionless risk weights and scores can remain floats.

### ARCH-01 · Canonical architecture guard fails

The guard reports a bare `logging_utils` import in the M-Pesa callback inbox and an import cycle involving `pesaguard.modules.identity.otp`. The checker walks static imports, including imports inside functions, so the cycle finding is a structural violation. It does not establish a startup failure. The dashboard, advanced auth and workflow modules remain large route and policy concentrations. [Architecture guard](../../scripts/check_architecture.py#L65) · [Callback inbox import](../../src/pesaguard/modules/transactions/application/mpesa_callback_inbox.py#L25) · [OTP import](../../src/pesaguard/modules/identity/otp.py#L16) · [Previous verification baseline](../../docs/architecture/FINAL_RESTRUCTURING_STATUS.md#L1)

**Resolution.** Resolve the import boundaries, validate fresh interpreter imports through canonical and legacy entry points, and add the repository architecture guard to normal CI. Move policy and persistence out of central HTTP modules incrementally with contract tests.

### REL-01 · Published package workflow and package layout disagree with runtime

The PyPI workflow falls back to four test dependencies because the repository-root `requirements.txt` is absent. The project metadata discovers packages only under `src` and declares no runtime dependencies. The ASGI composition imports `pesaguard_backend_pipeline` from outside that directory. The source-based container packaging and the wheel therefore have different runtime inputs. [PyPI workflow](../../.github/workflows/python-publish.yml#L22) · [Package metadata](../../pyproject.toml#L5) · [ASGI imports](../../src/pesaguard/main.py#L5) · [Runtime dependencies](../../pesaguard_backend_pipeline/requirements.txt#L1)

**Resolution.** Decide whether the wheel is a supported delivery artifact. If it is, package the runtime and declare its dependencies, then build, install and smoke-test it in a clean environment before publishing.

### PERF-01 · Report creation performs storage I/O within the HTTP request

Report creation loads bounded datasets, serializes a CSV and uploads to R2 before the final report record is persisted. Provider delay occupies the request worker and holds the database session open during artifact generation. The handler attempts cleanup on known failures. Process interruption between upload and persistence can still leave an object without a report record. [Synchronous report generation](../../pesaguard_backend_pipeline/workflow_api.py#L2198) · [Artifact writer](../../pesaguard_backend_pipeline/report_exports.py#L31)

**Resolution.** Record an idempotent queued run before upload, use the run ID as a stable object key, and finalize it in a bounded worker. Test storage timeouts, retries and orphan recovery.

The dashboard workflow contract still describes report runs as JSON-only even though the current HTTP path creates a CSV and exposes a download endpoint. Update the documentation for on-demand runs and clarify the separate behavior of scheduled reports. [Dashboard contract](../dashboard/WORKFLOW_API_CONTRACT.md#L15) · [Download endpoint](../../pesaguard_backend_pipeline/workflow_api.py#L4451)

### REL-02 · Working-tree migrations and modules are missing from the Git revision

This audit’s local Alembic head depends on 26 untracked revisions. Several imported modules and their tests are also untracked. CI and deployment jobs use checked-out revisions, so their results cannot certify a local tree with these files missing from Git. [First local revision](../../pesaguard_backend_pipeline/alembic/versions/20261257_expand_org_invitation_roles.py#L7) · [Current local head](../../pesaguard_backend_pipeline/alembic/versions/20261278_add_risk_rules.py#L6) · [One new imported route module](../../pesaguard_backend_pipeline/api/dashboard_app.py#L72)

**Resolution.** Review and commit a complete candidate, then rebuild and rerun the release gates from a clean checkout with the recorded commit and image digest.

## Controls observed and evidence gaps

The repository’s inventory generators identified 141 canonical Python files, 635 legacy Python files, 20 supporting Python files and 973 resolved static import edges. They found 38 route-bearing source files, 12 Compose definitions and six systemd units. These inventories describe source and configuration. Dynamic routes and deployed processes require runtime evidence. [Source inventory generator](../../scripts/generate_api_inventory.py) · [Route and deployment inventory generator](../../scripts/generate_api_route_inventory.py)

| Domain | Controls observed | Remaining evidence for release |
|---|---|---|
| Architecture and API | FastAPI composition preserves compatibility entry points and mounts Flask auth, dashboard, and webhook apps. Separate liveness and readiness endpoints exist. | Fresh image boot, both webhook ingress paths, proxy behavior, and verified client contract. |
| Identity and organization | Canonical roles, session-backed platform MFA, OTP hashing and organization membership checks exist. | Prove legacy-session and API-key scoping across organizations and lifecycle transitions on PostgreSQL. |
| M-Pesa, ingestion and workers | Explicit trusted-proxy checks, callback inbox, durable transaction outbox, bounded import processing, and a shared R2 adapter exist. | Verify stored/replayed callbacks, duplicate deliveries, worker interruption, and drain/recovery with PostgreSQL, Redis, Kafka and isolated provider fixtures. |
| Reconciliation and expected payments | Fixed-precision transaction amounts, organization-aware uniqueness, and evidence-backed expected-payment allocations exist. | Verify exact transaction identity across results, allocations, risk and audit, including simultaneous writers. |
| Reporting, data and privacy | Report CSV sanitization, private artifacts, scoped keys, expiry tracking, audit records and lifecycle workflows exist. | Verify signed expiry, object deletion and legal-hold behavior, and measure export and worker load. |
| Security and supply chain | Non-root container images, scoped service configuration, secret scanner and dependency auditor definitions exist. | Current secret and dependency scan results, clean build context, package provenance, and live role/secret configuration. |
| Operations and recovery | Compose overlays, Render staging Blueprint, health checks, metrics, alerts, backup and restore tooling exist. | Prove the release digest on staging, readiness under dependency loss, alert delivery, and a recorded restore with measured RPO/RTO. |

Relevant design references include the [system invariants](../../docs/architecture/SYSTEM_INVARIANTS.md), [canonical entry point](../../docs/architecture/CANONICAL_APPLICATION_ENTRYPOINT.md), [tenant and platform boundary](../adr/0004-tenant-and-platform-administrator-boundary.md), [expected-payment design](../adr/0005-expected-payment-evidence-allocations.md), and [production certification history](../operations/PRODUCTION_CERTIFICATION.md).

## Verification record

| Check | Result |
|---|---|
| `git diff --check` and configured Ruff checks | Passed. Ruff is configured for fatal syntax and undefined-name rules. |
| `python -m pip check` | Passed against the existing Python 3.12.16 virtual environment. |
| `python scripts/check_architecture.py` | Failed on the callback inbox import and OTP cycle. |
| `python -m alembic heads` | One local head, `20261278_add_risk_rules`. |
| SQLite fresh upgrade | Passed with a temporary database and synthetic configuration. |
| PostgreSQL 16 fresh upgrade | Failed at `20261270_auditable_reconciliation_runs` with duplicate check constraint. Concurrency tests could not run against the upgraded schema. |
| Focused tests | 51 passed across expected payments, migrations, request security, reporting worker and OpenAPI. A later check of cumulative risk and manual-match candidates passed five tests. The isolated admin control-plane module passed 14 tests. |
| Broad suite, first-error diagnostic | 41 passed and five setup errors before the configured error limit. All five errors came from the obsolete membership fixture. |
| Integration opt-in check | Seven targeted service cases skipped even with opt-ins present. Two local cases passed. |
| OpenAPI compatibility | Failed on one removed HTTP response relative to `HEAD`. |
| Docker Compose interpolation | Base, full and staging passed. AWS and tunnel failed with CI inputs and passed with synthetic proxy IPs and subnets. The production overlay parsed with synthetic placeholders and empty per-service env fixtures. |
| Synthetic reconciliation benchmark | Failed as invoked by CI. With explicit import roots, all 500 synthetic transactions matched across 10 tenants. In-process decision p95 was 0.344 ms. This measured matching logic alone. |
| Full local suite | Collected 2,032 tests. The broad run displayed the 100% progress marker and reported failures and errors. The command exited at its time limit before pytest printed a final summary. The first-error diagnostic above provides a reproducible subset. |

The audit used code and configuration inspection, the available virtual environment, a disposable SQLite file, and a disposable PostgreSQL 16 container. Hosted workloads, linked cloud accounts, live provider traffic, representative production data, historical image layers, current CVE and secret-scan results, sustained load and restore timing were outside the available evidence. No production services or data were changed.

The core local checks can be repeated from the repository root with Python 3.12 and the repository development dependencies:

```bash
git diff --check
ruff check .
python scripts/check_architecture.py
python -m alembic heads
python -m pytest -p no:cacheprovider -q -ra --tb=short tests pesaguard_backend_pipeline/tests infra/tests
```

Use disposable databases and test credentials for Alembic upgrades. The compatibility check compares the committed contract from `git show HEAD:docs/api/openapi.json` with `docs/api/openapi.json` using the repository comparator. [Comparator](../../pesaguard_backend_pipeline/schema_compatibility.py)

## Release sequence from the original audit

1. Fix the PostgreSQL migration and verify both a fresh schema and a sanitized upgrade from the deployed revision. Run a restore rehearsal before schema promotion.
2. Close the container build-context gap. Check provenance for existing images built with the production wrapper.
3. Fix reconciliation’s transaction identity and close the organization-scope compatibility path. Verify distinct sources, concurrent writers and legacy credentials.
4. Make CI enforce the actual integration executions, supply the Compose fixtures, and resolve the API contract break.
5. Use a reviewed commit and immutable digest to deploy to staging. Record service readiness, webhook replay, import and export recovery, audit events, alert delivery, and observed rollback or forward recovery before approval.

## Remediation verification

The entries above record the original audit. This section tracks subsequent changes in the working tree.

| Findings | Changes and verification |
|---|---|
| PG-01, FIN-01 | The reconciliation migration replaces the existing PostgreSQL constraint and links evidence to immutable transaction records. A populated SQLite upgrade linked only uniquely attributable historical results and preserved append-only enforcement. The PostgreSQL 16 upgrade and seven concurrency tests passed, including duplicate references on distinct source accounts. Reconciliation quality findings and dashboard aggregates use source-record identity. |
| SEC-01 | The Compose wrapper generates private environment files outside the Docker context. Both Dockerfiles copy explicit runtime paths. A Docker build excluded a synthetic scoped credential file. The API and worker images built locally, and the API image imported its ASGI app and bundled OpenAPI contract. |
| QA-01 | The integration test setup preserves explicit service opt-ins. CI requires selected integration tests to execute without skips. The shared Redis test and four Kafka and Redpanda tests passed using disposable services. |
| IAM-01, API-01 | Manual matching derives organization scope from the verified principal and filters both transactions and ledger imports. Legacy sessions with a validated organization use the same scope. The API returns and documents HTTP 409 when the scope cannot be resolved. Exact authorization policies cover M-Pesa configuration. Dashboard analytics and search use persisted transaction ownership, with ambiguous legacy evidence excluded from organization-scoped results. The OpenAPI compatibility gate passes against the audited commit. |
| DEL-01, DEL-02 | AWS and tunnel Compose CI checks have synthetic proxy values and pass locally. The reconciliation benchmark resolves both package roots and completes without a preset import path. The baseline workflow sets paths for its own checkout. |
| DATA-01, DATA-02, DATA-03 | Download signing uses the remaining artifact lifetime. Risk-rule rollback stops before removing incompatible records, and the risk engine uses decimal arithmetic for monetary comparisons and currency-specific aggregation. |
| ARCH-01 | The callback inbox uses a package-qualified import. Credential invalidation moves out of the worker dependency cycle. The architecture guard passes and runs in GitHub Actions and GitLab CI. |
| QA-02 | Authentication, readiness, and financial fixtures now exercise canonical roles, verified service configuration, and organization constraints. The first full run recorded 1,900 passes, 97 failures, 24 skips, and 16 setup errors. Subsequent runs reached 1,981 passes and 35 failures, then 2,015 passes and one failure. The final full run completed with 2,016 passes, 25 skips, three warnings, two passing subtests, and zero failures or setup errors. |
| PERF-01 | Report creation persists an idempotent queued run and responds before uploading. The scheduler wakes the RQ worker for CSV generation and artifact cleanup. Clients poll for completion before requesting a download. [Dashboard workflow contract](../dashboard/WORKFLOW_API_CONTRACT.md) |
| REL-01 | The wheel includes both runtime packages, the API contracts and runtime data files. Its metadata declares the same dependencies as the container. An isolated installed-wheel smoke check passed. |
| REL-02 | A reviewed Git candidate and staging run remain open. The final working-tree inventory included 235 tracked changes and 55 untracked paths. The audit includes pre-existing worktree edits, and hosted release gates require a committed revision. |

The final local run used `tests`, `pesaguard_backend_pipeline/tests`, and `infra/tests`. The 25 skips comprised 13 contracts for a retired communications frontend, two hosted-stack checks, and 10 opt-in service cases. Those 10 service cases passed in separate PostgreSQL, Redis, and Kafka runs against disposable services. The live service runs recorded 12 total passes, including two supporting Kafka tests.

The local Render Blueprint passes validation against Render's public schema. Existing hosted services require the staging audit signing key to be provisioned before exercising signed writes. Hosted provider checks, recovery drills, and staging and production promotion remain release gates.

The disposable PostgreSQL 16 restore rehearsal used a full schema and one synthetic transaction. A custom-format dump restored to a separate database in 2.44 seconds, including checks of the migration revision, transaction amount and currency, and the append-only deletion guard. Production-sized downtime and recovery point still require measurement with a representative backup.

The local advisory check queried PyPI for the pinned runtime lockfile export and reported no known vulnerabilities for the scanned versions. A redacted Gitleaks scan reported 19 matches in tracked and unignored source and 38 matches across 1,852 commits. The hits were concentrated in test fixtures, CI configuration, and documentation. Confirm the historical sample values against the deployment secret inventory and scan prior production image layers before clearing SEC-01. [Gitleaks release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)

The follow-up review also restricted global revocation to platform administrators with a verified MFA session and enforced tenant checks on user revocation. Developer API key verification now checks the signed bridge’s external organization, project, and environment against the persisted tenant partition. Provisioning preserves unique evidence numbers across retry cycles while keeping the retry limit per cycle. Reconciliation reads versioned transaction envelopes and seeks back to a failed Kafka offset before continuing that partition.

## Remaining release gates

1. Review the existing working-tree changes and commit a release candidate. Build its images from a clean checkout and record the commit and image digests.
2. Rehearse the database upgrade and recovery with a representative sanitized backup from the deployed revision. Record the duration and recovery point. Verify runtime roles and signing key configuration.
3. Verify deployed readiness, provider callback replay, notification and alert delivery, import recovery, and R2 export and expiry on staging against the recorded image digests.
4. Reconcile the secret scan against historical deployment configuration and inspect image layers built before the build-context fix.

## Hosted staging check

In the user-confirmed Render workspace, the visible staging API is `pesaguard-api-staging`, a free Docker web service on branch `fix/onboarding-daraja-integration`. Render marks deploy `dep-dbri5a0ae00c73fo7vg0` live at commit `4563eb8946a9b1a0a60563dcccde778ebbd88534` since November 13, 2026 UTC. This deployed branch and the audited Git reference diverge by 18 and 237 commits respectively. The staging reconciliation, RQ and scheduler names declared by the current Blueprint were absent from the confirmed workspace's service inventory. [Render staging service](https://dashboard.render.com/web/srv-dbri2luc6qcc73dvo410) · [Repository Blueprint](../../render.yaml)

On December 7 at 01:22 Africa/Nairobi, the staging service returned HTTP 200 from its configured `/livez` probe and HTTP 503 from the deployed revision's `/health` dependency check. PostgreSQL reported OK, Redis and Kafka reported failures, and Daraja reported degraded. `/readyz` returned HTTP 404. Six Kafka broker connection errors appeared in the latest 30 staging application log entries. Deployment of the remediated worktree and its hosted verification remain open. [Staging readiness endpoint](https://pesaguard-api-staging.onrender.com/health) · [Render health-check reference](https://render.com/docs/health-checks)
