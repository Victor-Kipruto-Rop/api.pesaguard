# Staging release preparation — December 7, 2026

Status: candidate inventoried; commit review and hosted release remain open.

## Candidate boundary

Base: `312740255c139ebae825afb86be2e797ce1a63c5`, branch `chore/pre-restructure-snapshot`.
The accompanying [manifest](release-candidate-2026-12-07.json) records SHA-256 hashes for 235 modified tracked files and 55 untracked files before these preparation documents were created. It is an inventory, not approval of every change. It includes pre-existing work and audit remediation; Git alone cannot reliably attribute overlapping edits to their authors.

The candidate includes 28 untracked Alembic files, including branch merges and revisions through `20261280_reconciliation_transaction_records`. Selecting the final migration alone would omit its prerequisites. New runtime modules likewise depend on changed models, routes, policies and package configuration.

Review the complete working-tree delta as one integrated candidate before deciding whether to split commits. Do not selectively remove earlier work based on filename attribution. Required review areas, in dependency order:

1. Organization identity, roles, access requests and lifecycle schema and authorization.
2. Transaction identity, ingestion, expected payments, reconciliation and risk schema and workers.
3. Communications, onboarding jobs, reporting and storage lifecycle.
4. Packaging, deployment configuration, CI, contracts and regression evidence.

Include all required new source and migration files. Keep local credentials, runtime environment files, temporary databases and audit tooling out of the candidate. Include the audit and preparation documents as release evidence.

## Evidence and limits

The prior full local run records 2,016 passes, 25 skips, three warnings and two passing subtests in 727.65 seconds. Its log remains at `/tmp/pesaguard-audit.ttPqTH/fix-full.log`. Separate service checks are documented in the [audit](api-current-state-audit-2026-12-07.md). This preparation did not repeat the suite. `git diff --check` passed during preparation. The manifest does not prove that every byte is identical to the earlier tested tree, because no test-time hash manifest was recorded.

After review, create a release commit and run required gates from its clean checkout. Record the commit, built API/worker image digests, dependency scan, migration head, test results and actual skips. Any further code edits require appropriate regression checks.

## Staging configuration decision

The last observed hosted API is `pesaguard-api-staging` on `fix/onboarding-daraja-integration`; the Blueprint declares `pesaguard-staging-api` and companion workers. These names identify different resources. Applying the Blueprint may create a separate stack rather than repair the existing service. It also specifies paid database, Redis, broker and worker plans. A concrete resource inventory and cost review must precede provisioning.

The previously observed deployed commit is `4563eb8946a9b1a0a60563dcccde778ebbd88534`; health returned 503 with Redis and Kafka failures. Recheck live state immediately before rollout. Do not treat its liveness response as release readiness.

## Execution sequence

1. Complete candidate review, resolve findings, and commit the complete source plus migration chain.
2. Build and verify from a clean checkout; record immutable image digests.
3. Identify whether to reuse the existing staging resources or provision the Blueprint stack. Enumerate concrete resource changes and costs before hosted mutation. Confirm staging secrets by presence and scope without publishing values.
4. Obtain a representative sanitized backup from the deployed schema; rehearse upgrade and restore in isolation. Record elapsed recovery time and data invariants. The prior single-row synthetic restore is insufficient for this gate.
5. Deploy the reviewed images and migration sequence to the agreed staging resources. Verify dependency readiness and every required worker.
6. Exercise callback replay, tenant isolation, import recovery, queued report export/expiry, notification and alert delivery. Record evidence against the deployed revision and image digests.
7. Assess production promotion only after the staging and recovery gates pass.

No commit, push, resource provisioning, migration of hosted data or deployment was performed during this inventory step.
