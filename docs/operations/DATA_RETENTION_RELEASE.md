# Data retention review and release gates

Status: engineering workflow only. This is not a signed schedule, a published promise, a filing, or evidence that production deletes data. [Kenya's Data Protection (General) Regulations, regulation 19](https://www.odpc.go.ke/wp-content/uploads/2024/03/THE-DATA-PROTECTION-GENERAL-REGULATIONS-2021-1.pdf#page=13) require a purpose-based schedule, periodic review, and action when continued retention is no longer needed.

## Evidence required before enabling any deletion

In a restricted release record, enter one row per data class and copy: responsible operator or controller/processor roles, owner, purpose/lawful basis, precise start event and duration, review cadence, action on expiry, active holds, deployment/bucket location, vendor/region and any transfer safeguards, backup/restore behavior, last verification date, and approval reference. Never place customer records, attachments, secrets, or private provider paperwork in a PR.

Inventory onboarding drafts and evidence (including replaced files and abandoned applications); invites, accounts, agreements and security tokens; transaction records, raw payloads, idempotency ledger and reports; audit, delivery history and marketing preferences; caches, Kafka, metrics/logs, replicas, backups and all external providers. An opt-out is a suppression control, not proof of erasure. Browser draft time limits are not an API/database retention period. Obtain a documented restore test and prevent restored data from silently outliving an approved schedule. A legal hold overrides normal expiry.

Before approving public or in-app legal text, confirm the exact operator and contact address against its registration record; confirm its Kenya ODPC controller/processor status or documented applicability decision; check the terms, privacy notice versions and signup evidence contract; verify provider purposes, regions, transfer safeguards and contracts; verify actual enabled payment scope with the provider and counsel. Do not substitute default days or brand names for deployment evidence. Keep signup enforcement and marketing disabled until their specific approvals are recorded. No regulator submission is made by this workflow.

## Read-only preview

Run from the repository root on a synthetic database first. Load an explicit process environment using the deployment's approved mechanism. Do not copy production credentials into a PR environment. A preview database account should be read-only; on PostgreSQL the transaction is also explicitly read-only and repeatable-read. Omitting the tenant gives aggregate review only. Set the intended tenant and the effective retention windows from the approved schedule; defaults are not recommendations.

```sh
python pesaguard_backend_pipeline/retention_cleanup.py --dry-run --tenant-id synthetic-tenant
```

The JSON contains the plan fingerprint, windows, UTC cutoffs, and per-category counts, not individual personal records. `aged` counts rows with the relevant timestamp before the cutoff; missing completion timestamps never qualify. Review held and eligible counts separately. The report covers only the named SQL tables. It does not inventory object storage, logs, attachments, archives, backups, analytics, or external systems.

## Non-production apply only after verified approvals

Production supports read-only preview only. The utility rejects apply in production even if the flag and approval file are present. Apply requires an explicit, consistent `PESAGUARD_ENVIRONMENT` of `development`, `test`, or `staging` (PostgreSQL required in staging). Use only fresh isolated synthetic fixtures for QA. Enabling any real production deletion would require a separately reviewed implementation and policy approval.

1. Approve the tenant, endpoint, database role, reviewed windows, eligible categories, batch cap and expiry in the release record. Use the same role/endpoint/configuration for a fresh scoped preview, while keeping apply disabled; store the report privately. Confirm an approved restore path before enabling apply.
2. The release operator can create a protected JSON file outside source control. Set `fingerprint` to the exact fresh preview value, `reference` to the internal approval record ID, `expires_at` to an approved UTC ISO-8601 instant no more than seven days ahead, and `categories` to the approved subset of `dead_letters`, `transaction_outbox`, and `reconciliation_outbox`. A file is a guardrail, not a signature or an authorization system. Restrict access to it and to the separate database credentials.
3. Use a dedicated job or manual terminal scoped to the tenant, with only the table access needed and `PESAGUARD_ENVIRONMENT` explicitly set. PostgreSQL needs SELECT on the review tables, DELETE on approved targets, and sufficient rights to lock the hold table; confirm those grants in staging rather than run as database owner. Only after approval, set `PESAGUARD_RETENTION_APPLY_ENABLED=true` in that one scoped process and pass `--apply --tenant-id ... --approval-file ...`. Do not add this flag to deployed defaults or schedule the apply command yet.
4. Delete no more than one capped batch in each approved category per invocation. A live hold blocks the entire tenant's operational cleanup where record payloads may contain embedded references. Published state and completion timestamps are rechecked in the delete. Save the committed receipt, compare counts with the scoped preview, and turn off apply. Rerun only if the recorded approval covers it; the same file can technically allow repeated batches until it expires. Stop on a mismatch or error. No audit rows are deleted.
5. Transaction archives, idempotency ledgers, discrepancies and audit remain review-only. Verify archive integrity/recoverability, ingest replay windows, linked records, and policy before implementing separate expiry controls for these categories. Do not interpret a zero count as data absence or regulatory compliance.

## Order of releases

1. Ship the isolated public claims/demo-asset hotfix only after deployment approval; verify the actual origin and cache topology, purge precisely, and confirm retired URLs at the edge. Do not substitute the larger public redesign.
2. Validate the API payment safety guard independently using synthetic callbacks and provider stubs; leave production initiation disabled. Review the docs disclosures independently.
3. Verify the exact API, App, Admin and Public draft heads together in an isolated environment, with fresh synthetic accounts, a real Redis/PostgreSQL equivalent, and captured test email. Exercise self-service, staff-assisted review, correction, application gating, invitation expiry/revocation, MFA/session expiry, and successful activation CTAs. Keep Google disabled, and no provider callbacks or staff messages to real users.
4. Before merge, record the exact heads and test evidence. After a separate deployment approval, repeat a staged smoke test against actual deployment configuration. Do not turn on marketing, mandatory versioned signup acceptance, or retention deletion merely because a PR merged. Treat each as a separate, evidenced activation.
