# Tenant workflow API contract

This contract describes the additive workflow endpoints introduced for the tenant dashboard. Every route is tenant-scoped using the authenticated principal; client-supplied tenant IDs are ignored. Collection responses use `{ items, page, per_page, total }`. Detail responses use `{ item }`. Mutations use JSON and return persisted records; the UI must never substitute fixtures when a request fails.

## Collections

| Capability | Collection | Permissions | Behavior |
|---|---|---|---|
| Reconciliation run requests | `/api/v1/reconciliation-runs` | `read:discrepancies`, `write:discrepancies` | Stores run requests and lifecycle status; does not execute settlement or ledger posting. |
| Matching rule definitions | `/api/v1/matching-rules` | `read:discrepancies`, `write:discrepancies` | Stores versioned configuration; the reconciliation consumer applies exactly one applicable tenant rule and records a rule snapshot. Ambiguous or unavailable rule configuration fails closed. |
| Data-quality findings | `/api/v1/data-quality-findings` | `read:discrepancies`, `write:discrepancies` | Persists findings and triage status; no synthetic quality scores. |
| Reconciliation schedules | `/api/v1/reconciliation-schedules` | `read:discrepancies`, `write:discrepancies` | Persists cadence/timezone/enabled state. The deployed scheduler creates queued runs and processes pending tenant transactions through the existing reconciliation path. Missing ledger connectors and invalid run configuration fail the run instead of fabricating matches. |
| Settlement review records | `/api/v1/settlement-reviews` | `read:discrepancies`, `write:discrepancies` | Review records only; never initiates, confirms, approves, or executes settlements. Supported review states do not include `approved`. |
| Refund/reversal review requests | `/api/v1/refund-reversal-requests` | `read:discrepancies`, `write:discrepancies` | Review queue only; provider commands, refunds, reversals, transfers, disbursement approvals and ledger writes are explicitly excluded. Supported review states do not include `approved`. |
| Report definitions | `/api/v1/report-definitions` | `read:analytics`, `write:settings` | Stores supported report definitions and schedule metadata. The workflow scheduler executes due definitions as bounded persisted-data JSON summaries; scheduled email delivery and downloadable artifacts are not implemented. |
| Report runs | `/api/v1/report-runs` | `read:analytics`, `generate:reports` | Queues an organization-scoped CSV for transactions, discrepancies or a reconciliation summary. Poll the report run for completion, then request its short-lived download link. |
| Fraud investigation cases | `/api/v1/fraud-investigations` | `read:discrepancies`, `write:discrepancies` | Persists investigation state and evidence metadata. It does not block payments or treat a risk flag as proof of fraud. |
| Privacy requests | `/api/v1/privacy-requests` | `read:settings`, `write:settings` | Registers access/export/correction/deletion requests. Deletion/export execution remains a separately authorized workflow; requests cannot be marked completed through the generic update route. |
| Support cases | `/api/v1/support-cases` | `read:settings`, `write:settings` | Tenant-scoped draft → optional attachments → review → submit flow. Submission assigns the support reference and queues a support notification; status changes are restricted to the platform-admin queue. |

Each collection supports `GET` and `POST`; each `/<record_id>` route supports tenant-scoped `GET` and `PATCH`, except support cases whose `PATCH` is draft-only. Matching rules additionally support `DELETE`, implemented as an auditable soft-disable (`status=disabled`) rather than physical deletion. List parameters: `page` (minimum 1), `per_page` (1–100), `status` (comma-separated validated statuses), and `q` (title search). Updates accept optional `version`; mismatches return HTTP 409.

## Data quality findings

- `GET /api/v1/data-quality-findings` supports `q`, `status`, `severity`, `source`, `date_from`, `date_to`, `sort_by`, and `sort_order`. Dates are inclusive calendar dates in the active organization's configured `settings.time_zone`; the response includes `time_zone` so clients can label the boundary accurately. If the tenant-wide request has no single organization scope, or no valid configured zone is available, the API uses `Africa/Nairobi`.
- `source` filters `payload.source_name`, the financial source label. `payload.finding_origin` and `payload.source` describe how a finding was recorded or detected and must not be presented as the financial source.
- `GET /api/v1/data-quality-findings/summary` returns persisted counts by supported lifecycle group, distinct `source_name` options, the most recently updated finding timestamp, and the effective `time_zone`. It is independent of list pagination and remains tenant/organization scoped.
- `GET /api/v1/data-quality-findings/<record_id>/history` returns paginated, actor-redacted audit events after verifying the finding is in scope. It does not expose raw audit payloads or actor identifiers.
- Findings use `open`, `triage`, `in_progress`, `resolved`, and `closed`. `closed` is terminal; `resolved` can only transition to `closed`. Sensitive findings may require an independent organization-owner review and a 10–1,000 character reason. Create and update operations persist audit history through the existing workflow API; no schema migration is required for these routes.

## Support request lifecycle

- `POST /api/v1/support-cases` creates a draft with `title`, `description`, and `payload.category` / `payload.request_type`. The only accepted initial status is `draft`; references, submission timestamps, and attachment metadata are server-managed.
- `PATCH /api/v1/support-cases/<record_id>` updates draft details only and requires all four detail fields. Submitted requests cannot be edited by tenants.
- `POST /api/v1/support-cases/<record_id>/attachments` accepts multipart fields `file` and UUID `upload_id`. Up to five PDF, JPEG, or PNG files are accepted, each at most 10 MiB. File extension, declared MIME type, and file signature are checked. Objects are private in Cloudflare R2; tenant downloads use `GET /api/v1/support-cases/<record_id>/attachments/<attachment_id>`.
- `POST /api/v1/support-cases/<record_id>/submit` assigns a `PG-SUP-<year>-<10 uppercase hex>` reference and moves the draft to `open`. Replaying submission for an already-open request returns its existing record. A configured support recipient is required; the notification is queued through the communications outbox, which indicates queue acceptance, not final email delivery.
- Platform-wide queue and review routes are `GET /api/v1/admin/support-cases`, `PATCH /api/v1/admin/support-cases/<record_id>`, and `GET /api/v1/admin/support-cases/<record_id>/attachments/<attachment_id>`. They require both the `platform-admin` role and `manage:all_tenants`; tenant admins alone are not authorized. Status updates require the current `version` and follow the support-case transition map.

Production requires the shared private R2 bucket configuration on every API instance that serves uploads/downloads and a support recipient configured with `SUPPORT_NOTIFICATION_EMAIL` or `PESAGUARD_SUPPORT_RECIPIENT`. The existing `20261018_tenant_workflows` migration must be applied before deployment. Configure the mail outbox/provider independently and verify provider delivery in the target environment; automated tests only verify queue behavior.

Fraud investigation evidence is append-only through `POST /api/v1/fraud-investigations/<record_id>/evidence` with `{ "evidence": { "type": "...", ... } }`. Evidence entries are tenant-scoped, stamped with actor/time, capped at 100 per case, and reject raw payment payloads and credential/phone fields.

Investigator assignment uses `POST /api/v1/fraud-investigations/<record_id>/assignment` with `{ "investigator_user_id": "...", "version": 1 }`. The target must be an active, verified investigator authorized by a risk-investigator/compliance/security role or investigation permission in the same tenant; cross-tenant and unverified targets are indistinguishable from missing users. The server owns assignment metadata in the case payload, and generic payload updates cannot set or overwrite it. Assignment and reassignment audit records and catalog-email outbox entries commit with the case mutation. Repeating assignment to the current investigator is idempotent. Reassignment notifies the new and previous investigator only if each remains active, verified, and authorized.

## Investigation workspace reads

The workspace uses `read:discrepancies` and requires one active organization scope. These endpoints return private, non-cacheable data and hide cases outside that organization:

- `GET /api/v1/fraud-investigations` supports `page`, `per_page`, `status`, and `q`, plus `date_from` / `date_to` (`YYYY-MM-DD`), `assigned_to=me|unassigned`, `investigator_id`, `severity`, `category`, `sort_by`, and `sort_order`. Search includes the case ID/title/description/status and linked transaction or assessment identifiers, receipt numbers, and transaction references. Categories are persisted risk-engine rule codes; severity is the linked assessment's risk level. Supported sort fields are `created_at`, `updated_at`, `title`, `status`, and `severity`. The response enriches each case only with organization-scoped transaction, assessment, investigator, and reconciliation status data. Evidence contents are omitted from list records.
- `GET /api/v1/fraud-investigations/summary` returns counts by supported case status, linked risk severity/category counts, 30-day case volume, and recorded resolution outcomes. Average resolution time is `null` because the service does not currently calculate it.
- `GET /api/v1/fraud-investigations/investigators` returns active organization members that pass the existing verified-account authorization checks.
- `GET /api/v1/fraud-investigations/<record_id>/context` returns the linked transaction, persisted risk assessment, and referenced reconciliation exceptions. Transaction details are rechecked against both tenant and organization ownership. Rule explanations and score calculation basis are returned only for the current risk-engine model version; older or unknown versions remain unexplained.
- `GET /api/v1/fraud-investigations/<record_id>/timeline` reads the append-only audit history with `page` and `per_page` pagination (maximum 100 entries per page), ordered chronologically within each page.

Supported case statuses are `open`, `triage`, `in_progress`, `needs_information`, `resolved`, and `closed`. Resolution requires a supported `resolution_outcome` and a transition reason; outcomes are `legitimate_activity`, `data_quality_issue`, `reconciliation_discrepancy`, `policy_violation`, `inconclusive`, and `other`. Escalation/reopening lifecycle states and evidence file uploads are not currently supported.

Investigation-created notices go only to verified, authorized tenant risk recipients. Status transitions emit a generic update notice, and moving a case to `resolved` emits the resolution notice. Free-text-only edits and case evidence additions do not email; case titles, descriptions, and evidence are not included in these notices. These responses confirm durable queueing only, not provider delivery.

## Common record shape

```json
{
  "title": "Review missing ledger reference",
  "description": "Optional reviewer context",
  "payload": { "finding_code": "LEDGER_REF_MISSING" }
}
```

Every record contains server-assigned `id`, `tenant_id`, `domain`, `status`, `created_by`, `updated_by`, `version`, `created_at`, and `updated_at`. The server never trusts a tenant ID from request JSON.

## Production gates and known limitations

- Apply Alembic revision `20261018_tenant_workflows` (`pesaguard_backend_pipeline/alembic/versions/20261018_tenant_workflow_records.py`) through the approved migration runner before deploying this code. The SQL file under `sql/migrations/` is a reference equivalent. Do not use `Base.metadata.create_all()` as a production migration strategy.
- Run the focused workflow tests and the full backend suite; validate tenant-isolation and permission behavior against PostgreSQL in staging.
- The workflow scheduler wakes the RQ worker for on-demand exports and artifact cleanup. Configure the RQ worker with the private R2 bucket used by the API. Scheduled summaries continue to use persisted JSON and can send the supported opt-in email digest.
- For on-demand runs, send an `Idempotency-Key` to allow safe submission retries. The server returns `201` with a queued record. Poll `GET /api/v1/report-runs/{id}` and follow the download endpoint when the run completes.
- Matching rules are consumed by the reconciliation pipeline when exactly one applicable tenant rule is active. Ambiguous or unavailable rule configuration blocks automatic matching; operator dry-run/rollback and full production evaluation remain release gates.
- Settlement/refund/reversal endpoints are review-only and cannot move funds.
- Privacy requests do not directly delete/export personal data; the execution workflow and audit evidence must be separately implemented and approved.
- Route registration does not imply production readiness. CI, migrations, staging smoke tests and the deployed OpenAPI snapshot must pass before release.
