# Developer Portal Finance bridge

This release provides read-only production reconciliation decisions, a scoped exception queue, and three-way comparisons. The Developer API handles authenticated workspace roles and audited CSV/JSON exports. No customer identities, credential fields, webhook payloads, exception notes, or statement lines are projected.

## Approval and rollout

1. Deploy Core and apply revision `20261287_developer_settlement_evidence`. Then deploy the Developer API with its Team/RBAC prerequisite migrations, and finally the Developer Portal build. All services default to no connection. No shared database credential is needed.
2. With permission from both workspace owners, verify a single Developer organization UUID, exact Core tenant ID and Core organization ID from their authoritative records. Record the approval in your change history. Do not infer mappings from email, name, slug, default tenant, or developer project ID.
3. Generate a distinct 32-byte random secret per binding outside the browser (`openssl rand -hex 32`). Use protected service configuration to give the Developer API the token and Core only its lowercase SHA-256 hex digest (UTF-8 hex token bytes, with no trailing newline). Do not put credentials in Git, the frontend, chat, application logs, or request URLs.
4. On Core API only, set `PESAGUARD_CORE_FINANCE_READ_BINDINGS_JSON`:

   ```json
   {"<developer-organization-uuid>":{"tenant_id":"<core-tenant-id>","core_organization_id":"<core-organization-id>","token_sha256":"<sha256-hexdigest>"}}
   ```

   On Developer API only, set `PESAGUARD_CORE_FINANCE_ORIGIN` to the approved TLS Core origin (no path) and `PESAGUARD_CORE_FINANCE_BINDINGS_JSON`:

   ```json
   {"<developer-organization-uuid>":{"tenantId":"<core-tenant-id>","token":"<64-lowercase-hex-characters>"}}
   ```

5. Keep `/internal/v1/developer-finance/*` reachable over TLS from the Developer API only (private ingress or a restricted origin location). Deny arbitrary browser/front-door access at the perimeter and retain generic API rate limits; do not configure caching or log Authorization. Verify a supported role with production scope sees records for only that workspace; verify Sandbox-only, other roles, and suspended users are denied. Check a CSV/JSON audit event. To disconnect, remove the Core binding first and restart/reload Core across replicas, then remove the Developer binding. Revoke by rollout of a new token/digest pair; if mismatched, access is unavailable rather than widened.

## What counts as evidence

Projection requires the exact Core tenant and organization and a persisted M-Pesa transaction backed by a completed production C2B inbox event for the same integration and provider transaction ID. Reconciliation matches with only a bare legacy reference, transactions without source proof, Sandbox events, mixed-environment or unscoped runs, and operational exceptions without payment scope are deliberately excluded. A reconciliation-run exception requires at least one persisted run item and all run items to belong to the mapped production scope.

Three-Way Match compares **provider transaction amount**, **immutable internal ledger allocation**, and **independent settled amount** for the same transaction and currency. The review workflow and Daraja callback cannot serve as settlement evidence. Core does not fetch statements or treat aggregate deposits as individual payments.

## Record verified settlement evidence

An authorized Core operator reconciles the independent statement to exact production transaction IDs before running the private importer. Keep the original statement in access-controlled records; prepare a normalized UTF-8 CSV with one row per settlement/payment (not per aggregate), exact 2-decimal amount at most, unique stable settlement reference and an ISO-8601 timestamp with timezone. No account details belong in the import.

```csv
transaction_id,settlement_reference,amount,currency,settled_at
<core-transaction-id>,<verified-statement-line-id>,95.25,KES,2026-12-18T14:00:00+03:00
```

Run the command in the approved Core environment using the scoped service configuration; first use `--check`, then substitute `--apply` only after the check passes and the change is approved:

```sh
python -m pesaguard.modules.developer_finance.import_settlement \
  --environment production --tenant "$CORE_TENANT" --organization "$CORE_ORG" \
  --authorized-by "$VERIFIED_OPERATOR_ID" --change-ref "$APPROVAL_REFERENCE" \
  --check "$REVIEWED_SETTLEMENT_CSV"
```

The importer is atomic, rejects duplicate rows and currency mismatches, and stores the source file's hash, approving operator and change reference. It does not mutate ledger entries, initiate settlements or mark obligations paid. A settlement can be recorded before a ledger allocation exists; it will only be compared once the third observation and the allocation both exist. Use an audited data-correction procedure for erroneous evidence; the importer never overwrites records.

The bridge limits internal pages to 1,000 records and the Developer export refuses incomplete files. Do not bypass the cap by authorizing wider data access.
