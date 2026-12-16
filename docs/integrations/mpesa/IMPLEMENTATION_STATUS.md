# Daraja C2B Integration Status

## Product boundary

PesaGuard records and reconciles inbound M-Pesa C2B transactions. It does not initiate, authorize, or control payments. STK Push, B2C, B2B, reversal initiation, and Daraja Transaction Status queries are not part of the supported customer flow. Transaction Status remains blocked until its official API contract and the account's permissions are verified. See [PRODUCT_SCOPE.md](../../product/PRODUCT_SCOPE.md).

## Customer setup and verification

The tenant setup page supports Paybill or Buy Goods Till, Sandbox or Production, C2B Consumer Key and Consumer Secret, and an HTTPS callback base URL. Configuration is scoped to the authenticated tenant and organization. The active configuration API rejects legacy execution credentials such as passkeys, initiator names, and security credentials, including through the generic provider configuration route.

The save-and-check path persists the configuration, creates or refreshes the tenant-scoped integration, and queues verification. The worker performs Daraja OAuth and registers the C2B Confirmation and Validation URLs. It does not send a payment. A successful registration means Daraja accepted the callback registration request; it does not prove that a callback has been delivered.

Credential material, including the generated callback token, is encrypted at rest. Secret values are not returned by the configuration API. Callback tokens are bound to an integration and organization and compared in constant time. Environment-specific callbacks fail closed when token authentication is absent or invalid. New setup uses environment-specific tokenized URLs. The no-environment compatibility callback path is limited to local development and tests: it requires `DARAJA_SHARED_SECRET` and exactly one enabled organization/environment source for the shortcode. Missing or ambiguous sources are rejected, and staging/production return `410` for this path. The path does not use or imply a Daraja callback-signature contract.

## Transaction flow

1. Daraja posts a callback to `/webhook/mpesa/{environment}/confirmation` or `/webhook/mpesa/{environment}/validation` with the registered token. Local compatibility callbacks may omit the environment only when the server can resolve exactly one active source and authenticates the configured shared secret.
2. The API resolves the shortcode, environment, active provider, tenant, organization, and integration from stored records. Payload tenant fields are not used as authority.
3. Validation callbacks are schema-checked and acknowledged. Authenticated confirmation callbacks are encrypted and committed to the tenant- and account-scoped callback inbox before the API acknowledges them.
4. The API queues only a bounded inbox-drain job; no callback payload is copied into Redis. A periodic scheduler re-enqueues pending, due, and expired-lease callback work if a queue wake-up is lost.
5. The worker decrypts each stored event, applies the account identity resolved from trusted routing records (not a callback-supplied account ID), and calls the idempotent M-Pesa ingestion path. Transient errors receive bounded backoff, malformed or conflicting events are quarantined, and exhausted retries are dead-lettered.
6. Accepted transactions and their transaction-outbox records are committed atomically. The outbox worker publishes downstream events; expired processing leases and lost queue wake-ups are recovered by the outbox claimer and periodic scheduler.
7. Callback registration and callback receipt are separate statuses. A received, authenticated callback demonstrates that the callback path was exercised; it does not by itself prove a financial transaction was ingested. Verify the transaction record separately.

The configuration read endpoint also returns `transactionIngestionStatus`. It reports
`recorded` only when a recent, processed C2B inbox event received after successful
registration is matched to a persisted transaction for the exact tenant, organization,
integration, environment and shortcode. It reports `not_observed` when it finds no
such evidence and `unavailable` when the evidence lookup fails. This is evidence of
transaction ingestion, not reconciliation or evidence of ongoing availability. The
status does not disclose transaction references, amounts, or recipient data. Use a
separate Sandbox workspace when verifying report totals: tenant/organization reports
are not universally filtered by payment environment.

The callback inbox preserves encrypted provider evidence before acknowledgement and supports idempotent replay, bounded retries, lease recovery, quarantine, and queue recovery. Local tests exercise the intake-to-worker path; they do not establish production delivery or provider connectivity.

## Historical execution records

The database retains prior STK Push and B2C/B2B/reversal correlations and their callback routes for historical processing. New initiation methods and request endpoints are absent. Callback handling requires a matching persisted correlation and does not mark an execution service enabled or verified. The `20261208_mpesa_ingestion_only` migration disables execution service rows and preserves historical records; it is intentionally irreversible to avoid accidentally restoring execution.

## Configuration and operations

Relevant configuration includes:

- `MPESA_CREDENTIALS_ENCRYPTION_KEY` and `MPESA_CREDENTIALS_ENCRYPTION_KEY_VERSION` for credential encryption and versioning.
- `MPESA_CREDENTIALS_ENCRYPTION_KEY_PREVIOUS` and its version during key rotation.
- `PESAGUARD_PUBLIC_API_BASE_URL` for public callback URLs, or an explicitly configured public HTTPS callback base URL.
- Daraja Consumer Key and Consumer Secret for the selected environment. Local Sandbox fallback credentials are development-only.
- Redis/RQ availability for asynchronous connection verification.

Production deployment must validate configuration at startup, use trusted HTTPS callback origins, preserve tenant/organization scoping, and monitor verification queue failures, callback authentication failures, ingestion errors, quarantines, outbox lag, and callback age. Do not copy production secrets into local test environments or logs.

## Verification state

Verified locally in this change:

- C2B-only configuration and credential rotation contracts; legacy execution credential fields are rejected.
- Legacy execution services remain disabled and callback handlers cannot enable them.
- Callback token authentication fails closed, including when stored authentication mode is missing.
- No-environment compatibility callbacks resolve a single enabled source and persist its actual organization and environment; ambiguous sources fail closed.
- Callback acceptance is durable before transaction ingestion; the worker enforces the resolved tenant/account scope, ignores exact replays, quarantines conflicting or malformed events, retries transient errors, and reclaims expired leases.
- Callback and transaction-outbox queue wake-ups recover through the scheduler after queue failures; expired transaction-outbox processing leases are reclaimable.
- Tenant/organization scoping, data-ingestion behavior, and configuration encryption have focused automated coverage.
- Alembic has one merged head after the ingestion-only migration and import-identity migration branches are joined.

Not verified:

- No live Daraja Sandbox or Production credentials, OAuth calls, callback registration, callback delivery, or transaction ingestion were exercised in this task.
- No production migration, provider delivery, staging test, restore test, or operational recovery drill was run.
- Transaction Status API schema and account permissions remain unverified.

## Local test commands

Run the API tests from `api.pesaguard`:

```bash
.venv312/bin/pytest -q \
  pesaguard_backend_pipeline/tests/test_mpesa_configuration.py \
  pesaguard_backend_pipeline/tests/test_mpesa_stk.py \
  pesaguard_backend_pipeline/tests/test_mpesa_operations.py \
  pesaguard_backend_pipeline/tests/test_dashboard_api.py \
  pesaguard_backend_pipeline/tests/test_base_schema_migrations.py
```

Run the callback-authentication regressions separately:

```bash
.venv312/bin/pytest -q pesaguard_backend_pipeline/tests/test_readiness_hardening.py \
  -k 'sandbox_c2b_callback_routes_by_organization_and_replay_is_idempotent or legacy_mpesa_confirmation_requires_configured_shared_secret or webhook_persists_before_processing_and_ignores_replays or callback_queue_failure_is_recovered_by_scheduler or callback_worker_quarantines_malformed_transaction or callback_worker_retries_transient_ingestion_failure or callback_worker_reclaims_expired_processing_lease'
```

Run downstream transaction-outbox recovery checks:

```bash
.venv312/bin/pytest -q \
  pesaguard_backend_pipeline/tests/test_transaction_outbox.py \
  pesaguard_backend_pipeline/tests/test_workflow_scheduler.py \
  -k 'outbox_ or scheduler_requeues_due_or_expired_transaction_outbox_rows'
```
```

Run tenant UI contract tests from `app.pesaguard`:

```bash
node --test tests/mpesaConfiguration.test.mjs
npm run typecheck
```

## Related implementation

- [M-Pesa configuration and callback credentials](../../../src/pesaguard/integrations/mpesa/configuration.py)
- [Service lifecycle and detection](../../../src/pesaguard/integrations/mpesa/integrations.py)
- [Tenant dashboard routes](../../../pesaguard_backend_pipeline/api/dashboard_app.py)
- [C2B callback handlers](../../../pesaguard_backend_pipeline/app.py)
- [M-Pesa product scope](../../product/PRODUCT_SCOPE.md)
