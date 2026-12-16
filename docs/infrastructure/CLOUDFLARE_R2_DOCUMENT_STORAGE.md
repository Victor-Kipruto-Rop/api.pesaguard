# Cloudflare R2 document storage

PesaGuard stores organization onboarding evidence in a private Cloudflare R2 bucket when
`PESAGUARD_DOCUMENT_STORAGE=r2`. Documents remain application-encrypted before upload.
Expected-ledger CSV imports use the same R2 account credentials through the separate
`PESAGUARD_IMPORT_STORAGE_BACKEND=r2` setting and tenant/source-specific object keys.
Public request-tracker attachments also use the private bucket under
`public-requests/<tenant>/<request>/<attachment>/<sha256>` object keys. Every API instance
serving these uploads or downloads must receive the same bucket configuration. The bucket
must be durable and shared across production instances; local filesystem storage is not a
production substitute.

Request-tracker uploads are limited to 10 MB and must pass ClamAV scanning before they are
written to R2. Configure a private ClamAV daemon reachable only from the API network:

```dotenv
PESAGUARD_CLAMD_HOST=<private ClamAV service hostname>
PESAGUARD_CLAMD_PORT=3310
PESAGUARD_CLAMD_TIMEOUT_SECONDS=30
```

The API uses ClamAV's `INSTREAM` protocol and fails closed: unavailable, invalid, or
non-clean scanner results are rejected without creating an attachment record or R2 object.
Do not expose an unauthenticated ClamAV listener to the public internet. Scanner configuration
is required in every environment where customer uploads are enabled.

Create an R2 API token restricted to the document bucket with object read/write/delete permission.
For the API-specific systemd deployment profile, configure these server-only
variables in `/opt/pesaguard/runtime/api.env` (owned by `pesaguard:pesaguard`,
mode `0600`):

```dotenv
PESAGUARD_DOCUMENT_STORAGE=r2
PESAGUARD_DOCUMENT_OBJECT_PREFIX=onboarding-evidence
PESAGUARD_IMPORT_STORAGE_BACKEND=r2
CLOUDFLARE_R2_ACCOUNT_ID=<32-character account ID>
CLOUDFLARE_R2_ACCESS_KEY_ID=<R2 access-key ID>
CLOUDFLARE_R2_SECRET_ACCESS_KEY=<R2 secret-access key>
CLOUDFLARE_R2_BUCKET=<private bucket name>
CLOUDFLARE_R2_REGION=auto
# Optional; normally derived from the account ID.
CLOUDFLARE_R2_ENDPOINT=
```

Do not expose R2 credentials or public bucket URLs to the frontend. Apply migration
`20261129_add_document_object_keys`, restart the API, and verify an upload and authorized download.
Keep R2 lifecycle/retention and backup policies explicitly approved by PesaGuard operations.

Expected-ledger imports additionally require migration
`20261225_expected_ledger_imports`. For production, provision the same R2 settings to
`dashboard_api` and `rq_worker`. Before changing an existing deployment from its local
import volume, drain or migrate queued objects and verify their job records; do not
delete the legacy Docker volume during this change.

Run the opt-in live round-trip only after credentials are installed:

```bash
PYTHONPATH=. python3 scripts/test_r2_storage.py
```

The script uploads a temporary object, verifies the exact readback bytes, and deletes it.
