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

New organization registration certificates always use this private R2 bucket under
`organization-applications/<request-id>/<sha256>`. The API scans each upload, encrypts
its bytes with AES-256-GCM using the configured payload encryption key and the object
key as authenticated context, then stores only encrypted bytes. The request database
holds the encrypted metadata and plaintext checksum. There is no public bucket URL or
presigned document link. A platform administrator downloads through the authenticated
API, which decrypts and checks integrity before responding. Production and staging API
startup requires valid R2 settings even when older onboarding documents still use the
database storage adapter. Keep `PESAGUARD_PAYLOAD_ENCRYPTION_KEY_PREVIOUS` during key
rotation until all stored certificates have been re-encrypted with the active key.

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

For the VPS API, apply `infra/docker/docker-compose.clamav.yml` after the base,
production, and VPS Compose files. The overlay
starts a pinned official ClamAV base with non-concurrent database reloads,
persists signature updates, skips Freshclam's extra database load test to
reduce startup memory, caps scanner memory by default, sets the API's
scanner host to `clamd`, and publishes no scanner port on the VPS. Scanner
failure or invalid signatures do not block API startup; uploads still fail closed.
Skipping the load test can retain a broken download until a later update;
monitor container health and run the clean/EICAR check after each update.
ClamAV recommends
at least 3 GiB RAM for the scanner alone and 4 GiB preferred. A shared API host needs
additional memory for its API, database, workers, and signature reload peaks. Do not
add the overlay to a resource-constrained live host until a measured capacity trial
shows stable memory and no sustained swapping. Before enabling customer uploads,
check memory and disk capacity, wait for the scanner health check, then
run the clean and EICAR test from inside the API container:
If replacing the standalone `pesaguard-clamd` container used during the VPS
capacity trial, stop and remove that container first; keep the
`pesaguard_clamav_signatures` volume. Compose uses the same container name and
volume, preventing two scanners from running on the constrained host.

```bash
docker volume create pesaguard_clamav_signatures
docker compose --env-file .env -f infra/docker/docker-compose.yml \
  -f infra/docker/docker-compose.production.yml -f infra/docker/docker-compose.vps.yml \
  -f infra/docker/docker-compose.clamav.yml config --quiet
docker compose --env-file .env -f infra/docker/docker-compose.yml \
  -f infra/docker/docker-compose.production.yml -f infra/docker/docker-compose.vps.yml \
  -f infra/docker/docker-compose.clamav.yml up -d clamd dashboard_api
docker compose --env-file .env -f infra/docker/docker-compose.yml \
  -f infra/docker/docker-compose.production.yml -f infra/docker/docker-compose.vps.yml \
  -f infra/docker/docker-compose.clamav.yml exec -T dashboard_api \
  python scripts/check_clamd.py
```

If the API stays on Render while the scanner runs on a VPS, `clamd` is not a
reachable hostname. Establish a private authenticated network path first and set
`PESAGUARD_CLAMD_HOST` to its private endpoint in the API environment. ClamAV's
TCP protocol has no authentication or TLS; never publish port 3310 to the public
internet as a shortcut. Confirm connectivity and run the same clean/EICAR check
from the deployed API environment before allowing document submissions. A
scanner outage leaves uploads unavailable by design.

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
