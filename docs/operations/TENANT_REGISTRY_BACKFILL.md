# Tenant registry backfill and lifecycle operations

## Why this is required

The canonical tenant registry is `iam_tenants`, attached to a parent `iam_platforms` record. Production/staging user JWTs, machine principals and API keys now require an active tenant on an active platform. Daraja callback routing and provider configuration access also require this active registry state.

Legacy tenant IDs may exist in older tables without a corresponding IAM registry row. Those tenants must be reviewed and registered before the new fail-closed controls can allow them to authenticate or receive Daraja callbacks.

## Create or identify an active platform

Use the platform administration workflow to create an active platform, or identify an existing active platform. The backfill script requires its exact ID. Do not create a second platform just to make the script run.

## Dry-run first

Configure `DATABASE_URL` to the intended isolated database and run:

```powershell
python scripts/backfill_tenant_registry.py --platform-id <ACTIVE_PLATFORM_ID>
```

The script enumerates non-empty `tenant_id` values across application tables and prints missing registry entries. It writes nothing unless `--apply` is supplied.

Review the output and confirm the correct platform assignment for every tenant. The script deliberately creates new entries in `provisioning` state and never activates them.

## Apply only after review

For a disposable local/staging database:

```powershell
python scripts/backfill_tenant_registry.py --platform-id <ACTIVE_PLATFORM_ID> --apply
```

For staging/production, the script also requires an explicit acknowledgement:

```powershell
python scripts/backfill_tenant_registry.py --platform-id <ACTIVE_PLATFORM_ID> --apply --allow-production
```

Do not run the production command until the tenant list, ownership, residency and platform assignment have been reviewed and approved. This command was not run as part of the source-code remediation.

## Activate tenants

A platform administrator with `manage:all_tenants` and required step-up MFA may activate an approved tenant through:

```http
PATCH /api/v1/iam/tenants/{tenant_id}
Content-Type: application/json

{"status":"active"}
```

Activation is rejected if the parent platform is not active. Supported statuses are `active`, `provisioning`, `suspended` and `deleting`. Deletion is intentionally not exposed as a direct status mutation.

Suspending, returning to provisioning, or marking a tenant as deleting revokes active user sessions and API keys, suspends service identities and API clients, and increments service identity authorization versions. Reactivation does not automatically restore revoked credentials; they must be reissued or reactivated through their own approved lifecycle.

## Safety

- Never point a local backfill at production by accident.
- Never auto-activate legacy tenants from a backfill.
- Preserve the backfill output and approval evidence.
- Confirm the platform and tenant status in the database before enabling Daraja provider registrations.
- This tool does not change main, deploy services, alter DNS or modify Daraja credentials.
