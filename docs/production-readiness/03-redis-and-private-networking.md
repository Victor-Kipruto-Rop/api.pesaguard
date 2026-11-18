# Redis and private networking readiness

Status: BLOCKED FOR PRODUCTION

## Verified Render inventory
- The only Key Value instance returned by the current workspace listing is `pesaguard-datasource-staging-redis`, Free plan, Oregon.
- No dedicated PesaGuard production Redis instance appeared in the current inventory.
- Production API service `api.pesaguard.co.ke` is Free plan in Oregon.

## Production evidence
Render application logs from 2026-11-18 include:
- `Redis rate limiter unavailable; failing closed: Timeout connecting to server`
- The dashboard then rejects requests with `Distributed rate limiter unavailable`.

The fail-closed behaviour is intentional and must not be removed to hide the infrastructure failure.

## Required next steps
1. Provision a dedicated production Redis/Key Value resource after cost authorization.
2. Configure the production API with the correct private Redis URL.
3. Verify DNS and TCP connectivity from the production API.
4. Confirm the rate limiter uses the intended production instance and namespace.
5. Test Redis outage and recovery behaviour.
6. Keep staging and production Redis isolated.

Do not point production at a datasource staging Redis instance.
