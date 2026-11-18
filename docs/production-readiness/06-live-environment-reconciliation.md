# Live environment reconciliation

Audit date: 2026-11-19

This document reconciles the intended deployment design with the current Render and GitHub state. It is an operational record, not evidence that a component has passed production verification.

## Render inventory

| Component | Verified state | Consequence |
|---|---|---|
| Production API | Free web service, Oregon, branch main, no health-check path | Not production-ready while Redis and Kafka dependencies are unavailable |
| Staging API | Free web service, Oregon, branch fix/onboarding-daraja-integration, auto-deploy off | Not running the public-submissions feature branch |
| Staging PostgreSQL | Free PostgreSQL 18, Oregon, expires 2026-12-07 | Temporary staging only; database query connector is blocked by empty IP allowlist |
| PesaGuard staging Redis | Not found | Must provision or identify a dedicated instance before integration |
| PesaGuard production Redis | Not found | Production rate limiter currently fails closed |
| PesaGuard production PostgreSQL | Not found | Do not run production migrations |
| Communications worker | Not found | Outbox delivery cannot be assumed |
| Public website service | Not found | PR #31 merged the Blueprint branch fix; paid Starter Blueprint still has not been applied |

The existing Key Value resource named `pesaguard-datasource-staging-redis` belongs to the datasource project. Do not attach it to PesaGuard. A request to create a second Free Key Value instance was rejected because the workspace already has one Free-tier instance. A dedicated PesaGuard Redis therefore needs an approved paid plan or a separate dedicated Redis deployment.

## GitHub state

- API PR #134 remains draft and unmerged. Latest reviewed code commit: `1d5c0b641d86124019ff63733daee21303e0f785`; the PR also contains subsequent documentation commits.
- Workflow runs #879 (`44410241673`, push) and #880 (`44410251314`, pull_request) both completed as `startup_failure`; each `jobs_url` returned zero jobs, an empty workflow name and `path: BuildFailed`. Earlier runs #866 and #867 had the same result. This is a workflow startup problem, not a failed assertion or a passing test.
- Public website PR #30 was merged to main at `f46fc9f7328a28612a1aa5e632e1fc2bb3ef653f`.
- Public website PR #31 was merged at `cf1efda2dafd8f2751433810bd345878c49543c5`, correcting the Render Blueprint branch to `main`.

## Production log evidence

Production API logs from 2026-11-18 include:
- Redis rate-limiter connection timeouts.
- Distributed rate limiter rejecting requests safely when Redis is unavailable.
- Earlier audit logs recorded failed DNS resolution for `redpanda:9092`.

Do not disable fail-closed rate limiting or remove transaction messaging as a workaround. Configure the real Redis and broker endpoints, then test them.

## Safe execution order

1. Restore GitHub Actions workflow execution and run the backend suite.
2. Resolve the staging database access path using a trusted operator-controlled network. Keep its IP allowlist restrictive.
3. Decide on the canonical staging DB, dedicated staging Redis and staging release branch.
4. Deploy the reviewed API feature branch to staging only after tests pass.
5. Apply the Alembic migration to staging after a backup and migration review.
6. Configure the internal notification recipient and Resend secrets in Render.
7. Deploy the communications worker on the same staging database.
8. Run the guarded four-form smoke test and verify database rows, outbox state, worker logs and Resend events.
9. Merge the API PR only after the above gates pass.
10. Plan production PostgreSQL, Redis, worker and website resources. Obtain explicit billing approval before applying any paid Render Blueprint.
11. Verify Kafka/Redpanda connectivity, backups, restore, observability and health checks.
12. Deploy the website and API in a controlled release, then change Cloudflare DNS only after both are healthy.

## Approval boundaries

No paid infrastructure, production migration, production DNS mutation, or production deployment is authorized by this audit. Production resources and external DNS must remain unchanged until their respective approvals are recorded.


## Billing provisioning attempt
A Render provisioning attempt for a dedicated production PostgreSQL database (0.5 CPU / 1 GB RAM, 5 GB disk), a 256 MB production Key Value instance and a separate 256 MB staging Key Value instance was rejected with HTTP 402 because payment information is missing. The Render inventory was rechecked and confirmed unchanged: no new resources were created. The owner must add a valid payment method at https://dashboard.render.com/billing. Published starting prices at audit time are $19/month for the selected PostgreSQL compute plan, with $1.20/month for 4 GB beyond the included 1 GB storage, and $10/month for each 256 MB Key Value instance. This is an indicative subtotal of $40.20/month for those three proposed resources, excluding any other services, bandwidth, taxes or workspace charges. The resources were not created and no charges were incurred.
