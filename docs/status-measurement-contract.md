# Core API status measurement contract

`GET /public/status` retains the existing five customer-facing `services` and `overall` fields. It additionally includes `measurementContractVersion: 1` and exactly fifteen `measurements` for the independent Status monitor. The monitor polls this endpoint over HTTPS every 30 seconds. A 503 with valid JSON is still a measurement response.

Each measurement contains a canonical `id`, `status`, boolean `verified`, `observedAt`, `source`, `environment`, and `validUntil`. Timestamps are UTC. A missing, expired, future, wrong-environment, or unverified signal is `unknown`. The independent monitor rejects duplicate IDs, missing required IDs, incompatible versions, and malformed metadata. The public response contains no internal connection strings, tokens, provider errors, or customer records.

The fifteen IDs are `core-api`, `api-performance`, `database`, `redis`, `kafka`, `daraja`, `tenant-dashboard`, `authentication-access`, `transaction-ingestion`, `transaction-processing`, `background-processing`, `webhooks`, `reconciliation`, `workflow-scheduler`, and `notifications-email`.

The current API directly checks SQL, Redis, Kafka, Daraja OAuth, and HTTP reachability. The worker heartbeat registry proves only that a process reported; it does not prove successful processing or provider delivery. Do not promote worker heartbeat alone to verified transaction, reconciliation, webhook, or email health. Services without separate evidence remain unknown. Authentication access has no dedicated readiness probe yet and remains unknown.

`transaction-processing` and `background-processing` additionally inspect RQ queue metadata and registered worker state without reading job payloads. A fresh authenticated worker heartbeat plus an idle registered worker with an empty queue, no active jobs, and no failed jobs is verified operational for that queue. Missing workers are an outage; failed jobs or more than 100 pending jobs are degraded. A missing heartbeat, smaller pending queues, and active jobs remain unknown until successful processing progress can be confirmed. This RQ evidence does not verify M-Pesa callbacks, Kafka reconciliation, email delivery, or other downstream effects.
The verified RQ validity period ends no later than the worker heartbeat's expiry.

Daraja OAuth checks may be cached for at most 60 seconds. The measurement retains the OAuth check's actual observation time, so an expired cached result becomes unknown rather than appearing fresh at each public request. `PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS` may shorten this interval but cannot extend it past 60 seconds.

Worker heartbeat writers use the shared `PESAGUARD_STATUS_HEARTBEAT_TOKEN` through the `Authorization: Bearer` header. The API validates canonical service IDs and isolates records by `PESAGUARD_ENVIRONMENT`; stale heartbeat records become unknown. Production and staging must use different tokens, databases, and environment values.

The Status repository owns its own database and incidents. It must not query the Core API's customer or transaction tables.

## Production functional evidence

Separate, narrowly scoped sources confirm recent production behavior: a
successful authenticated dashboard overview response, authenticated C2B receipt
and completion with backlog screening, durable reconciliation completion and
scheduler dispatch with scope checks, and a signed matched email delivery
receipt. No request payload, recipient, transaction identifier, or work item is
included. Observations are bounded and expire; no real transaction, message, or
workflow is forced to create healthy status. Idle RQ evidence remains useful for
queue readiness, but cannot substitute for the Status collector's verified
payment evidence.
