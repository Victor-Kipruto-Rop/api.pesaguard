# Core API status measurement contract

`GET /public/status` retains the existing five customer-facing `services` and `overall` fields. It additionally includes `measurementContractVersion: 1` and exactly fifteen `measurements` for the independent Status monitor. The monitor polls this endpoint over HTTPS every 30 seconds. A 503 with valid JSON is still a measurement response.

Each measurement contains a canonical `id`, `status`, boolean `verified`, `observedAt`, `source`, `environment`, and `validUntil`. Timestamps are UTC. A missing, expired, future, wrong-environment, or unverified signal is `unknown`. The independent monitor rejects duplicate IDs, missing required IDs, incompatible versions, and malformed metadata. The public response contains no internal connection strings, tokens, provider errors, or customer records.

The fifteen IDs are `core-api`, `api-performance`, `database`, `redis`, `kafka`, `daraja`, `tenant-dashboard`, `authentication-access`, `transaction-ingestion`, `transaction-processing`, `background-processing`, `webhooks`, `reconciliation`, `workflow-scheduler`, and `notifications-email`.

The current API directly checks SQL, Redis, Kafka, Daraja OAuth, and HTTP reachability. API performance probes the public sign-in options route and validates its response contract and latency; this is application routing evidence, not proof that a user can authenticate. The worker heartbeat registry proves only that a process reported; it does not prove successful processing or provider delivery. Do not promote worker heartbeat alone to verified transaction, reconciliation, webhook, or email health. Services without separate evidence remain unknown. Authentication access has no completed synthetic login probe yet. A recent production login 5xx is degraded, while successful authenticated dashboard access can supply bounded success evidence; otherwise it remains unknown.

`transaction-processing` and `background-processing` additionally inspect RQ queue metadata and registered worker state without reading job payloads. A fresh authenticated worker heartbeat plus an idle registered worker with an empty queue, no active jobs, and no failed jobs is verified operational for that queue. A busy worker with no queued backlog can also be operational when its queue recorded a successful job completion in the past 120 seconds. Missing workers are an outage; failed jobs, a completion failure in the past five minutes, or more than 100 pending jobs are degraded. A missing heartbeat and smaller pending queues remain unknown. RQ completion timestamps contain only the environment, queue name, and outcome; they do not verify M-Pesa callbacks, Kafka reconciliation, email delivery, or other downstream effects.
The verified RQ validity period ends no later than the worker heartbeat's expiry.

`workflow-scheduler` records a short-lived, environment-scoped outcome only after its full dispatcher cycle returns. A clean cycle plus a fresh authenticated scheduler heartbeat verifies dispatcher operation. A cycle with a reported failure is degraded. A saturated batch, unfinished reconciliation run, missing cycle record, or missing heartbeat remains unknown. This does not verify downstream reconciliation, callback, or email delivery.

`transaction-ingestion` combines the registered import RQ worker and queue state with a terminal import result. An empty drain does not count as import progress. A completed import within 120 seconds plus a fresh authenticated worker heartbeat and a clean queue can be verified operational; a known technical import failure, failed RQ job, or large backlog is degraded. Rejected customer input is not a platform outage. A smaller pending queue or a missing recent completion remains unknown. Only aggregate outcome timestamps are stored in Redis; import and tenant identifiers are excluded.

`reconciliation` combines a recent batch whose Kafka offset commits finished with broker-reported lag for the reconciliation consumer group and raw transaction topic. A fresh authenticated worker heartbeat, recent committed progress, and zero lag are required for operational status. A recent processing failure or lag above 100 is degraded. Smaller lag, absent broker offsets, or missing recent progress remains unknown. The API bounds and caches the broker query; consumer events and tenant records are not exposed.

`webhooks` requires recent durable processing of both M-Pesa callbacks and signature-verified Resend events, a clean RQ transaction queue, and a fresh authenticated webhook worker heartbeat. Retry or dead-letter failures and queue faults are degraded; a saturated callback drain or missing provider progress remains unknown. Invalid signatures and rejected customer payloads do not count as platform failures. Only aggregate timestamps are stored in Redis.

Daraja OAuth checks may be cached for at most 60 seconds. The measurement retains the OAuth check's actual observation time, so an expired cached result becomes unknown rather than appearing fresh at each public request. `PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS` may shorten this interval but cannot extend it past 60 seconds.

Worker heartbeat writers use the shared `PESAGUARD_STATUS_HEARTBEAT_TOKEN` through the `Authorization: Bearer` header. The API validates canonical service IDs and isolates records by `PESAGUARD_ENVIRONMENT`; stale heartbeat records become unknown. Production and staging must use different tokens, databases, and environment values.

The Status repository owns its own database and incidents. It must not query the Core API's customer or transaction tables.

## Production functional evidence

Separate, narrowly scoped sources confirm recent production behavior: a
successful authenticated dashboard overview response, authenticated C2B receipt
and completion with backlog screening, durable reconciliation completion and
scheduler dispatch with scope checks, and a signed matched email delivery
receipt with a clear email outbox and final provider outcomes. Pending email
work or accepted but unconfirmed provider messages remain unknown; stale work,
dead letters, and recent provider failures are degraded. No request payload,
recipient, transaction identifier, or work item is
included. Observations are bounded and expire; no real transaction, message, or
workflow is forced to create healthy status. Idle RQ evidence remains useful for
queue readiness, but cannot substitute for the Status collector's verified
payment evidence.
