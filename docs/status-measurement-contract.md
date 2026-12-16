# Core API status measurement contract

`GET /public/status` retains the existing five customer-facing `services` and `overall` fields. It additionally includes `measurementContractVersion: 1` and exactly fifteen `measurements` for the independent Status monitor. The monitor polls this endpoint over HTTPS every 30 seconds. A 503 with valid JSON is still a measurement response.

Each measurement contains a canonical `id`, `status`, boolean `verified`, `observedAt`, `source`, `environment`, and `validUntil`. Timestamps are UTC. A missing, expired, future, wrong-environment, or unverified signal is `unknown`. The independent monitor rejects duplicate IDs, missing required IDs, incompatible versions, and malformed metadata. The public response contains no internal connection strings, tokens, provider errors, or customer records.

The fifteen IDs are `core-api`, `api-performance`, `database`, `redis`, `kafka`, `daraja`, `tenant-dashboard`, `authentication-access`, `transaction-ingestion`, `transaction-processing`, `background-processing`, `webhooks`, `reconciliation`, `workflow-scheduler`, and `notifications-email`.

The current API directly checks SQL, Redis, Kafka, Daraja OAuth, and HTTP reachability. The worker heartbeat registry proves only that a process reported; it does not prove successful processing or provider delivery. Do not promote worker heartbeat alone to verified transaction, reconciliation, webhook, or email health. Transaction processing, reconciliation, and webhook readiness remain unknown until real progress, backlog, and failure signals are wired and tested. Authentication access has no dedicated readiness probe yet and remains unknown.

For `notifications-email`, `provider-delivery-receipt` means a signature-verified Resend `email.delivered` callback matched to an existing PesaGuard notification. The read-only public status check reports only its own evaluation time and a two-minute validity window, not the provider event time or any customer or message fields. It checks the signed event creation and local receipt times and uses a 58-minute evidence window so the full advertised validity never extends past an hour from delivery. An accepted submission, an unrelated message, a malformed or stale receipt, a process heartbeat, or a missing receipt keeps delivery unknown. This confirms a recent recipient server accepted a message, not inbox placement or delivery to every recipient. No probe sends email; any production confirmation should use a naturally occurring matched receipt.

Daraja OAuth checks may be cached for at most 60 seconds. The measurement retains the OAuth check's actual observation time, so an expired cached result becomes unknown rather than appearing fresh at each public request. `PESAGUARD_DARAJA_HEALTH_CACHE_SECONDS` may shorten this interval but cannot extend it past 60 seconds.

Worker heartbeat writers use the shared `PESAGUARD_STATUS_HEARTBEAT_TOKEN` through the `Authorization: Bearer` header. The API validates canonical service IDs and isolates records by `PESAGUARD_ENVIRONMENT`; stale heartbeat records become unknown. Production and staging must use different tokens, databases, and environment values.

The Status repository owns its own database and incidents. It must not query the Core API's customer or transaction tables.
