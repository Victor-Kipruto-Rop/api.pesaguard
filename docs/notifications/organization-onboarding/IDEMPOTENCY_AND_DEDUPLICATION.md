# Idempotency and deduplication

Use persisted request, submission cycle, decision, evidence, lifecycle event, or provisioning job-cycle IDs as event identities. The communication outbox enforces recipient/event idempotency at persistence. Provisioning uses a unique tenant/organization job row and `FOR UPDATE SKIP LOCKED`; activation is idempotent and records steps by job attempt. Explicit retry increments cycle identity; repeat retry while queued/processing does not create a cycle.

Do not use attempt count as a failure-notification identity: notification is once per terminal cycle.
