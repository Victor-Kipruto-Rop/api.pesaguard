# Provisioning workflow

Approval transaction creates/reuses `OnboardingProvisioningJob(status=queued)`. `process_queued_onboarding_provisioning` runs from the scheduled workflow worker, uses bounded batches and row locks, verifies the approved submission and organization, marks the job processing, queues the start email, and calls the existing idempotent activation helper in one database transaction. Completion activates tenant, owner membership, defaults, in-app notification, timeline event, and email outbox atomically.

A failed activation precondition marks provisioning failed and queues a safe admin notice keyed by job cycle. Operations retry requeues the same durable job and increments `cycle_number`; duplicate retries while queued/processing are idempotent. Ensure the scheduled worker is deployed and running for production execution.
