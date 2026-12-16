# Email event mapping

The canonical events and templates are enumerated in [EMAIL_CATALOGUE.md](EMAIL_CATALOGUE.md). Events are produced only after persisted business transitions. Request submission, decisions, evidence actions, and lifecycle changes use event-specific identity and outbox idempotency. Provisioning started is emitted by the worker when it changes the durable job from queued to processing; completion is emitted in the activation transaction. Failed terminal preconditions emit one operations notification per job cycle.

The assisted requester confirmation is an intentional exception to catalogue rendering because its protected tracking capability is bearer-token material; it uses the dedicated encrypted retry outbox and must never be copied to internal recipients.
