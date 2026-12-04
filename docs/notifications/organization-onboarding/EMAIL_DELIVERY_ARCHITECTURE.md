# Email delivery architecture

Onboarding handlers enqueue communication notifications/outbox entries in the same transaction as state changes. The central communications worker delivers via Resend primary with configured fallback policy and maintains retry/dead-letter state. Provider webhook events update delivery tracking after signature verification. Queue acceptance, provider acceptance, and recipient delivery are distinct states.

Local source inspection does not verify Resend credentials, webhook URL/signature secret, worker deployment/health, or inbox delivery.
