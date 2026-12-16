# Notification provider reconciliation

## Official Resend capability matrix (accessed 2026-12-03)

| Capability | Officially supported | Implemented | Verified |
|---|---|---|---|
| Lookup by provider message ID | Yes: `GET /emails/{id}` | Yes | Unit/mocked test |
| Lookup by application idempotency key | No application-key search endpoint found | No | Official docs confirm no lookup key; no |
| Email event retrieval/list | Yes: list sent emails and retrieve last_event | Bounded provider lookup implemented | Mocked only |
| Delivery webhook | Yes: `email.delivered` | Yes | Existing signed webhook tests |
| Bounce webhook | Yes: `email.bounced` | Yes | Existing webhook tests |
| Complaint webhook | Yes: `email.complained` | Yes | Existing webhook tests |
| Submission idempotency | Yes: `Idempotency-Key`, 24-hour retention | Yes | Unit/mocked test |
| Lost-response reconciliation | Provider ID lookup or signed webhook evidence | Partial | Mocked only |

Sources:
- [Retrieve Sent Email](https://resend.com/docs/api-reference/emails/retrieve-email.md)
- [List Sent Emails](https://resend.com/docs/api-reference/emails/list-emails.md)
- [Idempotency Keys](https://resend.com/docs/dashboard/emails/idempotency-keys.md)
- [Webhook event types](https://resend.com/docs/webhooks/event-types.md)
- [Verify webhook requests](https://resend.com/docs/webhooks/verify-webhooks-requests.md)

PesaGuard reconciles only by persisted Resend provider message IDs or signed webhook
events. It never searches by application idempotency key. Unknown outcomes remain
unknown until a supported lookup or webhook establishes a terminal state.
