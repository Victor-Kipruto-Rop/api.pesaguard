# Notification incident response

1. Check unresolved outcomes and webhook inboxes.
2. Match signed Resend webhook `email_id` to PesaGuard provider message ID.
3. If found, use provider lookup only for a persisted provider message ID.
4. Never treat application idempotency as provider lookup evidence.
5. Never replay unknown or ambiguous outcomes without evidence.
6. Use manual resolution for acceptance/delivery/rejection only with an evidence
   reference and explicit confirmation.
7. Dead-lettered credentials remain lifecycle-invalid if expired or consumed.
8. For legacy invitations, use explicit resend; never reconstruct token hashes.
