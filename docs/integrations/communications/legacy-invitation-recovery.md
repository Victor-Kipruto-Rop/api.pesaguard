# Legacy invitation recovery

Invitations created before delivery-capability storage have only a token verifier.
PesaGuard cannot reconstruct their original token. The legacy report separates
eligible pending invitations, expired, revoked, and accepted records.

Operators must explicitly resend eligible invitations through the existing
invitation resend lifecycle. Resend creates a new token, verifier, encrypted
capability, and notification/outbox state atomically. It never revives an expired
invitation or silently retries legacy invitations.
