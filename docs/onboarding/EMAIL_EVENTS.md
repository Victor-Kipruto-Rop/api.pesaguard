# Email Events

Email sending uses the existing PesaGuard mailer and outbox/message infrastructure. HTTP handlers must not claim delivery from provider acceptance alone.

Invitation delivery records provider status separately from application state. Resend webhook delivery state and retry behavior remain provider-authoritative.
