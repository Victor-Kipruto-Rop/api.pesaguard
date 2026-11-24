# Invitations

Onboarding invitations store a SHA-256 token digest, never the raw token. Invitations have expiry, revocation, and provider delivery state. Raw tokens are returned only in the creation response needed to generate the secure email link.

Platform operators with `manage:all_tenants` can use:

- `GET /auth/onboarding/admin/invitations/summary` for database-backed invitation and provider-request counts.
- `GET /auth/onboarding/admin/invitations` with optional `status`, `limit`, and `offset` filters.
- `GET /auth/onboarding/admin/invitations/{invitation_id}` for invitation and linked-application details.
- `POST /auth/onboarding/admin/invitations/{invitation_id}/resend` to rotate the token digest and request a replacement email.
- `POST /auth/onboarding/admin/invitations/{invitation_id}/revoke` to prevent further acceptance.
- `POST /auth/onboarding/admin/invitations/{invitation_id}/extend` with `{"days": 1..30}` to set a later expiry, up to 30 days from the current time.

Resending invalidates the previously issued token before calling the mail provider. A failed provider request is recorded as `provider_status=failed`; the new token is retained so the operator can retry with another resend. A successful provider request is not evidence of delivery: responses explicitly return `delivery_confirmed: false`. Delivery, bounce, and complaint webhook tracking is not implemented by these routes.

The summary distinguishes persisted invitation states from elapsed expiry and reports provider acceptance/failure separately. It does not infer a delivery event from provider acceptance.
