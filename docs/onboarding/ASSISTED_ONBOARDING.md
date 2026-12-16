# Assisted Onboarding

The public website accepts assisted-onboarding requests, persists them through the API, and returns a reference plus a capability-protected tracking token. Customers can read status and submit additional information using that token. Operations users with `manage:all_tenants` can review requests, publish a customer-visible update, and convert eligible requests to assisted cases. Request-status updates require an idempotency key; email queue state is not delivery confirmation.

## Additional information from the public tracker

Send the verified request reference, tracking token and message as JSON to
`POST /auth/onboarding/public/assisted-requests/additional-information` with a
UUID `Idempotency-Key`. Keep that key when retrying the same text. A successful
reply includes `status`, `updated_at`, `notification_queued` and `idempotent_replay`.
An authorized replay returns the original status and timestamp without saving
the message twice. If the Operations notification could not be queued, the same
request can repair the notification once while the request accepts updates.
Queueing is not a delivery receipt. Reusing the key for different text returns
409; an invalid or expired tracking credential returns 404 before looking up
the receipt.


Operations can create assisted cases, update/encrypt collected details, assign an owner, cancel an eligible case, and send an administrator invitation.

Inviting an administrator from an assisted case creates an organization and an `ASSISTED` invited application. This invitation is part of Assisted Onboarding, not a separate method. Administrator confirmation and final submission remain required. Case conversion does not approve or activate the organization.
