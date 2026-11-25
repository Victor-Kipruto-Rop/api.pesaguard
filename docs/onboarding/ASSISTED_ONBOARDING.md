# Assisted Onboarding

The public website accepts assisted-onboarding requests, persists them through the API, and returns a reference plus a capability-protected tracking token. Customers can read status and submit additional information using that token. Operations users with `manage:all_tenants` can review requests, publish a customer-visible update, and convert eligible requests to assisted cases. Request-status updates require an idempotency key; email queue state is not delivery confirmation.

Operations can create assisted cases, update/encrypt collected details, assign an owner, cancel an eligible case, and send an administrator invitation.

Inviting an administrator from an assisted case creates an organization and an `ASSISTED` invited application. This invitation is part of Assisted Onboarding, not a separate method. Administrator confirmation and final submission remain required. Case conversion does not approve or activate the organization.
