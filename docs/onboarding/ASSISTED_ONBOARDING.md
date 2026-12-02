# Assisted Onboarding

The public website accepts assisted-onboarding and access requests, persists them through the API, and returns a reference plus a capability-protected tracking token. Customers can read status and submit additional information using that token. Operations users with `manage:all_tenants` can review requests, publish a customer-visible update, and approve or reject an application. Only an approved request can be converted to an assisted case. Request-status updates require an idempotency key; email queue state is not delivery confirmation.

Organization access applications use the same public intake and Operations queue, with request type and the applicant's terms, privacy, and authorization acknowledgements persisted in the encrypted request details. The API screens access applications against earlier access or legacy requests using normalized contact email and organization name, plus keyed HMAC fingerprints for organization and registration values. A match creates a `possible_duplicate_flagged` audit event and an Operations-only review flag; it is never shown to the applicant and never automatically rejects a request. Operations can compare the matched reference and decide how to proceed. The admin notification links to `/onboarding-admin` in the app.

Operations can create assisted cases, update/encrypt collected details, assign an owner, cancel an eligible case, and send an administrator invitation.

Inviting an administrator from an assisted case creates an organization and an `ASSISTED` invited application. This invitation is part of Assisted Onboarding, not a separate method. Administrator confirmation and final submission remain required. Case conversion does not approve or activate the organization.
