# Onboarding Methods

The data model retains two organization onboarding methods:

- `SELF_SERVICE`: historical applications created through the former self-service flow.
- `ASSISTED`: Operations reviews a public request and owns its approval and case record.

New organizations start at the Public `/request-access` form. The API stores one
`access_application` request with a private registration certificate. Operations
must inspect and verify the certificate before approval. Approval creates one
organization, invitation, assisted case, and invited submission in one transaction.
The owner sets up an account and verifies email with that invitation; acceptance
queues provisioning against the approved submission. The request becomes fulfilled
only after the workspace is active. A second live request with the same email or
registration number is rejected. PostgreSQL serializes matching application
identities while the duplicate check and insert commit, and the organization
registration number has a database uniqueness constraint within its tenant. The
legacy JSON public assisted request endpoint returns HTTP 410 for new organization
requests in staging and production.

An administrator invitation is available only within an assisted case; it is not a
separate onboarding method. Historical partner referrals retain their attribution
separately from `onboarding_method`; new organizations use the public request.

Organizations and application records accept only `SELF_SERVICE` and `ASSISTED`.
Legacy `INVITATION` and `ADMIN_PROVISIONED` records are normalized to `ASSISTED`;
legacy `PARTNER_REFERRAL` records are normalized to `SELF_SERVICE`.
