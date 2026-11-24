# Onboarding Methods

PesaGuard supports exactly two organization onboarding methods:

- `SELF_SERVICE`: the applicant creates and submits an application directly.
- `ASSISTED`: Operations assists the applicant through an assisted case.

An administrator invitation is available only within an assisted case; it is not a
separate onboarding method. Partner referrals attribute an applicant to a partner
while the applicant follows Self-Service; referral attribution is stored separately
from `onboarding_method`.

Organizations and application records accept only `SELF_SERVICE` and `ASSISTED`.
Legacy `INVITATION` and `ADMIN_PROVISIONED` records are normalized to `ASSISTED`;
legacy `PARTNER_REFERRAL` records are normalized to `SELF_SERVICE`.
