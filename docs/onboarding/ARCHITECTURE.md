# Onboarding Architecture

The API owns onboarding state, applications, verification, provisioning, invitations, referrals, notifications, audit events, and email delivery.

Self-Service and Assisted Onboarding use `OnboardingSubmission` and the shared organization/application records. `onboarding_method` stores only `SELF_SERVICE` or `ASSISTED`. Assisted-case and invitation details, and partner-referral attribution for Self-Service, are stored separately.
