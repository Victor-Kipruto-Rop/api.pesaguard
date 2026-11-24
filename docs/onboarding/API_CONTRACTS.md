# API Contracts

Implemented onboarding workflow routes use `/auth/onboarding` and protected `/auth/onboarding/admin/*` paths.

Capabilities include application review, assisted cases, assisted-case updates/cancellation, notifications, provisioning status, and provisioning retry. Operations invitation management is available under `/auth/onboarding/admin/invitations`; it supports summary, paginated list, detail, token-rotating resend, revocation, and bounded expiry extension. The invitation API reports provider request acceptance separately from confirmed delivery.
