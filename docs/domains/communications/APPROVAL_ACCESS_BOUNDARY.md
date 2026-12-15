# Dashboard access after application submission

Submitting a PesaGuard application is not a workspace activation. The
authenticated applicant should return to Application Status on sign-in,
reload, Back/Forward, restored tabs, and direct dashboard URLs. The app must
not mount the financial workspace or fetch its data until the API confirms
access for the current session. Use browser-history replacement when copying
the user from a restricted route to Application Status. Requested corrections
remain available in the existing section-scoped flow.

## Server authorization

- Staff verification, approval, and provisioning are independent. The latest
  application for an active organization must have a persisted staff approval
  decision, verified (or explicitly not-required) organization verification,
  and active application and provisioning records. A customer flag such as
  `onboarding_completed` or an old activation JSON marker is not evidence of
  approval. Owners and invited teammates use the same organization gate.
- Generic tenant approval endpoints cannot review onboarding submissions. Use
  the PesaGuard staff review and provisioning workflow. Legacy workspaces
  without a canonical review record require controlled staff reconciliation
  before rollout; do not generate approval evidence from an active label.
- During onboarding, the verified workspace owner can save encrypted M-Pesa
  details as a draft. No live connection, callback registration, provider
  management or payment operations run before activation. Submitted applicants
  can view status, or edit explicitly requested sections. Application status
  and personal account security remain available independently of approval.
- Dashboard data and authenticated dashboard API responses are sent with
  `Cache-Control: no-store`.

## Release checks

Use an isolated staging environment and test inboxes. After submitting a fresh
application, use Back, Forward, refresh, a second tab, and a direct dashboard
URL. Confirm status-only access and that the protected API returns a denial
without data. Complete the base verification without approving the application
and repeat. Only after a staff decision and completed provisioning should the
application grant access. Verify tenant roles, requested-subsection edits and
that startup clears stale dashboard data. Test approval revocation/suspension,
Redis and database outage behavior, and a workspace using migrated legacy
approval documentation.
