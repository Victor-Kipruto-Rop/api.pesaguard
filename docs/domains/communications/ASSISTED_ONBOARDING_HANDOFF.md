# Assisted onboarding: public intake, staff review, shared applicant wizard

Assisted and self-service are entry methods, not two applicant products.
After identity verification and invitation acceptance, an assisted
administrator uses the same workspace setup screens and Application Status
page as a self-service owner. The `ASSISTED` method controls consent,
assignment, and preparation metadata, not the financial-access gate.

| Surface | Routes and work |
|---|---|
| Public site | `/assisted-onboarding`, `/assisted-onboarding/request`, `/assisted-onboarding/request/confirmation`, `/assisted-onboarding/track`. Intake uses idempotent API submission. Tracking uses the private email link and has public-safe handoff states rather than a duplicate copy of the authenticated application. |
| Staff console | `/assisted-onboarding`; direct intake link `/assisted-onboarding?request=<id>`. Staff review the request, select a matching unused draft or create one, assign a staff representative, issue/resend/revoke the invitation, open the submitted application, review its private current evidence, decide organization verification separately, resolve correction responses, request/review the exact application’s supplemental evidence, independently review the application, and retry provisioning when applicable. |
| App | `/accept-invite`, `/login`, `/register`, `/verify-email`, the existing authenticated `/onboarding` wizard and `/applications/<reference>`. The assigned representative uses the server-gated `/staff/assisted-onboarding` workspace, not a parallel applicant wizard. An old staff link carrying a case stays inside the staff workspace; a public intake or tracking link goes to the public site. |
| API | `/api/v1/auth/onboarding/public/assisted-requests...` for public intake/tracking, protected `/api/v1/auth/onboarding/admin/...` for staff, and the same authenticated applicant workflow used by self-service. |

## State and security rules

- Public links carry only a request reference and its private tracking proof.
  Once converted, public tracking can explain whether an invitation is
  pending, issued, or needs delivery attention, or send the applicant to
  sign-in for private status. It does not include invitation tokens,
  workspace or application IDs, staff notes, documents or account data.
- Staff can prepare the case and invite an authorized administrator. The
  administrator verifies the invited mailbox and explicitly accepts. Only
  that acceptance claims the matching untouched invited submission and
  staff workflow. The staff creator remains in the audit trail, not as the
  applicant or recipient. Do not migrate an existing account out of another
  workspace or create a duplicate login to work around an identity conflict.
- The representative may prepare permitted details and upload evidence only
  for an assigned case with the applicant's authorization. Final agreements
  and submission belong to the verified administrator. Staff who prepared the
  case cannot act as the independent reviewer.
- Request conversion does not approve an application. A staff approval and
  completed provisioning are still required before any customer dashboard
  data or operational access. Keep application correction, approval and
  provisioning in the shared workflow, with no separate assisted activation
  shortcut.

## Deploy and verify together

1. Set `ASSISTED_ONBOARDING_ADMIN_URL` to the trusted staff console and add
   the exact admin, app and public origins to the environment's
   `PESAGUARD_CORS_ALLOWED_ORIGINS`. Do not substitute a wildcard. Use the
   staging staff console and isolated database/test inboxes for staging.
2. Sign in with distinct test users: an operations staff member, an assigned
   representative, an independent staff reviewer, and a new authorized
   applicant. Verify that a regular customer account cannot access the staff
   console or representative cases.
3. Submit public intake, confirm its tracking link, review and convert it
   from the staff console. Verify that duplicate or claimed organizations
   cannot be linked, staff notifications open the staff console, and public
   tracking never exposes the invitation token or private details.
4. Issue an invitation to the test applicant, verify delivery, sign up or
   sign in with the matching email, and explicitly accept. Refresh and open
   a direct wizard link; confirm prepared data is loaded without overwriting
   the applicant's saved edits. Confirm that the application points to the
   applicant, not the staff inviter.
5. Exercise consent-gated evidence, agreements, submission with a real test
   file, a correction request and resubmission. Request supplemental evidence
   for a confirmed invitation owner, have the applicant submit it, and confirm
   only an independent staff reviewer can decide it; do not use a global queue. Check that receipts and
   notices reach the applicant, not the inviter.
6. Verify a current document and its separate organization-verification decision in Admin. Confirm that an old application reference or mismatched tenant cannot review, download, or resolve a correction. In an independent reviewer session, approve and provision. Until then,
   Back, Forward, direct dashboard access and data calls must stay denied.
   After activation, verify the applicant's CTA and dashboard access. Also
   test a revoked, expired, replaced, or mismatched invitation and verify
   that the same case cannot create duplicate applications.

Existing broken historical handoffs should be reviewed by Operations before
repair. Do not run an automatic cross-tenant account migration or assume an
old application owned by an inviter was legitimately claimed.
