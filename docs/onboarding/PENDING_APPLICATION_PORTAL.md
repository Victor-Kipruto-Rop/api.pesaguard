# Pending application portal

The frontend portal is `app.pesaguard/src/features/onboarding/pages/ApplicationPortal.tsx`.
It reads the existing onboarding status, submission, evidence, notification, support,
M-Pesa, and account-session APIs. It does not maintain a second application record.

The backend gate is `_application_portal_access_allowed()` and
`_pre_onboarding_access_allowed()` in `src/pesaguard/modules/identity/auth_rbac.py`.
These are path and method allowlists evaluated by `require_auth` before protected route
handlers run. Application data stays scoped by authenticated user and tenant in the
existing route handlers. API keys, user administration, team administration, M-Pesa
operations, and tenant dashboard endpoints do not receive the portal exception.
The exception includes authenticated invitation acceptance and applicant-owned onboarding
progress, completion retries, reviews, and submissions needed before workspace activation.
Assisted-case document operations and verification review routes are instead restricted to
`manage:all_tenants`; tenant workspace access still requires an active organization
membership.

Application approval remains separate from provisioning and activation. The portal
shows the persisted application and provisioning status; tenant access is granted only
when the organization and provisioning records are active and the user has an active
organization membership. Suspended organizations retain portal access for status, support,
and personal account security, while tenant APIs remain blocked. API keys do not inherit
the portal allowlist. The provisioning worker emits customer-visible start, completion,
failure, and activation timeline events without job identifiers or internal diagnostics.

After onboarding submission, applicants are sent directly to
`/applications/submitted` to track the application in this portal. The portal uses the
existing application-status APIs and does not grant dashboard access. Tenant APIs
continue enforcing their own permissions, organization state, and membership checks.

M-Pesa remains optional and its status is informational for activation; this handoff
does not impose a new global M-Pesa requirement on active workspaces.

## Deployment

No schema migration is required. Deploy the API authorization change and app together.
The API route allowlist changes access behavior and must be checked against onboarding,
document, support, session, and password-management flows in staging. The portal uses
existing secure document storage configuration and existing notification persistence.
M-Pesa remains optional; no credentials or callback authentication values are returned
by its status endpoint.

## Rollback

Roll back the frontend and API code together. Do not roll back application status or
provisioning data. If authorization blocks a legitimate portal flow, use the focused
API tests to add only that exact route and method after confirming that the handler
scopes records to the authenticated tenant and applicant. Do not restore a broad
`/auth/*` authorization exception.

## Verification

Run the focused frontend portal tests and API access-policy tests, followed by the
existing onboarding lifecycle tests. Do not claim live approval, provider delivery,
provisioning, or production database verification from local tests.
