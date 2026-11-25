# Request Management Implementation Plan

This plan extends the existing PesaGuard intake, communications, and onboarding systems. It does not create a second mailer, customer identity system, operations application, or generic request write model.

## Phases and acceptance criteria

| Phase | Scope | Acceptance criteria | Status |
|---|---|---|---|
| 1. Repository audit | Verify repository ownership, actual intake APIs, database models/migrations, auth, notifications, file storage, operations UI, tests, and CI. | Audit document distinguishes source evidence from production verification and lists unavailable repositories. | Complete |
| 2. Domain and architecture | Define the request/enquiry relationship and preserve the specialized assisted-onboarding lifecycle. | Glossary and ADR agree with existing code; architecture identifies the write model and trust seams. | Complete |
| 3. Request lifecycle | Extend the existing enquiry record with request category, append-only status transitions, department routing, and policy-driven internal priority. | Database constraints, transactional transitions, immutable audit/history, idempotency, and tests for allowed/denied transitions. | Partial: status policy/history, intake snapshots, admin actions, and customer reopen are implemented; specialist routing/RBAC is not. |
| 4. Secure customer tracking | Add enumeration-resistant email verification, hashed six-digit codes, cooldown/attempt limits, short-lived request-scoped sessions, customer-visible messages, and revocation. | Cross-request and cross-tenant negatives, expiry, replay, brute-force, and internal-note non-disclosure tests pass. | Implemented for contact, Sales, and Support; pre-existing assisted-onboarding tracking remains separate. |
| 5. Public experience | Integrate category selection and contextual forms with the existing public website; add request confirmation and tracking routes without duplicating working sales/support/onboarding pages. | Existing URLs remain compatible; consent, validation, accessible feedback, and secure tracking work against real API contracts. | Implemented; attachment UX remains unavailable pending safe storage/scanning. |
| 6. Operations workspace | Reuse the embedded dashboard Contact Inbox and existing session proxy. Add permission-scoped request views, department routing, status history, attachment review, and actual-record analytics. | Staff permissions are enforced server-side and in APIs; operations workflows are audited and tenant-safe. | Partial: existing platform-admin Contact Inbox now displays lifecycle history and uses permitted transitions; specialist RBAC/department routing/attachment review remain unavailable. |
| 7. Attachments and retention | Reuse private R2 storage only after request metadata, signature checks, bounded streaming, access controls, malware quarantine/scanning, and retention are specified. | Public URLs are never permanent; infected/unscanned uploads cannot be downloaded; shared production storage is verified. | Blocked on scanner and retention policy |
| 8. Notifications, tests, and docs | Extend the central outbox and verified webhook flows; complete focused unit, integration, security, and end-to-end coverage; publish API/database/security/operations/customer/deployment docs. | The test report records actual results and environment; generated OpenAPI/docs contracts match implementation. | Partial: central mailer/outbox and focused tests are integrated; bounded security review and final implementation report remain. |
| 9. Release readiness | Apply reviewed migrations in isolated staging, verify email provider and worker behavior, backups, monitoring, and deployment. | Explicit staging evidence exists; production rollout remains protected and approved. | Blocked: no staging or production migration/provider verification was performed. |

## Implementation order

1. Preserve current public endpoints and Contact Inbox behavior as compatibility contracts.
2. Add missing request-domain fields and history to the existing `PublicContactEnquiry` model, using a migration with safe defaults and downgrade behavior.
3. Implement state transitions and routing inside the API, not as client-controlled status or priority values.
4. Add guest tracking to the API and public site using the original submission email; reference alone never authorizes data access.
5. Extend the existing Contact Inbox rather than building a disconnected operations console.
6. Add attachment support only when scanning and durable shared storage are available.
7. Run focused tests first, then the relevant repository suites; do not apply migrations or deploy without explicit environment evidence.

## Explicit external dependencies

- A production malware-scanning service or approved quarantine workflow is not present in the audited code.
- The request-data retention schedule and deletion/legal-hold policy are not defined.
- Staging credentials, provider delivery evidence, migration approval, and production deployment authorization were not provided or exercised.
