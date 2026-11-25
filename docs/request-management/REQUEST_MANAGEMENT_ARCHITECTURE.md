# Request Management Architecture

## Design constraint

Request management is an extension of the existing PesaGuard platform. The API owns request records, authorization, state transitions, audit, and notification enqueueing. Public and dashboard clients render validated API contracts. Operations orchestration remains in `operations.pesaguard`; cloud resources remain in `infra.pesaguard`.

## Existing data and integration model

```text
Public website (Next.js)
  ├─ contact / sales / support / demo ──┐
  └─ assisted onboarding ───────────────┤
                                         ▼
FastAPI host ── mounted Flask intake blueprints
  ├─ PublicContactEnquiry
  │   ├─ PublicContactMessage (customer-visible)
  │   ├─ PublicContactInternalNote (staff-only)
  │   ├─ PublicContactActivity / ActionAuditRecord
  │   ├─ SLA and assignment fields
  │   └─ PublicContactEmailEvent
  └─ AssistedOnboardingRequest
      ├─ encrypted request details
      ├─ hashed tracking token and expiry
      ├─ append-only request events
      └─ conversion to AssistedOnboardingCase
          │
          ├─ PostgreSQL / SQLAlchemy / Alembic
          └─ centralized communications outbox
               └─ RQ communications worker
                    └─ Resend-first provider / configured fallback

Embedded authenticated dashboard (Next.js)
  └─ server-held session proxy
       └─ platform-admin Contact Inbox and onboarding operations UI
```

## Target request flow

```text
Requester
  → assistance category selector or existing contact/sales/support/onboarding form
  → rate-limited, idempotent API validation
  → transactional request + initial customer message + notification outbox
  → confirmation with non-authorizing reference
  → email verification challenge (six-digit salted HMAC digest)
  → short-lived request-scoped API session
  → host-only HttpOnly cookie held by the public-site BFF
  → customer-visible status/messages only

Authorized staff
  → existing authenticated dashboard session
  → permission-checked list/detail/actions
  → append-only status/assignment/escalation history
  → customer-visible reply or separately stored private note
  → centralized notification outbox and signed provider webhook updates
```

## Ownership and seams

- **Persistence seam:** `PublicContactEnquiry` is the existing write model for general, Sales, and Support intake. Extend it instead of creating parallel generic request and ticket tables. Assisted onboarding remains separate because its payload encryption, secure-link contract, case conversion, and lifecycle differ.
- **Communication seam:** use the existing communications notification service/outbox, provider factory, workers, and signed Resend webhook. A queued or accepted email is not represented as delivered.
- **Authentication seam:** reuse the API's authenticated principal and dashboard's server-held session proxy. Public tracking uses its own narrowly scoped, expiring bearer credential. The public-site BFF stores it in a host-only HttpOnly cookie and forwards it only to the API; it never inherits staff or tenant privileges.
- **Storage seam:** reuse R2 for private attachments only after request-specific authorization and malware quarantine are integrated. The existing local filesystem adapter is not production evidence.
- **Operations seam:** reuse the existing embedded dashboard Contact Inbox. `operations.pesaguard` remains orchestration-only; `app.pesaguard` remains the tenant dashboard.

## Domain and trust rules

- A reference is an identifier, never an authorization credential.
- Email verification is required before generic guest tracking. The tracking session can read only one request and its customer-visible messages.
- Internal notes, audit events, risk assessments, and staff identity details are never serialized to customer-facing routes.
- Customer-supplied category, impact, organization, tenant reference, and external reference are claims, not privileged classifications or authorization context. New public support requests start at internal priority `normal`; staff control internal priority.
- Security incident, suspected fraud, and compliance contact subjects use the existing configured security notification recipient. They are not represented as verified incidents, and this is not yet a specialist fraud or compliance department workflow.
- Internal status, priority, routing, escalation, and closure are changed only by policy-checked server-side operations.
- Every request mutation is scoped to the authorized request context and recorded with UTC timestamps, actor, request/correlation IDs, and idempotency where appropriate.
- Assisted-onboarding tracking continues to use its current token-based route until a deliberate, tested migration unifies its customer access contract.

## Incremental target modules

1. **Request lifecycle module:** small interface for creation, allowed transitions, assignment, escalation, and immutable history; persistence adapters remain internal.
2. **Guest tracking module:** challenge creation, digest verification, throttling, session minting/revocation, and request-scoped read/write authorization.
3. **Routing/SLA policy module:** category-to-department defaults and internal SLA selection, configurable without trusting client priority.
4. **Attachment module:** bounded upload, file-signature validation, quarantine/scanning status, private storage, and authorized downloads.
5. **Customer/operations clients:** consume schemas through existing API and authentication seams; they do not reimplement lifecycle policy.

## Implemented request-tracking slice

- The public assistance/category selector reuses existing intake forms. Successful contact, Sales, and Support submissions expose their real reference and link to `/assistance/confirmation`.
- Guest verification reuses the existing salted-HMAC OTP system and its five-minute expiry, 60-second cooldown, and five-attempt limit. Tracking sessions store only an HMAC token digest, expire after 15 minutes, and are revoked when a new challenge/session is issued or the customer ends access.
- The public-site BFF stores the bearer token in a host-only HttpOnly cookie and forwards it only to request-scoped API routes. Reference and email are held in memory between verification pages, not in the URL or persistent browser storage.
- Request details include the current customer-facing status, status history, and customer-visible messages. Internal notes, staff IDs, and private audit content are excluded.
- Customer replies and reopen notices use the existing communications outbox. The existing Contact Inbox displays lifecycle history and is limited to the current platform-admin authorization model.
- Status transitions are checked centrally and written to append-only history. Existing records are not assigned fabricated historical events by migration; only new transitions are recorded.

## Remaining work and release limits

- Request attachments are unavailable until private durable storage, upload size/signature checks, malware quarantine/scanning, access authorization, and retention are approved and implemented. Customer UI explicitly states this limitation.
- Specialist staff RBAC, configurable department routing, request ownership by tenant, broad request analytics, and attachments are not implemented. `operations.pesaguard` remains orchestration/deployment code; the application integration is in the existing dashboard Contact Inbox under `public.pesaguard`.
- Assisted onboarding remains on its separate existing tracking contract. Historical status events for requests created before the status-history migration are not reconstructed.
- No production or staging migration, real email delivery, restore, or deployment was performed. See [the implementation report](./REQUEST_TRACKING_IMPLEMENTATION_REPORT.md) for verified commands, endpoints, modified files, outstanding work, and deployment requirements.
