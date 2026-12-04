# PesaGuard Request Management

Shared terms for public requests, assisted onboarding, and their internal handling.

## Language

**Request**:
A customer- or prospect-submitted need for information, assistance, service, or follow-up.
_Avoid_: Ticket when referring to every request type.

**Enquiry**:
The existing public contact record used for general, Sales, and Support submissions.
_Avoid_: Lead when the record is not a Sales enquiry.

**Support ticket**:
A Support enquiry submitted to request investigation or help with an existing product or account.
_Avoid_: Incident unless the issue has been internally classified as one.

**Assisted onboarding request**:
A public request for guided organization onboarding, tracked separately from general enquiries and eligible for conversion into an onboarding case.
_Avoid_: Support ticket.

**Customer-visible message**:
A reply or update intended for the requester and eligible to be included in customer communications.
_Avoid_: Internal note.

**Internal note**:
A private operational record that must not be returned through customer-facing routes or communications.
_Avoid_: Reply.

## Identity and tenancy

**Tenant scope**:
The security and data-isolation boundary under which accounts and related records are scoped. Its identifier (`tenant_id`) is distinct from an organization's identifier.
_Avoid_: Organization ID.

**Organization**:
A customer business or workspace with its own organization identifier and membership, scoped within a tenant.
_Avoid_: Tenant ID.

## Reconciliation

**Manual-match proposal**:
A transaction and expected-ledger candidate pair submitted for independent review.
_Avoid_: Match when the proposal is still pending.

**Manual-match association**:
A reviewer-approved relationship between one tenant transaction and one expected-ledger entry.
It records that those records are related; by itself it does not represent a funds transfer or replace an automated reconciliation result.
_Avoid_: Settlement or ledger posting.

## Data Quality

**Data-quality finding**:
A recorded observation that identifies a data validation or integrity issue for review.
_Avoid_: Quality score.

**Data-quality trend**:
An aggregate view of recorded data-quality findings over time; it does not by itself measure the completeness, validity, or freshness of all tenant data.
_Avoid_: Data-quality rate.
