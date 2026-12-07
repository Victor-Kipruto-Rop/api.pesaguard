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

**User account**:
A tenant-scoped authentication and authorization record for a person, distinct from the person's canonical identity and organization memberships.
_Avoid_: Organization account; financial account.

**Account status**:
The current state of a user account: pending verification, active, locked, suspended, disabled, deactivated, deletion pending, or deleted. A lock is temporary account protection; suspension and disablement are administrator-controlled; deactivation follows an approved user request; deletion pending follows approval and awaits completion. Deleted accounts are not reactivated, and related evidence is retained.

**Security recovery hold**:
A restriction applied after confirmed account compromise. The account owner must verify control of their verified email and replace the credential before an authorized administrator can restore access.

**Organization**:
A customer business or workspace with its own organization identifier and membership, scoped within a tenant.
_Avoid_: Tenant ID.

**Owner**:
The administrator of one tenant and its organizations, memberships, integrations, and settings. Owners cannot grant platform-wide authority.
_Avoid_: Super Admin when referring to tenant-scoped administration.

**Super Admin**:
A PesaGuard platform operator with explicitly granted authority to manage platform-wide resources and multiple tenants.
_Avoid_: Owner when referring to platform-wide administration.

**Analyst**:
A tenant user who can read operational and financial data for analysis and reporting, without administrative mutation permissions.

**Auditor**:
A tenant user with read-only access to operational data and audit evidence.

The only canonical application roles are `super-admin`, `owner`, `analyst`, and `auditor`. Legacy names are normalized at boundaries and migrated to a canonical role; unknown values receive Auditor access.

**Account lifecycle request**:
A user's recorded request to deactivate or delete their account. Deactivation is applied after authorized approval; deletion requires approval and a separate authorized completion step.
_Avoid_: Account deletion when the request has not been approved and executed.

## Transactions

**Original transaction**:
A transaction as first reported by its provider or source. Its reported financial facts remain distinguishable from later corrections.

**Provider correction transaction**:
A separate provider-reported transaction that references an earlier transaction to record a correction or reversal. It does not replace or rewrite the original transaction.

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

## Investigation and evidence

**Transaction exception**:
A reviewable anomaly linked to its originating transaction or reconciliation run. Operational monitoring alerts are tracked separately and are not transaction exceptions.
_Avoid_: Unlinked discrepancy.

**Operational alert**:
A system-health or delivery incident, such as a queue backlog or webhook failure, that does not represent a financial transaction exception.
_Avoid_: Transaction discrepancy.

**Investigation**:
An organization-scoped review of a transaction, reconciliation result, or related finding. Every investigation has an accountable owner and an auditable status history.
_Avoid_: Fraud case when the evidence has not established fraud.

**Evidence record**:
An append-only reference or note attached to an investigation. Viewing, adding, and exporting evidence are auditable actions.
_Avoid_: Replaceable attachment metadata.

**System-generated finding**:
An automated observation or risk signal that requires human interpretation and is not, by itself, a proven human conclusion.
_Avoid_: Confirmed fraud.

**Sensitive finding**:
A finding requiring review by an authorized person other than its creator before its status can advance.
_Avoid_: Self-approved finding.

## Expected payments

**Expected payment**:
An organization-owned record of an amount expected from a customer by a specified due date, with an explicit source and payment evidence history.
_Avoid_: Transaction; an expected payment is not proof that money was received.

**Payment allocation**:
An audited association of a confirmed, organization-scoped transaction with one expected payment, for an amount no greater than the transaction value.
_Avoid_: Settlement; an allocation does not move funds or create a settlement instruction.

**Partial payment**:
An expected payment with confirmed allocations whose total is greater than zero and less than the expected amount.
_Avoid_: Partially settled.

**Settlement review**:
A tenant-scoped review record for comparing or investigating settlement evidence.
It never confirms a payout, posts a ledger entry, or initiates a financial instruction.

**Refund/reversal review**:
A tenant-scoped request record for reviewing a proposed refund or reversal.
It never executes provider commands, transfers money, or approves a financial disbursement.

**Overpayment**:
The amount by which confirmed allocations to one expected payment exceed its expected amount; the excess remains visible on that payment and is not automatically applied elsewhere.
_Avoid_: Unallocated balance when referring to the expected payment's overage.

**Payment source**:
The recorded origin of an expected payment, either a manual entry or a specific import job.
_Avoid_: Provider transaction source; that describes the origin of received transaction evidence.
