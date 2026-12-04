# Organization onboarding email audit

Audit date: 2026-12-04  
Scope: IDs 16-28

## Current implementation

The repository already has the 13 onboarding keys in
`communications/email_catalog.py`, content specs in
`communications/email_catalog_spec.py`, and individual compositions in
`communications/email_catalog_design.py`. Rendering is routed through the shared
catalog renderer and communications outbox.

Existing lifecycle handlers include assisted requests, application submission,
review decisions, evidence upload/rejection, provisioning start/completion/failure,
and material organization lifecycle transitions.

## Assisted requests (16-17)

Assisted requests persist an audit event and now map:

- Internal `assisted_onboarding_request_received` to verified platform-admin recipients.
- Requester `assisted_onboarding_confirmation` to the persisted public request email.
- Access applications use `organization_application_submitted` for the requester and
  retain the dedicated operations access-application notification for internal review.

The two delivery paths are independent catalog/outbox notifications. Replays reuse
deterministic lifecycle/idempotency identities.

## Remaining lifecycle verification

Application submit, review, document, decision, provisioning, and status emails are
already queued in committed onboarding transitions. Existing tests cover many of
these paths. The audit identified no need for a second notification framework.

Potential gaps to keep explicit:

- No real staging/provider delivery has been executed.
- Alert/destination delivery remains external.
- Provisioning retry/test semantics need final terminal-failure review.
- Legacy provider and migration state must be reviewed on the deployed database.

## Security and isolation

Catalog notifications are tenant-scoped where they represent authenticated
organization records. Public assisted-request notifications use a public tenant
identity and verified platform-admin resolution. Internal event payloads exclude
customer secrets and private storage URLs.
