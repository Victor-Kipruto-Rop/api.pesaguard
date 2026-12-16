# Email catalogue: onboarding 16–28

All messages use the centralized email catalogue and transactional communication outbox. Actual Resend delivery depends on provider configuration and worker health. Details below distinguish logical trigger from delivery.

| # | Event/template | Trigger and recipient | Subject / CTA | Required data and suppression | Identity / retry |
|---|---|---|---|---|---|
|16|`new_assisted_onboarding_request`|Persisted assisted request; authorized platform admins|New assisted onboarding request / Review request|Reference, organization, requester, submitted details; deduped admin recipients; suppress unauthorized recipients|Request ID; transactional outbox idempotency; provider retries|
|17|Requester confirmation|Persisted assisted request; requester|Request received / View onboarding information|Reference, organization, current status, next steps; no approval claim; bearer tracking link remains in the dedicated encrypted legacy outbox|Request idempotency key; retry exact encrypted payload|
|18|`organization_application_submitted`|Submitted transition; applicant/contact and internal policy recipients|Application received / View status|Reference, method, document summary, optional M-Pesa state; no draft or failed validation|Submission cycle; catalog/outbox dedup|
|19|`organization_application_under_review`|Authorized start-review decision; verified owner|Application under review / View status|Review timestamp and next steps; suppress repeated decision|Decision ID|
|20|Document uploaded|Persisted evidence association; authorized contact|Document received / View documents|Category, display name, status; no file or storage URL|Evidence event ID|
|21|Document rejected|Persisted reviewer rejection; authorized contact|Document action required / Upload replacement|Approved reason/correction only; no private reviewer notes|Decision/event ID|
|22|`additional_information_required`|Persisted information request; verified owner|More information needed / Provide information|Request ID, actionable request summary; suppress view/edit-only changes|Decision/request ID|
|23|`organization_application_approved`|Authorized persisted approval; verified owner|Application approved / View onboarding progress|Approval timestamp; explicitly says provisioning remains pending until active|Decision ID|
|24|`organization_application_rejected`|Authorized persisted rejection; applicant/owner|Application decision / View decision|Approved user-facing reason and appeal/reapply policy; suppress conflicting approval|Decision ID|
|25|`organization_provisioning_started`|Worker claims durable job; verified owner|Workspace is being prepared / View progress|Job and cycle reference, start time, stage; approval alone does not trigger|Job ID + cycle; outbox retries|
|26|`organization_provisioned_successfully`|Mandatory steps complete and tenant activated; verified owner|Workspace ready / Open PesaGuard|Organization ID, activation time, access URL, M-Pesa state|Activation event; transactional outbox|
|27|`organization_provisioning_failed`|Terminal local activation preconditions fail; platform admins|Provisioning needs attention / Review operations|Safe category and admin link; never raw provider/exception details|Job ID + cycle; one event per cycle|
|28|Organization status changed|Persisted lifecycle transition; authorized org owner/admin|Organization status updated / View workspace|Previous/current status and effective timestamp; suppress no-op transitions|Lifecycle event ID|

Templates may require catalogue-specific fields. No message is evidence of final provider delivery. See [event mapping](EMAIL_EVENT_MAPPING.md).
