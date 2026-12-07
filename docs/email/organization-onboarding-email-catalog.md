# Organization onboarding email catalog

IDs 16-29 use the existing catalog/outbox system.

| ID | Key | Recipient | Trigger |
|---|---|---|---|
|16|`assisted_onboarding_request_received`|Verified platform admins|Assisted request persisted|
|17|`assisted_onboarding_confirmation`|Requester|Assisted request persisted|
|18|`organization_application_submitted`|Authorized applicant|Application submitted|
|19|`organization_application_under_review`|Authorized applicant|Reviewer starts review|
|20|`document_uploaded_confirmation`|Authorized organization owner|Document accepted|
|21|`document_rejected`|Authorized organization owner|Document formally rejected|
|22|`additional_information_required`|Authorized organization owner|Reviewer requests correction|
|23|`organization_application_approved`|Authorized organization owner|Application approved|
|24|`organization_application_rejected`|Authorized organization owner|Application rejected|
|25|`organization_provisioning_started`|Authorized organization owner|Provisioning job created|
|26|`organization_provisioned_successfully`|Authorized organization owner|Mandatory steps complete|
|27|`organization_provisioning_failed`|Verified platform operations admins|Terminal provisioning failure|
|28|`organization_status_changed`|Authorized organization owner|Material status transition|
|29|`organization_application_withdrawn`|Verified organization owner|Application withdrawn and restart draft created|

Template locations:

- Catalog: `pesaguard_backend_pipeline/communications/email_catalog.py`
- Specs: `pesaguard_backend_pipeline/communications/email_catalog_spec.py`
- Designs: `pesaguard_backend_pipeline/communications/email_catalog_design.py`
- Studio samples: `pesaguard_backend_pipeline/communications/email_studio.py`
