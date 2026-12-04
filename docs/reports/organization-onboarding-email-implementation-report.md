# Organization onboarding email implementation report

Assessment date: 2026-12-04

## Executive summary

PesaGuard has a shared 13-template onboarding catalog implemented through the
existing communications outbox and catalog renderer. Assisted request IDs 16-17
were corrected to use dedicated catalog keys and separate independent notifications.

## Email status

| ID | Status |
|---|---|
|16|Implemented and tested as `assisted_onboarding_request_received`|
|17|Implemented and tested as `assisted_onboarding_confirmation`|
|18|Implemented catalog template and application-submission trigger|
|19|Implemented catalog template and formal review trigger|
|20|Implemented and queued after accepted document storage|
|21|Implemented and queued after formal document rejection|
|22|Implemented and queued after persisted information request|
|23|Implemented and queued after formal approval|
|24|Implemented and queued after formal rejection|
|25|Implemented and queued after durable provisioning job state|
|26|Implemented and queued after mandatory provisioning success|
|27|Implemented for verified internal operations recipients|
|28|Implemented for material persisted lifecycle transitions|

## Template paths

- `pesaguard_backend_pipeline/communications/email_catalog.py`
- `pesaguard_backend_pipeline/communications/email_catalog_spec.py`
- `pesaguard_backend_pipeline/communications/email_catalog_design.py`
- `pesaguard_backend_pipeline/communications/email_studio.py`

## Tests

- Catalog/spec/intelligence: 58 passed.
- Final focused catalog and assisted workflow run: 32 passed.
- Live provider verification: 12 of 13 synthetic onboarding previews were accepted
  and listed as delivered by Resend on 2026-12-04.
- `organization_status_changed` was rejected with `daily_quota_exceeded`; no
  duplicate was sent and provider-list reconciliation confirmed no provider ID
  was created for that attempt.
- Assisted onboarding IDs 16/17/18 recipient wiring: 2 passed.
- Complete assisted public/onboarding notification suite: 19 passed.
- Existing catalog rendering suite: 58 passed.
- Ruff passed for changed onboarding/catalog files.

## Remaining verification

- Real staging/test-recipient provider delivery not executed.
- Gmail/Outlook/Apple Mail visual compatibility not externally inspected.
- Deployed worker/scheduler/provider alert verification remains external.
- No production migration or customer email was sent.

## Verdict

**PARTIAL**: implementation and local catalog/workflow tests exist, but staging
provider delivery and externally inspected visual compatibility remain unverified.
