# PesaGuard live email verification

- **Test date:** 2026-12-04
- **Recipient:** authorized test recipient `[redacted]`
- **Environment:** production Resend credentials, controlled test recipient
- **Sender:** `support@pesaguard.co.ke`

## Result

Twelve of the thirteen organization-onboarding preview emails were accepted by
Resend and subsequently listed by the provider with `last_event=delivered`.
The status-change preview was accepted once and subsequently reconciled as
`last_event=failed`.

|Template|Provider result|
|---|---|---|
|assisted_onboarding_request_received|Delivered|
|assisted_onboarding_confirmation|Delivered|
|organization_application_submitted|Delivered|
|organization_application_under_review|Delivered|
|document_uploaded_confirmation|Delivered|
|document_rejected|Delivered|
|additional_information_required|Delivered|
|organization_application_approved|Delivered|
|organization_application_rejected|Delivered|
|organization_provisioning_started|Delivered|
|organization_provisioned_successfully|Delivered|
|organization_provisioning_failed|Delivered|
|organization_status_changed|Failed (provider `last_event=failed`)|

## Blocking result

The final preview, `organization_status_changed`, was accepted once after quota
reset, then Resend reconciled it as `failed`. It was not retried.

No SMS, customer workflow, or real customer email was sent. All preview emails
were synthetic test compositions.

## Authentication and invitation live-send status

The remaining 15 authentication/account-security and organization-invitation
previews were attempted after the onboarding send. Resend's daily quota limit blocked every provider attempt; no provider message
IDs were created for these 15 email types.

| Email | Live result |
|---|---|
|Email address verification|Blocked: Resend daily quota|
|Email verification reminder|Blocked: Resend daily quota|
|Password reset request|Blocked: synthetic URL validation plus Resend quota|
|Password changed confirmation|Blocked: Resend daily quota|
|New device sign-in alert|Blocked: Resend daily quota|
|Suspicious sign-in alert|Blocked: Resend daily quota|
|Multi-factor authentication enabled|Blocked: Resend daily quota|
|Multi-factor authentication disabled|Blocked: Resend daily quota|
|Account email address changed|Blocked: Resend daily quota|
|Account suspended|Blocked: Resend daily quota|
|Account restored|Blocked: Resend daily quota|
|Organization invitation received|Blocked: synthetic URL validation plus Resend quota|
|Organization invitation accepted|Blocked: Resend daily quota|
|Organization invitation expiring|Blocked: synthetic URL validation plus Resend quota|
|Organization invitation expired|Blocked: Resend daily quota|

No duplicate email was sent. Rejection occurred before provider acceptance, and
no provider lookup record exists for these attempts.
