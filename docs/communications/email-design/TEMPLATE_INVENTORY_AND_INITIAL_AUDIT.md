# PesaGuard email inventory and initial audit

The registered catalog contains **92 templates**. Six use dedicated secure flows and are excluded from synthetic preview/test-send; 86 use the preview renderer. A catalog entry does not prove a live event sender is wired or that a provider delivered it.

## Initial design audit

- The prior catalog renderer reused a generic summary, field table, and action pattern across unrelated events.
- The redesign assigns category palettes, event-specific compositions/motifs, curated field groups, tailored lead/next-step copy, and audience-aware footers.
- Verification, password-reset, and invitation-secret flows bypass the catalog renderer and cannot expose credentials through generic previews.
- Local rendering cannot establish production orchestration, provider delivery, or email-client compatibility.

## Registered template inventory

| # | Key | Category | Audience | Sender event | Secure flow | Preview/send | Composition | Required fields |
|---:|---|---|---|---|---|---|---|---:|
| 1 | `email_verification` | account | New user | `EMAIL_VERIFY` | Yes | Dedicated flow | Security confirmation | 8 |
| 2 | `email_verification_reminder` | account | Unverified user | `EMAIL_VERIFY` | Yes | Dedicated flow | Security confirmation | 7 |
| 3 | `password_reset` | account | Account email | `PASSWORD_RESET_OTP` | Yes | Dedicated flow | Security confirmation | 8 |
| 4 | `password_changed` | account | Account owner | `PASSWORD_CHANGED` | No | Preview + test send | Security confirmation | 6 |
| 5 | `new_device_sign_in` | account | Account owner | `NEW_LOGIN_DETECTED` | No | Preview + test send | Security alert | 7 |
| 6 | `suspicious_sign_in` | account | Account owner | `NEW_LOGIN_DETECTED` | No | Preview + test send | Security alert | 8 |
| 7 | `mfa_enabled` | account | Account owner | `CREDENTIALS_CHANGED` | No | Preview + test send | Security confirmation | 6 |
| 8 | `mfa_disabled` | account | Account owner | `CREDENTIALS_CHANGED` | No | Preview + test send | Security confirmation | 6 |
| 9 | `account_email_changed` | account | Old and new addresses as appropriate | `CREDENTIALS_CHANGED` | Yes | Dedicated flow | Access state | 6 |
| 10 | `account_suspended` | account | Affected user | `SYSTEM_ALERT` | No | Preview + test send | Security alert | 8 |
| 11 | `account_restored` | account | Affected user | `SYSTEM_ALERT` | No | Preview + test send | Access state | 7 |
| 12 | `invitation_received` | onboarding | Invited user | `TEAM_INVITE_SENT` | Yes | Dedicated flow | Invitation acceptance | 9 |
| 13 | `invitation_accepted` | onboarding | Inviter and relevant organization admins | `TEAM_INVITE_SENT` | No | Preview + test send | Invitation acceptance | 7 |
| 14 | `invitation_expiring` | onboarding | Invited user | `TEAM_INVITE_SENT` | Yes | Dedicated flow | Invitation acceptance | 7 |
| 15 | `invitation_expired` | onboarding | Invited user | `TEAM_INVITE_SENT` | No | Preview + test send | Invitation acceptance | 7 |
| 16 | `assisted_onboarding_request_received` | onboarding | Founder/Admin operations | `ONBOARDING_APPLICATION_SUBMITTED` | No | Preview + test send | Request intake | 10 |
| 17 | `assisted_onboarding_confirmation` | onboarding | Requester | `ONBOARDING_APPLICATION_SUBMITTED` | No | Preview + test send | Request Confirmation | 8 |
| 18 | `organization_application_submitted` | onboarding | Organization owner and Founder/Admin | `ONBOARDING_APPLICATION_SUBMITTED` | No | Preview + test send | Application receipt | 10 |
| 19 | `organization_application_under_review` | onboarding | Organization owner | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Review progress | 7 |
| 20 | `document_uploaded_confirmation` | onboarding | Uploader | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Evidence receipt | 8 |
| 21 | `document_rejected` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Evidence correction | 8 |
| 22 | `additional_information_required` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Information Request | 8 |
| 23 | `organization_application_approved` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Approval Decision | 10 |
| 24 | `organization_application_rejected` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Application Decision | 7 |
| 25 | `organization_provisioning_started` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Provisioning progress | 8 |
| 26 | `organization_provisioned_successfully` | onboarding | Organization owner/admin | `WORKSPACE_ACTIVATED` | No | Preview + test send | Workspace activation | 11 |
| 27 | `organization_provisioning_failed` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 10 |
| 28 | `organization_status_changed` | onboarding | Organization owner/admin | `ORG_VERIFICATION_STATUS` | No | Preview + test send | Lifecycle Change | 8 |
| 29 | `mpesa_configuration_saved` | integration | Configuring administrator | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration setup | 8 |
| 30 | `mpesa_configuration_validation_failed` | integration | Integration administrator | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration setup | 9 |
| 31 | `mpesa_connection_established` | integration | Integration administrators | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration health | 8 |
| 32 | `mpesa_connection_degraded` | integration | Integration administrators and operations | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration incident | 9 |
| 33 | `mpesa_connection_recovered` | integration | Integration administrators and operations | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration health | 8 |
| 34 | `mpesa_callback_authentication_failure` | integration | Integration administrators and operations | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration incident | 9 |
| 35 | `mpesa_callback_backlog_alert` | integration | Operations and affected organization admins | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration incident | 8 |
| 36 | `mpesa_credential_expiry_warning` | integration | Integration administrators | `MPESA_SOURCE_ALERT` | No | Preview + test send | Integration incident | 7 |
| 37 | `data_upload_received` | data | Uploader | `SYSTEM_ALERT` | No | Preview + test send | Data receipt | 10 |
| 38 | `data_validation_completed` | data | Uploader and configured data administrators | `SYSTEM_ALERT` | No | Preview + test send | Validation summary | 11 |
| 39 | `data_upload_rejected` | data | Uploader | `SYSTEM_ALERT` | No | Preview + test send | Data lifecycle notice | 9 |
| 40 | `data_import_completed` | data | Uploader and data administrators | `SYSTEM_ALERT` | No | Preview + test send | Data receipt | 11 |
| 41 | `data_import_failed` | data | Uploader, data administrators and operations when systemic | `SYSTEM_ALERT` | No | Preview + test send | Data lifecycle notice | 10 |
| 42 | `data_quality_threshold_breached` | data | Data administrators | `SYSTEM_ALERT` | No | Preview + test send | Data quality alert | 10 |
| 43 | `data_source_stale` | data | Data/reconciliation administrators | `SYSTEM_ALERT` | No | Preview + test send | Data quality alert | 8 |
| 44 | `data_retention_deletion_notice` | data | Relevant organization administrators | `SYSTEM_ALERT` | No | Preview + test send | Data lifecycle notice | 9 |
| 45 | `reconciliation_run_started` | reconciliation | Requester and configured finance administrators | `RECONCILIATION_REPORT` | No | Preview + test send | Reconciliation run | 9 |
| 46 | `reconciliation_completed` | reconciliation | Requester and configured finance/reconciliation administrators | `RECONCILIATION_REPORT` | No | Preview + test send | Financial operations summary | 13 |
| 47 | `reconciliation_failed` | reconciliation | Requester and reconciliation administrators | `RECONCILIATION_REPORT` | No | Preview + test send | Reconciliation run | 11 |
| 48 | `reconciliation_exception_threshold_exceeded` | reconciliation | Finance/reconciliation administrators | `RECONCILIATION_MISMATCH` | No | Preview + test send | Exception investigation | 9 |
| 49 | `unresolved_exceptions_alert` | reconciliation | Assigned owners and escalation recipients | `RECONCILIATION_MISMATCH` | No | Preview + test send | Exception investigation | 9 |
| 50 | `reconciliation_backlog_alert` | operations | Founder/Admin operations and affected organization administrators | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 9 |
| 51 | `daily_reconciliation_summary` | digest | Opted-in finance/reconciliation users | `RECONCILIATION_DIGEST` | No | Preview + test send | Financial operations summary | 12 |
| 52 | `weekly_reconciliation_summary` | digest | Opted-in organization administrators and finance leads | `RECONCILIATION_DIGEST` | No | Preview + test send | Financial operations summary | 11 |
| 53 | `high_priority_risk_alert` | risk | Authorized risk investigators | `SYSTEM_ALERT` | No | Preview + test send | Risk alert | 10 |
| 54 | `investigation_case_created` | risk | Investigation team | `SYSTEM_ALERT` | No | Preview + test send | Case progress | 10 |
| 55 | `investigation_case_assigned` | risk | Assigned investigator | `SYSTEM_ALERT` | No | Preview + test send | Case assignment | 9 |
| 56 | `investigation_case_reassigned` | risk | New assignee and relevant previous assignee | `SYSTEM_ALERT` | No | Preview + test send | Case assignment | 8 |
| 57 | `investigation_case_escalated` | risk | Team lead and assigned investigator | `SYSTEM_ALERT` | No | Preview + test send | Case progress | 11 |
| 58 | `investigation_case_updated` | risk | Assigned investigator and subscribers | `SYSTEM_ALERT` | No | Preview + test send | Case progress | 10 |
| 59 | `investigation_case_resolved` | risk | Assigned investigator and relevant subscribers | `SYSTEM_ALERT` | No | Preview + test send | Case progress | 9 |
| 60 | `risk_rule_changed` | risk | Risk administrators and configured audit recipients | `SYSTEM_ALERT` | No | Preview + test send | Risk alert | 7 |
| 61 | `report_generation_completed` | reporting | Report requester | `SYSTEM_ALERT` | No | Preview + test send | Report delivery | 12 |
| 62 | `report_generation_failed` | reporting | Report requester | `SYSTEM_ALERT` | No | Preview + test send | Export lifecycle | 9 |
| 63 | `export_ready` | reporting | Requester | `SYSTEM_ALERT` | No | Preview + test send | Report delivery | 10 |
| 64 | `export_expired` | reporting | Requester | `SYSTEM_ALERT` | No | Preview + test send | Export lifecycle | 7 |
| 65 | `export_generation_failed` | reporting | Requester | `SYSTEM_ALERT` | No | Preview + test send | Export lifecycle | 8 |
| 66 | `plan_changed` | billing | Billing contact and organization owner | `BILLING_EVENT` | No | Preview only | Subscription state | 9 |
| 67 | `usage_approaching_limit` | billing | Organization owner/admin | `BILLING_EVENT` | No | Preview only | Payment action | 8 |
| 68 | `usage_limit_reached` | billing | Organization owner/admin | `BILLING_EVENT` | No | Preview only | Payment action | 8 |
| 69 | `invoice_issued` | billing | Billing contact | `BILLING_EVENT` | No | Preview only | Invoice notice | 11 |
| 70 | `payment_receipt` | billing | Billing contact | `BILLING_EVENT` | No | Preview only | Payment receipt | 8 |
| 71 | `payment_failed` | billing | Billing contact and organization owner | `BILLING_EVENT` | No | Preview only | Payment action | 10 |
| 72 | `subscription_suspended` | billing | Organization owner | `BILLING_EVENT` | No | Preview only | Subscription state | 8 |
| 73 | `subscription_restored` | billing | Organization owner | `BILLING_EVENT` | No | Preview only | Subscription state | 5 |
| 74 | `support_request_received` | support | Requester and Founder/Admin support inbox | `SYSTEM_ALERT` | No | Preview + test send | Support case | 9 |
| 75 | `support_request_assigned` | support | Assigned support staff | `SYSTEM_ALERT` | No | Preview + test send | Support case | 8 |
| 76 | `support_request_updated` | support | Requester | `SYSTEM_ALERT` | No | Preview + test send | Support case | 7 |
| 77 | `support_request_resolved` | support | Requester | `SYSTEM_ALERT` | No | Preview + test send | Support case | 6 |
| 78 | `scheduled_maintenance_announcement` | support | Affected organization administrators | `SYSTEM_ALERT` | No | Preview + test send | Service announcement | 10 |
| 79 | `service_incident_opened` | support | Affected organizations and operations | `SYSTEM_ALERT` | No | Preview + test send | Service incident | 10 |
| 80 | `service_incident_update` | support | Affected organizations | `SYSTEM_ALERT` | No | Preview + test send | Service incident | 9 |
| 81 | `service_incident_resolved` | support | Affected organizations | `SYSTEM_ALERT` | No | Preview + test send | Service incident | 8 |
| 82 | `new_organization_submission` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Review queue | 11 |
| 83 | `new_assisted_onboarding_request` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 10 |
| 84 | `documents_awaiting_review` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Review queue | 9 |
| 85 | `organization_awaiting_approval` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Review queue | 9 |
| 86 | `provisioning_failure` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 10 |
| 87 | `mpesa_integration_incident` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 10 |
| 88 | `data_pipeline_failure` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 11 |
| 89 | `reconciliation_worker_failure` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 11 |
| 90 | `email_delivery_failure` | operations | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Delivery diagnostic | 9 |
| 91 | `platform_security_alert` | operations | Authorized security administrators | `SYSTEM_ALERT` | No | Preview + test send | Operations incident | 9 |
| 92 | `daily_platform_operations_digest` | digest | Founder/Admin operations | `SYSTEM_ALERT` | No | Preview + test send | Operations digest | 17 |

## Verification boundaries

- Local tests cover catalog rendering and safe synthetic previews.
- Secure flows require separate dedicated-method tests; synthetic auth secrets are not previewed.
- Chromium captures establish local browser layout only; Gmail, Outlook, Apple Mail, dark mode, and assistive technology need separate client validation.
- Resend acceptance is not proof of inbox delivery.
