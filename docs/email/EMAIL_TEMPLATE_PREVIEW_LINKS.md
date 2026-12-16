# Email template preview links

Generated from catalog specification `2.0` after validating all 92 registered templates.

Open these stable routes in the authenticated PesaGuard platform admin app. Previews use synthetic data only and never send or queue email.

| Category | Template | Key | Audience | Preview route |
|---|---|---|---|---|
| Account and Authentication | Verify your email address | email_verification | New user | /communications/email-templates/preview/email_verification |
| Account and Authentication | Email verification reminder | email_verification_reminder | Unverified user | /communications/email-templates/preview/email_verification_reminder |
| Account and Authentication | Password reset | password_reset | Account email | /communications/email-templates/preview/password_reset |
| Account and Authentication | Password changed confirmation | password_changed | Account owner | /communications/email-templates/preview/password_changed |
| Account and Authentication | New device sign-in alert | new_device_sign_in | Account owner | /communications/email-templates/preview/new_device_sign_in |
| Account and Authentication | Suspicious sign-in alert | suspicious_sign_in | Account owner | /communications/email-templates/preview/suspicious_sign_in |
| Account and Authentication | Multi-factor authentication enabled | mfa_enabled | Account owner | /communications/email-templates/preview/mfa_enabled |
| Account and Authentication | Multi-factor authentication disabled | mfa_disabled | Account owner | /communications/email-templates/preview/mfa_disabled |
| Account and Authentication | Account email changed | account_email_changed | Old and new addresses as appropriate | /communications/email-templates/preview/account_email_changed |
| Account and Authentication | Account suspended | account_suspended | Affected user | /communications/email-templates/preview/account_suspended |
| Account and Authentication | Account restored | account_restored | Affected user | /communications/email-templates/preview/account_restored |
| Invitations and Onboarding | Organization invitation | invitation_received | Invited user | /communications/email-templates/preview/invitation_received |
| Invitations and Onboarding | Invitation accepted | invitation_accepted | Inviter and relevant organization admins | /communications/email-templates/preview/invitation_accepted |
| Invitations and Onboarding | Invitation expiring soon | invitation_expiring | Invited user | /communications/email-templates/preview/invitation_expiring |
| Invitations and Onboarding | Invitation expired | invitation_expired | Invited user | /communications/email-templates/preview/invitation_expired |
| Invitations and Onboarding | Assisted onboarding request received | assisted_onboarding_request_received | Founder/Admin operations | /communications/email-templates/preview/assisted_onboarding_request_received |
| Invitations and Onboarding | Assisted onboarding confirmation | assisted_onboarding_confirmation | Requester | /communications/email-templates/preview/assisted_onboarding_confirmation |
| Invitations and Onboarding | Organization application submitted | organization_application_submitted | Organization owner and Founder/Admin | /communications/email-templates/preview/organization_application_submitted |
| Invitations and Onboarding | Organization application under review | organization_application_under_review | Organization owner | /communications/email-templates/preview/organization_application_under_review |
| Invitations and Onboarding | Document uploaded | document_uploaded_confirmation | Uploader | /communications/email-templates/preview/document_uploaded_confirmation |
| Invitations and Onboarding | Document rejected | document_rejected | Organization owner/admin | /communications/email-templates/preview/document_rejected |
| Invitations and Onboarding | Additional information required | additional_information_required | Organization owner/admin | /communications/email-templates/preview/additional_information_required |
| Invitations and Onboarding | Organization application approved | organization_application_approved | Organization owner/admin | /communications/email-templates/preview/organization_application_approved |
| Invitations and Onboarding | Organization application rejected | organization_application_rejected | Organization owner/admin | /communications/email-templates/preview/organization_application_rejected |
| Invitations and Onboarding | Organization provisioning started | organization_provisioning_started | Organization owner/admin | /communications/email-templates/preview/organization_provisioning_started |
| Invitations and Onboarding | Organization workspace is ready | organization_provisioned_successfully | Organization owner/admin | /communications/email-templates/preview/organization_provisioned_successfully |
| Platform Operations | Organization provisioning failed | organization_provisioning_failed | Founder/Admin operations | /communications/email-templates/preview/organization_provisioning_failed |
| Organization Management | Organization status changed | organization_status_changed | Organization owner/admin | /communications/email-templates/preview/organization_status_changed |
| M-Pesa Integration | M-Pesa configuration saved | mpesa_configuration_saved | Configuring administrator | /communications/email-templates/preview/mpesa_configuration_saved |
| M-Pesa Integration | M-Pesa configuration validation failed | mpesa_configuration_validation_failed | Integration administrator | /communications/email-templates/preview/mpesa_configuration_validation_failed |
| M-Pesa Integration | M-Pesa connection established | mpesa_connection_established | Integration administrators | /communications/email-templates/preview/mpesa_connection_established |
| M-Pesa Integration | M-Pesa connection degraded | mpesa_connection_degraded | Integration administrators and operations | /communications/email-templates/preview/mpesa_connection_degraded |
| M-Pesa Integration | M-Pesa connection recovered | mpesa_connection_recovered | Integration administrators and operations | /communications/email-templates/preview/mpesa_connection_recovered |
| M-Pesa Integration | M-Pesa callback authentication failures | mpesa_callback_authentication_failure | Integration administrators and operations | /communications/email-templates/preview/mpesa_callback_authentication_failure |
| M-Pesa Integration | M-Pesa callback backlog alert | mpesa_callback_backlog_alert | Operations and affected organization admins | /communications/email-templates/preview/mpesa_callback_backlog_alert |
| M-Pesa Integration | M-Pesa credential expiry warning | mpesa_credential_expiry_warning | Integration administrators | /communications/email-templates/preview/mpesa_credential_expiry_warning |
| Data Ingestion | Data upload received | data_upload_received | Uploader | /communications/email-templates/preview/data_upload_received |
| Data Quality | Data validation completed | data_validation_completed | Uploader and configured data administrators | /communications/email-templates/preview/data_validation_completed |
| Data Ingestion | Data upload rejected | data_upload_rejected | Uploader | /communications/email-templates/preview/data_upload_rejected |
| Data Ingestion | Data import completed | data_import_completed | Uploader and data administrators | /communications/email-templates/preview/data_import_completed |
| Data Ingestion | Data import failed | data_import_failed | Uploader, data administrators and operations when systemic | /communications/email-templates/preview/data_import_failed |
| Data Quality | Data quality threshold breached | data_quality_threshold_breached | Data administrators | /communications/email-templates/preview/data_quality_threshold_breached |
| Data Quality | Data source is stale | data_source_stale | Data/reconciliation administrators | /communications/email-templates/preview/data_source_stale |
| Data Quality | Data retention or deletion notice | data_retention_deletion_notice | Relevant organization administrators | /communications/email-templates/preview/data_retention_deletion_notice |
| Reconciliation | Reconciliation run started | reconciliation_run_started | Requester and configured finance administrators | /communications/email-templates/preview/reconciliation_run_started |
| Reconciliation | Reconciliation completed | reconciliation_completed | Requester and configured finance/reconciliation administrators | /communications/email-templates/preview/reconciliation_completed |
| Reconciliation | Reconciliation failed | reconciliation_failed | Requester and reconciliation administrators | /communications/email-templates/preview/reconciliation_failed |
| Reconciliation | Reconciliation exception threshold exceeded | reconciliation_exception_threshold_exceeded | Finance/reconciliation administrators | /communications/email-templates/preview/reconciliation_exception_threshold_exceeded |
| Reconciliation | Unresolved reconciliation exceptions | unresolved_exceptions_alert | Assigned owners and escalation recipients | /communications/email-templates/preview/unresolved_exceptions_alert |
| Maintenance and Incidents | Reconciliation backlog alert | reconciliation_backlog_alert | Founder/Admin operations and affected organization administrators | /communications/email-templates/preview/reconciliation_backlog_alert |
| Reporting and Exports | Daily reconciliation summary | daily_reconciliation_summary | Opted-in finance/reconciliation users | /communications/email-templates/preview/daily_reconciliation_summary |
| Reporting and Exports | Weekly reconciliation summary | weekly_reconciliation_summary | Opted-in organization administrators and finance leads | /communications/email-templates/preview/weekly_reconciliation_summary |
| Risk Investigation | High-priority risk alert | high_priority_risk_alert | Authorized risk investigators | /communications/email-templates/preview/high_priority_risk_alert |
| Risk Investigation | Investigation case created | investigation_case_created | Investigation team | /communications/email-templates/preview/investigation_case_created |
| Risk Investigation | Investigation case assigned | investigation_case_assigned | Assigned investigator | /communications/email-templates/preview/investigation_case_assigned |
| Risk Investigation | Investigation case reassigned | investigation_case_reassigned | New assignee and relevant previous assignee | /communications/email-templates/preview/investigation_case_reassigned |
| Risk Investigation | Investigation case escalated | investigation_case_escalated | Team lead and assigned investigator | /communications/email-templates/preview/investigation_case_escalated |
| Risk Investigation | Investigation case updated | investigation_case_updated | Assigned investigator and subscribers | /communications/email-templates/preview/investigation_case_updated |
| Risk Investigation | Investigation case resolved | investigation_case_resolved | Assigned investigator and relevant subscribers | /communications/email-templates/preview/investigation_case_resolved |
| Risk Investigation | Risk rule changed | risk_rule_changed | Risk administrators and configured audit recipients | /communications/email-templates/preview/risk_rule_changed |
| Reporting and Exports | Report is ready | report_generation_completed | Report requester | /communications/email-templates/preview/report_generation_completed |
| Reporting and Exports | Report generation failed | report_generation_failed | Report requester | /communications/email-templates/preview/report_generation_failed |
| Reporting and Exports | Export is ready | export_ready | Requester | /communications/email-templates/preview/export_ready |
| Reporting and Exports | Export link expired | export_expired | Requester | /communications/email-templates/preview/export_expired |
| Reporting and Exports | Export generation failed | export_generation_failed | Requester | /communications/email-templates/preview/export_generation_failed |
| Billing | Subscription plan changed | plan_changed | Billing contact and organization owner | /communications/email-templates/preview/plan_changed |
| Billing | Usage is approaching its limit | usage_approaching_limit | Organization owner/admin | /communications/email-templates/preview/usage_approaching_limit |
| Billing | Usage limit reached | usage_limit_reached | Organization owner/admin | /communications/email-templates/preview/usage_limit_reached |
| Billing | Invoice issued | invoice_issued | Billing contact | /communications/email-templates/preview/invoice_issued |
| Billing | Payment receipt | payment_receipt | Billing contact | /communications/email-templates/preview/payment_receipt |
| Billing | Billing payment failed | payment_failed | Billing contact and organization owner | /communications/email-templates/preview/payment_failed |
| Billing | Subscription suspended | subscription_suspended | Organization owner | /communications/email-templates/preview/subscription_suspended |
| Billing | Subscription restored | subscription_restored | Organization owner | /communications/email-templates/preview/subscription_restored |
| Support | Support request received | support_request_received | Requester and Founder/Admin support inbox | /communications/email-templates/preview/support_request_received |
| Support | Support request assigned | support_request_assigned | Assigned support staff | /communications/email-templates/preview/support_request_assigned |
| Support | Support request updated | support_request_updated | Requester | /communications/email-templates/preview/support_request_updated |
| Support | Support request resolved | support_request_resolved | Requester | /communications/email-templates/preview/support_request_resolved |
| Maintenance and Incidents | Scheduled maintenance | scheduled_maintenance_announcement | Affected organization administrators | /communications/email-templates/preview/scheduled_maintenance_announcement |
| Maintenance and Incidents | Service incident opened | service_incident_opened | Affected organizations and operations | /communications/email-templates/preview/service_incident_opened |
| Maintenance and Incidents | Service incident update | service_incident_update | Affected organizations | /communications/email-templates/preview/service_incident_update |
| Maintenance and Incidents | Service incident resolved | service_incident_resolved | Affected organizations | /communications/email-templates/preview/service_incident_resolved |
| Platform Operations | New organization submission | new_organization_submission | Founder/Admin operations | /communications/email-templates/preview/new_organization_submission |
| Platform Operations | New assisted onboarding request | new_assisted_onboarding_request | Founder/Admin operations | /communications/email-templates/preview/new_assisted_onboarding_request |
| Platform Operations | Documents awaiting review | documents_awaiting_review | Founder/Admin operations | /communications/email-templates/preview/documents_awaiting_review |
| Platform Operations | Organization awaiting approval | organization_awaiting_approval | Founder/Admin operations | /communications/email-templates/preview/organization_awaiting_approval |
| Platform Operations | Provisioning failure | provisioning_failure | Founder/Admin operations | /communications/email-templates/preview/provisioning_failure |
| M-Pesa Integration | M-Pesa integration incident | mpesa_integration_incident | Founder/Admin operations | /communications/email-templates/preview/mpesa_integration_incident |
| Data Ingestion | Data pipeline failure | data_pipeline_failure | Founder/Admin operations | /communications/email-templates/preview/data_pipeline_failure |
| Maintenance and Incidents | Reconciliation worker failure | reconciliation_worker_failure | Founder/Admin operations | /communications/email-templates/preview/reconciliation_worker_failure |
| Maintenance and Incidents | Repeated email delivery failure | email_delivery_failure | Founder/Admin operations | /communications/email-templates/preview/email_delivery_failure |
| Platform Operations | Platform security alert | platform_security_alert | Authorized security administrators | /communications/email-templates/preview/platform_security_alert |
| Platform Operations | Daily platform operations digest | daily_platform_operations_digest | Founder/Admin operations | /communications/email-templates/preview/daily_platform_operations_digest |

Regenerate after catalog changes with:

```sh
python3 scripts/generate_email_template_preview_links.py
```
