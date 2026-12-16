# Individual email design specifications

Composition, hierarchy, content groups, copy, and interaction are selected per event. Category palettes provide brand cohesion. Secure flows retain dedicated secret-safe content renderers.

## 01. Verify your PesaGuard email address

- **Key:** `email_verification`
- **Audience/category:** New user / account
- **Layout:** Security confirmation (`email_verification-composition`); unique motif `email_verification-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/onboarding`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 02. Complete your PesaGuard email verification

- **Key:** `email_verification_reminder`
- **Audience/category:** Unverified user / account
- **Layout:** Security confirmation (`email_verification_reminder-composition`); unique motif `email_verification_reminder-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/onboarding`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 03. Reset your PesaGuard password

- **Key:** `password_reset`
- **Audience/category:** Account email / account
- **Layout:** Security confirmation (`password_reset-composition`); unique motif `password_reset-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/dashboard`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 04. Your PesaGuard password has been changed

- **Key:** `password_changed`
- **Audience/category:** Account owner / account
- **Layout:** Security confirmation (`password_changed-composition`); unique motif `password_changed-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 05. New sign-in detected on your PesaGuard account

- **Key:** `new_device_sign_in`
- **Audience/category:** Account owner / account
- **Layout:** Security alert (`new_device_sign_in-composition`); unique motif `new_device_sign_in-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Alert
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** Review this account security event and take action if you do not recognize it.
- **Next step:** If you do not recognize the event, secure your account and review active sessions.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 06. Security alert: Unusual sign-in activity detected

- **Key:** `suspicious_sign_in`
- **Audience/category:** Account owner / account
- **Layout:** Security alert (`suspicious_sign_in-composition`); unique motif `suspicious_sign_in-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Alert
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** Review this account security event and take action if you do not recognize it.
- **Next step:** If you do not recognize the event, secure your account and review active sessions.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 07. Multi-factor authentication enabled

- **Key:** `mfa_enabled`
- **Audience/category:** Account owner / account
- **Layout:** Security confirmation (`mfa_enabled-composition`); unique motif `mfa_enabled-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 08. Security alert: Multi-factor authentication disabled

- **Key:** `mfa_disabled`
- **Audience/category:** Account owner / account
- **Layout:** Security confirmation (`mfa_disabled-composition`); unique motif `mfa_disabled-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Confirmation
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** This message confirms a change to your PesaGuard security settings.
- **Next step:** If you did not make this change, secure your account and contact support.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 09. Your PesaGuard account email has changed

- **Key:** `account_email_changed`
- **Audience/category:** Old and new addresses as appropriate / account
- **Layout:** Access state (`account_email_changed-composition`); unique motif `account_email_changed-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Access State
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** Your PesaGuard access state has changed. Review the information below before continuing.
- **Next step:** Use the account security page or contact support if the access change is unexpected.
- **CTA destination:** `/dashboard`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 10. Your PesaGuard account has been suspended

- **Key:** `account_suspended`
- **Audience/category:** Affected user / account
- **Layout:** Security alert (`account_suspended-composition`); unique motif `account_suspended-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Security Alert
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** Review this account security event and take action if you do not recognize it.
- **Next step:** If you do not recognize the event, secure your account and review active sessions.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 11. Your PesaGuard account access has been restored

- **Key:** `account_restored`
- **Audience/category:** Affected user / account
- **Layout:** Access state (`account_restored-composition`); unique motif `account_restored-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Access State
- **Information groups:** Security event (account, device, browser, location, timestamp, status); Security guidance (action, recovery, support, expiry, change)
- **Lead:** Your PesaGuard access state has changed. Review the information below before continuing.
- **Next step:** Use the account security page or contact support if the access change is unexpected.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 12. You've been invited to join {{organization_name}} on PesaGuard

- **Key:** `invitation_received`
- **Audience/category:** Invited user / onboarding
- **Layout:** Invitation acceptance (`invitation_received-composition`); unique motif `invitation_received-motif`
- **Palette:** Emerald (`emerald`), accent `#26704F`, wash `#EAF5EF`
- **Composition:** Invitation Acceptance
- **Information groups:** Application (organization, application, reference, request, timestamp); Next step (status, document, verification, reason, correction, support, next)
- **Lead:** Your organization membership has changed. Review the organization and role before you continue.
- **Next step:** Open the organization workspace to review your access and responsibilities.
- **CTA destination:** `/onboarding`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 13. {{recipient_name}} has joined {{organization_name}}

- **Key:** `invitation_accepted`
- **Audience/category:** Inviter and relevant organization admins / onboarding
- **Layout:** Invitation acceptance (`invitation_accepted-composition`); unique motif `invitation_accepted-motif`
- **Palette:** Emerald (`emerald`), accent `#26704F`, wash `#EAF5EF`
- **Composition:** Invitation Acceptance
- **Information groups:** Application (organization, application, reference, request, timestamp); Next step (status, document, verification, reason, correction, support, next)
- **Lead:** Your organization membership has changed. Review the organization and role before you continue.
- **Next step:** Open the organization workspace to review your access and responsibilities.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 14. Your PesaGuard organization invitation is expiring

- **Key:** `invitation_expiring`
- **Audience/category:** Invited user / onboarding
- **Layout:** Invitation acceptance (`invitation_expiring-composition`); unique motif `invitation_expiring-motif`
- **Palette:** Emerald (`emerald`), accent `#26704F`, wash `#EAF5EF`
- **Composition:** Invitation Acceptance
- **Information groups:** Application (organization, application, reference, request, timestamp); Next step (status, document, verification, reason, correction, support, next)
- **Lead:** Your organization membership has changed. Review the organization and role before you continue.
- **Next step:** Open the organization workspace to review your access and responsibilities.
- **CTA destination:** `/onboarding`
- **Renderer:** Dedicated secret-safe authentication/invitation flow
- **Preview:** Excluded to protect credential/token semantics

## 15. Your invitation to {{organization_name}} has expired

- **Key:** `invitation_expired`
- **Audience/category:** Invited user / onboarding
- **Layout:** Invitation acceptance (`invitation_expired-composition`); unique motif `invitation_expired-motif`
- **Palette:** Emerald (`emerald`), accent `#26704F`, wash `#EAF5EF`
- **Composition:** Invitation Acceptance
- **Information groups:** Application (organization, application, reference, request, timestamp); Next step (status, document, verification, reason, correction, support, next)
- **Lead:** Your organization membership has changed. Review the organization and role before you continue.
- **Next step:** Open the organization workspace to review your access and responsibilities.
- **CTA destination:** `/invite-expired`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 16. New assisted onboarding request - {{organization_name}}

- **Key:** `assisted_onboarding_request_received`
- **Audience/category:** Founder/Admin operations / onboarding
- **Layout:** Request intake (`assisted_onboarding_request_received-composition`); unique motif `assisted_onboarding_request_received-motif`
- **Palette:** Emerald (`emerald`), accent `#185c45`, wash `#edf6f0`
- **Composition:** Request Intake
- **Information groups:** Request (request reference, organization name, requester, submission timestamp, submission date); Contact and context (email, phone, country, organization type, preferred contact, description, status)
- **Lead:** A PesaGuard onboarding request has been recorded. The operations team can now review the organization’s needs and contact the requester.
- **Next step:** Operations will review the request and follow up using the contact details supplied. This confirmation does not mean the organization has been approved.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 17. We received your PesaGuard onboarding request

- **Key:** `assisted_onboarding_confirmation`
- **Audience/category:** Requester / onboarding
- **Layout:** Request Confirmation (`assisted_onboarding_confirmation-composition`); unique motif `assisted_onboarding_confirmation-motif`
- **Palette:** Emerald (`emerald`), accent `#185c45`, wash `#edf6f0`
- **Composition:** Request Confirmation
- **Information groups:** Your request (request reference, organization name, submission date, timestamp, status)
- **Lead:** Your request is safely on file. The PesaGuard team will review the information and contact you about the next step.
- **Next step:** Keep this reference for your records. Your organization has not yet been approved and workspace provisioning has not started.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 18. Your PesaGuard organization application has been submitted

- **Key:** `organization_application_submitted`
- **Audience/category:** Organization owner and Founder/Admin / onboarding
- **Layout:** Application receipt (`organization_application_submitted-composition`); unique motif `organization_application_submitted-motif`
- **Palette:** Emerald (`emerald`), accent `#185c45`, wash `#edf6f0`
- **Composition:** Application Receipt
- **Information groups:** Submission record (organization name, application reference, application id, submission method, submission timestamp, status); Included in this application (documents, document, M-Pesa, integration, verification, next review)
- **Lead:** Your organization application is now in PesaGuard’s review queue. The information below confirms what was submitted.
- **Next step:** A reviewer will assess the application and its evidence. If anything else is needed, we’ll ask you to provide it securely. Saving a draft or uploading a file alone does not submit an application.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 19. Your PesaGuard application is under review

- **Key:** `organization_application_under_review`
- **Audience/category:** Organization owner / onboarding
- **Layout:** Review progress (`organization_application_under_review-composition`); unique motif `organization_application_under_review-motif`
- **Palette:** Emerald (`emerald`), accent `#315b72`, wash `#eef4f7`
- **Composition:** Review Progress
- **Information groups:** Review record (organization name, application reference, application id, review commencement, timestamp, status)
- **Lead:** A PesaGuard reviewer has started assessing your organization application. The application remains under review until a formal decision is recorded.
- **Next step:** We may approve the application, request specific information, or send a decision. You do not need to resubmit unless we ask for a change.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 20. Document received for {{organization_name}}

- **Key:** `document_uploaded_confirmation`
- **Audience/category:** Uploader / onboarding
- **Layout:** Evidence receipt (`document_uploaded_confirmation-composition`); unique motif `document_uploaded_confirmation-motif`
- **Palette:** Emerald (`emerald`), accent `#315b72`, wash `#eef4f7`
- **Composition:** Evidence Receipt
- **Information groups:** Uploaded document (organization name, application reference, document category, document display name, document name, upload timestamp, verification status)
- **Lead:** The document is stored with your organization application and is ready for review. The file itself is not attached to this email.
- **Next step:** A reviewer will check the document. You can view it through your authenticated application; email links never provide direct file access.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 21. Action required: Document verification unsuccessful

- **Key:** `document_rejected`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Evidence correction (`document_rejected-composition`); unique motif `document_rejected-motif`
- **Palette:** Emerald (`emerald`), accent `#9a5b0a`, wash `#fff5e6`
- **Composition:** Evidence Correction
- **Information groups:** Document to update (organization name, application reference, document category, document name, rejection timestamp); Reviewer’s approved guidance (approved rejection reason, rejection reason, required correction, replacement upload, resubmission deadline)
- **Lead:** A reviewer could not accept this document. The application itself has not been rejected; please review the reason and submit a corrected version if requested.
- **Next step:** Upload a replacement through the secure application workflow. The replacement is recorded as a new version and will be reviewed separately.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 22. Action required: Additional information needed

- **Key:** `additional_information_required`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Information Request (`additional_information_required-composition`); unique motif `additional_information_required-motif`
- **Palette:** Emerald (`emerald`), accent `#9a5b0a`, wash `#fff5e6`
- **Composition:** Information Request
- **Information groups:** Application (organization name, application reference, application id, request timestamp, request reference); Requested information (specific missing, required document, document categories, instructions, deadline)
- **Lead:** A reviewer needs additional information before the application can move forward. The request is recorded below so you can respond item by item.
- **Next step:** Sign in and provide the requested items through the application workflow. If a request is unclear, contact support and quote the request reference.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 23. Your PesaGuard organization application has been approved

- **Key:** `organization_application_approved`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Approval Decision (`organization_application_approved-composition`); unique motif `organization_application_approved-motif`
- **Palette:** Emerald (`emerald`), accent `#16724f`, wash `#eaf6ef`
- **Composition:** Approval Decision
- **Information groups:** Decision (organization name, application reference, application id, approval timestamp, approved organization status)
- **Lead:** A PesaGuard administrator has approved your organization application. Workspace access is available only after provisioning and activation complete.
- **Next step:** Provisioning is a separate step. We’ll notify you when the required workspace setup is complete; approval alone does not activate dashboard access.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 24. Update on your PesaGuard organization application

- **Key:** `organization_application_rejected`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Application Decision (`organization_application_rejected-composition`); unique motif `organization_application_rejected-motif`
- **Palette:** Emerald (`emerald`), accent `#9f3e45`, wash `#fbefef`
- **Composition:** Application Decision
- **Information groups:** Decision record (organization name, application reference, application id, decision status, decision timestamp); Reason and options (permitted rejection reason, resubmission, reapplication, appeal, support)
- **Lead:** A PesaGuard administrator has recorded a decision on this organization application. The reason and available options are listed below.
- **Next step:** Review the decision and any stated reapplication or appeal conditions. Contact support if you need clarification; private reviewer notes are not included in this message.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 25. Your PesaGuard workspace is being prepared

- **Key:** `organization_provisioning_started`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Provisioning progress (`organization_provisioning_started-composition`); unique motif `organization_provisioning_started-motif`
- **Palette:** Emerald (`emerald`), accent `#315b72`, wash `#eef4f7`
- **Composition:** Provisioning Progress
- **Information groups:** Provisioning record (organization name, organization id, application reference, provisioning reference, start timestamp, provisioning status, current stage)
- **Lead:** The approved application has been accepted by the provisioning worker. The workspace is being prepared; it is not ready for sign-in yet.
- **Next step:** The system is configuring the organization workspace, owner membership, and tenant defaults. Check your application status for the persisted progress.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 26. Your PesaGuard workspace is ready

- **Key:** `organization_provisioned_successfully`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Workspace activation (`organization_provisioned_successfully-composition`); unique motif `organization_provisioned_successfully-motif`
- **Palette:** Emerald (`emerald`), accent `#16724f`, wash `#eaf6ef`
- **Composition:** Workspace Activation
- **Information groups:** Active workspace (organization name, organization id, activation timestamp, workspace activation status, primary organization administrator, integration configuration status, M-Pesa); Getting started (initial setup, member management, documentation, support)
- **Lead:** Your organization is active and the owner membership is in place. Sign in with your verified account to open PesaGuard.
- **Next step:** You can review organization settings, invite authorized teammates, and connect M-Pesa when you are ready. Skipping integration setup does not disable the active workspace.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 27. Action required: Organization provisioning failed

- **Key:** `organization_provisioning_failed`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`organization_provisioning_failed-composition`); unique motif `organization_provisioning_failed-motif`
- **Palette:** Plum (`plum`), accent `#9a5b0a`, wash `#fff5e6`
- **Composition:** Operations Incident
- **Information groups:** Affected organization (organization name, organization id, application id); Failure context (failed provisioning stage, failure timestamp, safe error category, retry status, correlation id); Ownership (assigned operational owner, admin diagnostic link)
- **Lead:** A workspace setup step could not complete. The application decision is preserved, and no activation is claimed. Review the safe diagnostic context below.
- **Next step:** Correct the listed prerequisite, inspect the organization’s provisioning status, and queue a new retry cycle through Operations. Do not mark the tenant active until the activation transaction succeeds.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 28. Organization status update - {{organization_name}}

- **Key:** `organization_status_changed`
- **Audience/category:** Organization owner/admin / onboarding
- **Layout:** Lifecycle Change (`organization_status_changed-composition`); unique motif `organization_status_changed-motif`
- **Palette:** Emerald (`emerald`), accent `#315b72`, wash `#eef4f7`
- **Composition:** Lifecycle Change
- **Information groups:** Status change (organization name, organization id, previous status, current status, effective timestamp, status change reason)
- **Lead:** An authorized administrator recorded a material change to your organization’s status. The effective state and available next step are shown below.
- **Next step:** Use the status link to review the workspace. If access is affected or the change looks unexpected, contact PesaGuard support.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 29. M-Pesa integration configuration saved

- **Key:** `mpesa_configuration_saved`
- **Audience/category:** Configuring administrator / integration
- **Layout:** Integration setup (`mpesa_configuration_saved-composition`); unique motif `mpesa_configuration_saved-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Setup
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** Your M-Pesa connection settings have been updated. Review the environment and current verification state.
- **Next step:** Verify configuration in Integration settings. Never send credentials by email.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 30. Action required: M-Pesa configuration validation failed

- **Key:** `mpesa_configuration_validation_failed`
- **Audience/category:** Integration administrator / integration
- **Layout:** Integration setup (`mpesa_configuration_validation_failed-composition`); unique motif `mpesa_configuration_validation_failed-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Setup
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** Your M-Pesa connection settings have been updated. Review the environment and current verification state.
- **Next step:** Verify configuration in Integration settings. Never send credentials by email.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 31. M-Pesa integration is connected

- **Key:** `mpesa_connection_established`
- **Audience/category:** Integration administrators / integration
- **Layout:** Integration health (`mpesa_connection_established-composition`); unique motif `mpesa_connection_established-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Health
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** The connection state has been verified. Review the integration details and available capabilities.
- **Next step:** Use Integration settings to review callbacks and the connection status.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 32. Alert: M-Pesa integration is experiencing issues

- **Key:** `mpesa_connection_degraded`
- **Audience/category:** Integration administrators and operations / integration
- **Layout:** Integration incident (`mpesa_connection_degraded-composition`); unique motif `mpesa_connection_degraded-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Incident
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** An integration condition requires attention. Review the affected connection and its current health state.
- **Next step:** Investigate the callback or connection state and retry only through authorized operations.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 33. M-Pesa integration connection restored

- **Key:** `mpesa_connection_recovered`
- **Audience/category:** Integration administrators and operations / integration
- **Layout:** Integration health (`mpesa_connection_recovered-composition`); unique motif `mpesa_connection_recovered-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Health
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** The connection state has been verified. Review the integration details and available capabilities.
- **Next step:** Use Integration settings to review callbacks and the connection status.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 34. Security alert: M-Pesa callback authentication failures

- **Key:** `mpesa_callback_authentication_failure`
- **Audience/category:** Integration administrators and operations / integration
- **Layout:** Integration incident (`mpesa_callback_authentication_failure-composition`); unique motif `mpesa_callback_authentication_failure-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Incident
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** An integration condition requires attention. Review the affected connection and its current health state.
- **Next step:** Investigate the callback or connection state and retry only through authorized operations.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 35. Alert: M-Pesa callback processing backlog detected

- **Key:** `mpesa_callback_backlog_alert`
- **Audience/category:** Operations and affected organization admins / integration
- **Layout:** Integration incident (`mpesa_callback_backlog_alert-composition`); unique motif `mpesa_callback_backlog_alert-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Incident
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** An integration condition requires attention. Review the affected connection and its current health state.
- **Next step:** Investigate the callback or connection state and retry only through authorized operations.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 36. Action required: M-Pesa integration credential renewal

- **Key:** `mpesa_credential_expiry_warning`
- **Audience/category:** Integration administrators / integration
- **Layout:** Integration incident (`mpesa_credential_expiry_warning-composition`); unique motif `mpesa_credential_expiry_warning-motif`
- **Palette:** River blue (`river`), accent `#176B80`, wash `#EAF4F6`
- **Composition:** Integration Incident
- **Information groups:** Connection (integration, source, environment, account, status); Health and action (callback, failure, backlog, last, credential, retry, timestamp)
- **Lead:** An integration condition requires attention. Review the affected connection and its current health state.
- **Next step:** Investigate the callback or connection state and retry only through authorized operations.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 37. Your data upload has been received

- **Key:** `data_upload_received`
- **Audience/category:** Uploader / data
- **Layout:** Data receipt (`data_upload_received-composition`); unique motif `data_upload_received-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Receipt
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** Your data submission has been recorded. Follow its processing status from the secure workspace.
- **Next step:** Monitor the import status; the receipt does not mean every row has been accepted.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 38. Data validation completed - {{filename}}

- **Key:** `data_validation_completed`
- **Audience/category:** Uploader and configured data administrators / data
- **Layout:** Validation summary (`data_validation_completed-composition`); unique motif `data_validation_completed-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Validation
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** Validation has finished. Review the outcome and correct any reported rows in the secure workspace.
- **Next step:** Open the validation results to inspect row-level errors before submitting a correction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 39. Your data upload could not be accepted

- **Key:** `data_upload_rejected`
- **Audience/category:** Uploader / data
- **Layout:** Data lifecycle notice (`data_upload_rejected-composition`); unique motif `data_upload_rejected-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Lifecycle
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** A data lifecycle event affects this upload or source. Review the state and next action below.
- **Next step:** Open the data source or import record to review its retained state.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 40. Data import completed successfully

- **Key:** `data_import_completed`
- **Audience/category:** Uploader and data administrators / data
- **Layout:** Data receipt (`data_import_completed-composition`); unique motif `data_import_completed-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Receipt
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** Your data submission has been recorded. Follow its processing status from the secure workspace.
- **Next step:** Monitor the import status; the receipt does not mean every row has been accepted.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 41. Data import failed - action required

- **Key:** `data_import_failed`
- **Audience/category:** Uploader, data administrators and operations when systemic / data
- **Layout:** Data lifecycle notice (`data_import_failed-composition`); unique motif `data_import_failed-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Lifecycle
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** A data lifecycle event affects this upload or source. Review the state and next action below.
- **Next step:** Open the data source or import record to review its retained state.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 42. Data quality alert - {{organization_name}}

- **Key:** `data_quality_threshold_breached`
- **Audience/category:** Data administrators / data
- **Layout:** Data quality alert (`data_quality_threshold_breached-composition`); unique motif `data_quality_threshold_breached-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Quality Alert
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** A configured data quality or freshness condition needs review. Use the source details below to investigate.
- **Next step:** Review the configured rule and source data before making changes.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 43. Data source freshness alert

- **Key:** `data_source_stale`
- **Audience/category:** Data/reconciliation administrators / data
- **Layout:** Data quality alert (`data_source_stale-composition`); unique motif `data_source_stale-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Quality Alert
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** A configured data quality or freshness condition needs review. Use the source details below to investigate.
- **Next step:** Review the configured rule and source data before making changes.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 44. Important: Data retention or deletion update

- **Key:** `data_retention_deletion_notice`
- **Audience/category:** Relevant organization administrators / data
- **Layout:** Data lifecycle notice (`data_retention_deletion_notice-composition`); unique motif `data_retention_deletion_notice-motif`
- **Palette:** Slate (`slate`), accent `#4C6072`, wash `#EDF2F5`
- **Composition:** Data Lifecycle
- **Information groups:** Upload or source (file, source, upload, import, reference); Processing outcome (record, accepted, rejected, quality, status, timestamp, issue)
- **Lead:** A data lifecycle event affects this upload or source. Review the state and next action below.
- **Next step:** Open the data source or import record to review its retained state.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 45. Reconciliation started - {{organization_name}}

- **Key:** `reconciliation_run_started`
- **Audience/category:** Requester and configured finance administrators / reconciliation
- **Layout:** Reconciliation run (`reconciliation_run_started-composition`); unique motif `reconciliation_run_started-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Reconciliation Run
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** A reconciliation run changed state. Review the period and run reference in the workspace.
- **Next step:** Open the run to review processing details and exceptions.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 46. Reconciliation completed - {{organization_name}}

- **Key:** `reconciliation_completed`
- **Audience/category:** Requester and configured finance/reconciliation administrators / reconciliation
- **Layout:** Financial operations summary (`reconciliation_completed-composition`); unique motif `reconciliation_completed-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Financial Summary
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** This summary reflects the recorded reconciliation period. Open the authenticated report for full financial detail.
- **Next step:** Open the report for the complete transaction-level reconciliation evidence.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 47. Reconciliation failed - action required

- **Key:** `reconciliation_failed`
- **Audience/category:** Requester and reconciliation administrators / reconciliation
- **Layout:** Reconciliation run (`reconciliation_failed-composition`); unique motif `reconciliation_failed-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Reconciliation Run
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** A reconciliation run changed state. Review the period and run reference in the workspace.
- **Next step:** Open the run to review processing details and exceptions.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 48. Reconciliation alert: Exception threshold exceeded

- **Key:** `reconciliation_exception_threshold_exceeded`
- **Audience/category:** Finance/reconciliation administrators / reconciliation
- **Layout:** Exception investigation (`reconciliation_exception_threshold_exceeded-composition`); unique motif `reconciliation_exception_threshold_exceeded-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Exception Investigation
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** Unresolved reconciliation exceptions need investigation. Review the counts and open the secured exception queue.
- **Next step:** Prioritize unresolved items in the authenticated exception queue.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 49. Action required: Unresolved reconciliation exceptions

- **Key:** `unresolved_exceptions_alert`
- **Audience/category:** Assigned owners and escalation recipients / reconciliation
- **Layout:** Exception investigation (`unresolved_exceptions_alert-composition`); unique motif `unresolved_exceptions_alert-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Exception Investigation
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** Unresolved reconciliation exceptions need investigation. Review the counts and open the secured exception queue.
- **Next step:** Prioritize unresolved items in the authenticated exception queue.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 50. Operational alert: Reconciliation backlog detected

- **Key:** `reconciliation_backlog_alert`
- **Audience/category:** Founder/Admin operations and affected organization administrators / operations
- **Layout:** Operations incident (`reconciliation_backlog_alert-composition`); unique motif `reconciliation_backlog_alert-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 51. Your daily reconciliation summary - {{date}}

- **Key:** `daily_reconciliation_summary`
- **Audience/category:** Opted-in finance/reconciliation users / digest
- **Layout:** Financial operations summary (`daily_reconciliation_summary-composition`); unique motif `daily_reconciliation_summary-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Financial Summary
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** This summary reflects the recorded reconciliation period. Open the authenticated report for full financial detail.
- **Next step:** Open the report for the complete transaction-level reconciliation evidence.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 52. Your weekly reconciliation report - {{week_range}}

- **Key:** `weekly_reconciliation_summary`
- **Audience/category:** Opted-in organization administrators and finance leads / digest
- **Layout:** Financial operations summary (`weekly_reconciliation_summary-composition`); unique motif `weekly_reconciliation_summary-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Financial Summary
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** This summary reflects the recorded reconciliation period. Open the authenticated report for full financial detail.
- **Next step:** Open the report for the complete transaction-level reconciliation evidence.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 53. High-priority risk alert - {{organization_name}}

- **Key:** `high_priority_risk_alert`
- **Audience/category:** Authorized risk investigators / risk
- **Layout:** Risk alert (`high_priority_risk_alert-composition`); unique motif `high_priority_risk_alert-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Risk Alert
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** A risk signal requires authorized review. This email contains a concise summary; investigate the full evidence in PesaGuard.
- **Next step:** Open the case in PesaGuard; sensitive evidence is available only to authorized users.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 54. New investigation case - {{case_id}}

- **Key:** `investigation_case_created`
- **Audience/category:** Investigation team / risk
- **Layout:** Case progress (`investigation_case_created-composition`); unique motif `investigation_case_created-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Progress
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case changed state. Review its current assignment and disposition in the secured case workspace.
- **Next step:** Open the case for its audit history and current next action.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 55. Investigation case assigned to you - {{case_id}}

- **Key:** `investigation_case_assigned`
- **Audience/category:** Assigned investigator / risk
- **Layout:** Case assignment (`investigation_case_assigned-composition`); unique motif `investigation_case_assigned-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Assignment
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case is assigned to you. Review the priority and take the next action in the secured case workspace.
- **Next step:** Open the case to review evidence, ownership, and the required disposition.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 56. Investigation case reassigned - {{case_id}}

- **Key:** `investigation_case_reassigned`
- **Audience/category:** New assignee and relevant previous assignee / risk
- **Layout:** Case assignment (`investigation_case_reassigned-composition`); unique motif `investigation_case_reassigned-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Assignment
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case is assigned to you. Review the priority and take the next action in the secured case workspace.
- **Next step:** Open the case to review evidence, ownership, and the required disposition.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 57. Escalated investigation requires attention - {{case_id}}

- **Key:** `investigation_case_escalated`
- **Audience/category:** Team lead and assigned investigator / risk
- **Layout:** Case progress (`investigation_case_escalated-composition`); unique motif `investigation_case_escalated-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Progress
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case changed state. Review its current assignment and disposition in the secured case workspace.
- **Next step:** Open the case for its audit history and current next action.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 58. Investigation update - {{case_id}}

- **Key:** `investigation_case_updated`
- **Audience/category:** Assigned investigator and subscribers / risk
- **Layout:** Case progress (`investigation_case_updated-composition`); unique motif `investigation_case_updated-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Progress
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case changed state. Review its current assignment and disposition in the secured case workspace.
- **Next step:** Open the case for its audit history and current next action.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 59. Investigation case resolved - {{case_id}}

- **Key:** `investigation_case_resolved`
- **Audience/category:** Assigned investigator and relevant subscribers / risk
- **Layout:** Case progress (`investigation_case_resolved-composition`); unique motif `investigation_case_resolved-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Case Progress
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** An investigation case changed state. Review its current assignment and disposition in the secured case workspace.
- **Next step:** Open the case for its audit history and current next action.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 60. Risk detection rule updated

- **Key:** `risk_rule_changed`
- **Audience/category:** Risk administrators and configured audit recipients / risk
- **Layout:** Risk alert (`risk_rule_changed-composition`); unique motif `risk_rule_changed-motif`
- **Palette:** Oxblood (`oxblood`), accent `#8F3E45`, wash `#F8EEEE`
- **Composition:** Risk Alert
- **Information groups:** Case identity (case, transaction, reference, organization); Assessment (severity, priority, reason, detected, owner, status)
- **Lead:** A risk signal requires authorized review. This email contains a concise summary; investigate the full evidence in PesaGuard.
- **Next step:** Open the case in PesaGuard; sensitive evidence is available only to authorized users.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 61. Your PesaGuard report is ready

- **Key:** `report_generation_completed`
- **Audience/category:** Report requester / reporting
- **Layout:** Report delivery (`report_generation_completed-composition`); unique motif `report_generation_completed-motif`
- **Palette:** Indigo (`indigo`), accent `#385C91`, wash `#EEF2F9`
- **Composition:** Report Ready
- **Information groups:** Report (report, export, file, period, format, reference); Availability (status, expiry, timestamp, access, download)
- **Lead:** Your requested report is ready in the authenticated workspace.
- **Next step:** Access the report through PesaGuard. Do not forward secure file links.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 62. Your PesaGuard report could not be generated

- **Key:** `report_generation_failed`
- **Audience/category:** Report requester / reporting
- **Layout:** Export lifecycle (`report_generation_failed-composition`); unique motif `report_generation_failed-motif`
- **Palette:** Indigo (`indigo`), accent `#385C91`, wash `#EEF2F9`
- **Composition:** Export Lifecycle
- **Information groups:** Report (report, export, file, period, format, reference); Availability (status, expiry, timestamp, access, download)
- **Lead:** The availability of an export has changed. Review the secure workspace for the current options.
- **Next step:** Generate a new export from the authenticated workspace if access has expired.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 63. Your data export is ready

- **Key:** `export_ready`
- **Audience/category:** Requester / reporting
- **Layout:** Report delivery (`export_ready-composition`); unique motif `export_ready-motif`
- **Palette:** Indigo (`indigo`), accent `#385C91`, wash `#EEF2F9`
- **Composition:** Report Ready
- **Information groups:** Report (report, export, file, period, format, reference); Availability (status, expiry, timestamp, access, download)
- **Lead:** Your requested report is ready in the authenticated workspace.
- **Next step:** Access the report through PesaGuard. Do not forward secure file links.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 64. Your PesaGuard export link has expired

- **Key:** `export_expired`
- **Audience/category:** Requester / reporting
- **Layout:** Export lifecycle (`export_expired-composition`); unique motif `export_expired-motif`
- **Palette:** Indigo (`indigo`), accent `#385C91`, wash `#EEF2F9`
- **Composition:** Export Lifecycle
- **Information groups:** Report (report, export, file, period, format, reference); Availability (status, expiry, timestamp, access, download)
- **Lead:** The availability of an export has changed. Review the secure workspace for the current options.
- **Next step:** Generate a new export from the authenticated workspace if access has expired.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 65. Data export generation failed

- **Key:** `export_generation_failed`
- **Audience/category:** Requester / reporting
- **Layout:** Export lifecycle (`export_generation_failed-composition`); unique motif `export_generation_failed-motif`
- **Palette:** Indigo (`indigo`), accent `#385C91`, wash `#EEF2F9`
- **Composition:** Export Lifecycle
- **Information groups:** Report (report, export, file, period, format, reference); Availability (status, expiry, timestamp, access, download)
- **Lead:** The availability of an export has changed. Review the secure workspace for the current options.
- **Next step:** Generate a new export from the authenticated workspace if access has expired.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 66. Your PesaGuard subscription has been updated

- **Key:** `plan_changed`
- **Audience/category:** Billing contact and organization owner / billing
- **Layout:** Subscription state (`plan_changed-composition`); unique motif `plan_changed-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Subscription State
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 67. Your PesaGuard usage is approaching its limit

- **Key:** `usage_approaching_limit`
- **Audience/category:** Organization owner/admin / billing
- **Layout:** Payment action (`usage_approaching_limit-composition`); unique motif `usage_approaching_limit-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Payment Action
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 68. Your PesaGuard usage limit has been reached

- **Key:** `usage_limit_reached`
- **Audience/category:** Organization owner/admin / billing
- **Layout:** Payment action (`usage_limit_reached-composition`); unique motif `usage_limit_reached-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Payment Action
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 69. Your PesaGuard invoice is available

- **Key:** `invoice_issued`
- **Audience/category:** Billing contact / billing
- **Layout:** Invoice notice (`invoice_issued-composition`); unique motif `invoice_issued-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Invoice Notice
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 70. Payment received - PesaGuard

- **Key:** `payment_receipt`
- **Audience/category:** Billing contact / billing
- **Layout:** Payment receipt (`payment_receipt-composition`); unique motif `payment_receipt-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Payment Receipt
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 71. Payment unsuccessful - action required

- **Key:** `payment_failed`
- **Audience/category:** Billing contact and organization owner / billing
- **Layout:** Payment action (`payment_failed-composition`); unique motif `payment_failed-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Payment Action
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 72. Your PesaGuard subscription has been suspended

- **Key:** `subscription_suspended`
- **Audience/category:** Organization owner / billing
- **Layout:** Subscription state (`subscription_suspended-composition`); unique motif `subscription_suspended-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Subscription State
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 73. Your PesaGuard subscription has been restored

- **Key:** `subscription_restored`
- **Audience/category:** Organization owner / billing
- **Layout:** Subscription state (`subscription_restored-composition`); unique motif `subscription_restored-motif`
- **Palette:** Brass (`brass`), accent `#6E5520`, wash `#F7F3E8`
- **Composition:** Subscription State
- **Information groups:** Account (customer, organization, plan, invoice, subscription); Amount and status (amount, currency, payment, status, due, period)
- **Lead:** This is a design preview for a conditional billing email. Billing event delivery is not enabled in the application.
- **Next step:** Do not use this preview as an invoice, payment receipt, payment request, or account instruction.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 74. We received your PesaGuard support request

- **Key:** `support_request_received`
- **Audience/category:** Requester and Founder/Admin support inbox / support
- **Layout:** Support case (`support_request_received-composition`); unique motif `support_request_received-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Support Case
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** There is an update to your support request. Continue the conversation through the support workspace.
- **Next step:** Reply from the authenticated support case so the update remains attached to its record.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 75. Your support request has been assigned

- **Key:** `support_request_assigned`
- **Audience/category:** Assigned support staff / support
- **Layout:** Support case (`support_request_assigned-composition`); unique motif `support_request_assigned-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Support Case
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** There is an update to your support request. Continue the conversation through the support workspace.
- **Next step:** Reply from the authenticated support case so the update remains attached to its record.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 76. Update on your PesaGuard support request

- **Key:** `support_request_updated`
- **Audience/category:** Requester / support
- **Layout:** Support case (`support_request_updated-composition`); unique motif `support_request_updated-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Support Case
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** There is an update to your support request. Continue the conversation through the support workspace.
- **Next step:** Reply from the authenticated support case so the update remains attached to its record.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 77. Your PesaGuard support request has been resolved

- **Key:** `support_request_resolved`
- **Audience/category:** Requester / support
- **Layout:** Support case (`support_request_resolved-composition`); unique motif `support_request_resolved-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Support Case
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** There is an update to your support request. Continue the conversation through the support workspace.
- **Next step:** Reply from the authenticated support case so the update remains attached to its record.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 78. Scheduled PesaGuard maintenance - {{maintenance_date}}

- **Key:** `scheduled_maintenance_announcement`
- **Audience/category:** Affected organization administrators / support
- **Layout:** Service announcement (`scheduled_maintenance_announcement-composition`); unique motif `scheduled_maintenance_announcement-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Service Announcement
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** This service notice describes a scheduled change and its expected operational impact.
- **Next step:** Review the status page for any confirmed updates to the maintenance window.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 79. Service incident reported - {{incident_id}}

- **Key:** `service_incident_opened`
- **Audience/category:** Affected organizations and operations / support
- **Layout:** Service incident (`service_incident_opened-composition`); unique motif `service_incident_opened-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Service Incident
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** This service incident has a new status. Review affected components and the latest confirmed update.
- **Next step:** Follow the status page for verified service updates.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 80. Update on PesaGuard service incident - {{incident_id}}

- **Key:** `service_incident_update`
- **Audience/category:** Affected organizations / support
- **Layout:** Service incident (`service_incident_update-composition`); unique motif `service_incident_update-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Service Incident
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** This service incident has a new status. Review affected components and the latest confirmed update.
- **Next step:** Follow the status page for verified service updates.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 81. PesaGuard service incident resolved - {{incident_id}}

- **Key:** `service_incident_resolved`
- **Audience/category:** Affected organizations / support
- **Layout:** Service incident (`service_incident_resolved-composition`); unique motif `service_incident_resolved-motif`
- **Palette:** Blue grey (`bluegrey`), accent `#426479`, wash `#EEF3F6`
- **Composition:** Service Incident
- **Information groups:** Service request (request, case, incident, reference, component); Update (status, owner, impact, window, timestamp, next, resolution)
- **Lead:** This service incident has a new status. Review affected components and the latest confirmed update.
- **Next step:** Follow the status page for verified service updates.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 82. New organization application - {{organization_name}}

- **Key:** `new_organization_submission`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Review queue (`new_organization_submission-composition`); unique motif `new_organization_submission-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Review Queue
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** A new onboarding item is ready for authorized operations review.
- **Next step:** Open the operations queue and act only under the required review permissions.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 83. New assisted onboarding request - {{request_id}}

- **Key:** `new_assisted_onboarding_request`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`new_assisted_onboarding_request-composition`); unique motif `new_assisted_onboarding_request-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 84. Documents awaiting verification - {{organization_name}}

- **Key:** `documents_awaiting_review`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Review queue (`documents_awaiting_review-composition`); unique motif `documents_awaiting_review-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Review Queue
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** A new onboarding item is ready for authorized operations review.
- **Next step:** Open the operations queue and act only under the required review permissions.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 85. Organization approval required - {{organization_name}}

- **Key:** `organization_awaiting_approval`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Review queue (`organization_awaiting_approval-composition`); unique motif `organization_awaiting_approval-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Review Queue
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** A new onboarding item is ready for authorized operations review.
- **Next step:** Open the operations queue and act only under the required review permissions.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 86. Critical: Tenant provisioning failure - {{organization_id}}

- **Key:** `provisioning_failure`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`provisioning_failure-composition`); unique motif `provisioning_failure-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/onboarding`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 87. Operational alert: Daraja integration incident

- **Key:** `mpesa_integration_incident`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`mpesa_integration_incident-composition`); unique motif `mpesa_integration_incident-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 88. Critical: Data pipeline processing failure

- **Key:** `data_pipeline_failure`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`data_pipeline_failure-composition`); unique motif `data_pipeline_failure-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/workspace`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 89. Critical: Reconciliation worker failure

- **Key:** `reconciliation_worker_failure`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Operations incident (`reconciliation_worker_failure-composition`); unique motif `reconciliation_worker_failure-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/reconciliation`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 90. Operational alert: Email delivery failures detected

- **Key:** `email_delivery_failure`
- **Audience/category:** Founder/Admin operations / operations
- **Layout:** Delivery diagnostic (`email_delivery_failure-composition`); unique motif `email_delivery_failure-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Delivery Diagnostic
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** A transactional email delivery attempt needs review. Provider state and retries are summarized below.
- **Next step:** Check the outbox and provider webhook state before replaying the notification.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 91. Critical platform security alert - {{alert_id}}

- **Key:** `platform_security_alert`
- **Audience/category:** Authorized security administrators / operations
- **Layout:** Operations incident (`platform_security_alert-composition`); unique motif `platform_security_alert-motif`
- **Palette:** Plum (`plum`), accent `#633F77`, wash `#F3EEF6`
- **Composition:** Operations Incident
- **Information groups:** Affected service or tenant (organization, tenant, component, queue, worker, provider); Incident context (failure, severity, status, retry, attempt, correlation, reference, timestamp, owner)
- **Lead:** An operational event needs investigation. Use the diagnostic reference to review the current state.
- **Next step:** Review the admin destination and record recovery actions in the incident workflow.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

## 92. PesaGuard daily operations report - {{date}}

- **Key:** `daily_platform_operations_digest`
- **Audience/category:** Founder/Admin operations / digest
- **Layout:** Operations digest (`daily_platform_operations_digest-composition`); unique motif `daily_platform_operations_digest-motif`
- **Palette:** Forest green (`forest`), accent `#0B2E24`, wash `#EAF2EE`
- **Composition:** Operations Digest
- **Information groups:** Run and period (period, run, date, timestamp, organization); Reconciliation results (total, matched, unmatched, exception, amount, rate)
- **Lead:** This operations digest summarizes persisted platform events for the reporting window.
- **Next step:** Open the operations dashboard for the live state and detailed audit trail.
- **CTA destination:** `/dashboard`
- **Renderer:** Email Studio catalog renderer
- **Preview:** Safe synthetic preview available

