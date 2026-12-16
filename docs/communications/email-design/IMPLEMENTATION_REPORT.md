# PesaGuard email redesign implementation report

## Result

The registered email catalog renderer provides category-aware palettes, event-selected compositions and information groups, event-specific lead/next-step copy, plain-text rendering, synthetic preview markers, and recipient-aware footer guidance. The shared delivery frame is rendered by `email_branding.render_branded_email()`; the catalog does not create a second shell. The wrapper adds the PesaGuard brand mark, preheader, support guidance, and validated footer links.

## Audit and design-system documents

- [TEMPLATE_INVENTORY_AND_INITIAL_AUDIT.md](TEMPLATE_INVENTORY_AND_INITIAL_AUDIT.md): 92-event catalog inventory, categories, secure renderer boundaries, and old-layout audit.
- [DESIGN_SYSTEM.md](DESIGN_SYSTEM.md): brand, palettes, composition and verification rules.
- [TEMPLATE_DESIGN_SPECIFICATIONS.md](TEMPLATE_DESIGN_SPECIFICATIONS.md): individual event, audience, composition, grouping, copy, CTA, and renderer specification for all 92 entries.
- [DESIGN_ENGINE_VALIDATION.md](DESIGN_ENGINE_VALIDATION.md): current runtime composition mapping, unique design code, subject, audience, CTA, sender event, and rendering path for all 92 entries.

## Verification performed

- Local validation on 2026-12-04: **143 passed** across catalog rendering, SMTP/Resend adapters, provider service, transactional outbox, notification event queue, communications product/intelligence, status email, Resend CLI, and webhook-manager tests.
- Focused auth/onboarding notification validation: **9 passed, 65 deselected**.
- Additional status-email, Resend CLI, and webhook-manager validation: **14 passed**.
- Catalog inventory has 92 registered keys, 92 content specifications, and 92 design specifications. All 43 composition identifiers have renderer branches; the onboarding stories have explicit key-to-composition mappings. Catalog preview coverage includes 86 safe synthetic previews; six credential-bearing flows are excluded from generic preview and test-send.
- The event-wiring audit records 48 catalog outbox producers, 25 catalog-only entries, 8 billing-gated entries, 6 dedicated/protected flows, and other separate/scheduled flows. These counts do not establish provider delivery; see [the event wiring audit](../../integrations/communications/EMAIL_CATALOG_IMPLEMENTATION_AUDIT.md).
- Test-send availability is 78 catalog templates; eight gated billing templates are preview-only.
- The shared wrapper only permits status preference/unsubscribe capability fragments in the constrained `manage=<token>` or `unsubscribe=<token>` form on `status.pesaguard.co.ke`; other footer hosts/fragments are rejected.
- Approval copy distinguishes application approval from workspace activation and M-Pesa connection. Import and high-priority risk notices also retain their reconciliation/fraud caveats; skipped M-Pesa configuration is shown only when the recorded field says it was skipped.
- Direct-module import validation resolved all 92 designs. Ruff reported no issues in the changed Python files.
- Commands run:
  - `./.venv/bin/pytest -q pesaguard_backend_pipeline/tests/test_email_catalog.py pesaguard_backend_pipeline/tests/test_email_templates.py pesaguard_backend_pipeline/tests/test_email_service_resend.py pesaguard_backend_pipeline/tests/test_email_resend.py pesaguard_backend_pipeline/tests/test_resend_provider.py pesaguard_backend_pipeline/tests/test_email_smtp.py pesaguard_backend_pipeline/tests/test_transaction_outbox.py pesaguard_backend_pipeline/tests/test_transaction_outbox_queue.py pesaguard_backend_pipeline/tests/test_notification_event_queue.py pesaguard_backend_pipeline/tests/test_communications_product.py pesaguard_backend_pipeline/tests/test_communications_intelligence.py pesaguard_backend_pipeline/tests/test_status_email_templates.py pesaguard_backend_pipeline/tests/test_resend_live_cli.py pesaguard_backend_pipeline/tests/test_webhook_manager.py` — **143 passed**.
  - `./.venv/bin/pytest -q pesaguard_backend_pipeline/tests/test_auth_lifecycle.py pesaguard_backend_pipeline/tests/test_onboarding_queue.py -k 'email or notification or mail or invite'` — **9 passed, 65 deselected**.
  - `./.venv/bin/pytest -q pesaguard_backend_pipeline/tests/test_status_email_templates.py pesaguard_backend_pipeline/tests/test_resend_live_cli.py pesaguard_backend_pipeline/tests/test_webhook_manager.py` — **14 passed**.
- No Resend send, webhook round trip, staging migration, or inbox receipt was performed in this validation run.
- Browser screenshots were **not captured**. Chrome crashed with `SIGTRAP` in the available sandbox; Firefox could not create its required runtime directory. No desktop/mobile visual inspection is claimed.
- A prior separate test-send report records provider acceptance for 78 synthetic previews. That historical acceptance is not delivery or inbox evidence and was not repeated here; see [TEST_SEND_REPORT.md](TEST_SEND_REPORT.md).
- `validate_email_design_catalog()` can be run from the communications package and is exercised for all 92 templates by `test_notification_catalog_uses_per_template_design_for_all_events`.

## Status by template

Status vocabulary follows the requested categories. Because browser rendering and real email-client rendering were not verified, no template is marked fully verified.

| # | Template | Status | Verification note |
|---:|---|---|---|
| 1 | `email_verification` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 2 | `email_verification_reminder` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 3 | `password_reset` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 4 | `password_changed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 5 | `new_device_sign_in` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 6 | `suspicious_sign_in` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 7 | `mfa_enabled` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 8 | `mfa_disabled` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 9 | `account_email_changed` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 10 | `account_suspended` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 11 | `account_restored` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 12 | `invitation_received` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 13 | `invitation_accepted` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 14 | `invitation_expiring` | REDESIGNED, NOT FULLY VERIFIED | Dedicated secret-safe renderer; synthetic preview unavailable |
| 15 | `invitation_expired` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 16 | `assisted_onboarding_request_received` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 17 | `assisted_onboarding_confirmation` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 18 | `organization_application_submitted` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 19 | `organization_application_under_review` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 20 | `document_uploaded_confirmation` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 21 | `document_rejected` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 22 | `additional_information_required` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 23 | `organization_application_approved` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 24 | `organization_application_rejected` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 25 | `organization_provisioning_started` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 26 | `organization_provisioned_successfully` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 27 | `organization_provisioning_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 28 | `organization_status_changed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 29 | `mpesa_configuration_saved` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 30 | `mpesa_configuration_validation_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 31 | `mpesa_connection_established` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 32 | `mpesa_connection_degraded` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 33 | `mpesa_connection_recovered` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 34 | `mpesa_callback_authentication_failure` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 35 | `mpesa_callback_backlog_alert` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 36 | `mpesa_credential_expiry_warning` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 37 | `data_upload_received` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 38 | `data_validation_completed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 39 | `data_upload_rejected` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 40 | `data_import_completed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 41 | `data_import_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 42 | `data_quality_threshold_breached` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 43 | `data_source_stale` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 44 | `data_retention_deletion_notice` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 45 | `reconciliation_run_started` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 46 | `reconciliation_completed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 47 | `reconciliation_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 48 | `reconciliation_exception_threshold_exceeded` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 49 | `unresolved_exceptions_alert` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 50 | `reconciliation_backlog_alert` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 51 | `daily_reconciliation_summary` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 52 | `weekly_reconciliation_summary` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 53 | `high_priority_risk_alert` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 54 | `investigation_case_created` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 55 | `investigation_case_assigned` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 56 | `investigation_case_reassigned` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 57 | `investigation_case_escalated` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 58 | `investigation_case_updated` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 59 | `investigation_case_resolved` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 60 | `risk_rule_changed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 61 | `report_generation_completed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 62 | `report_generation_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 63 | `export_ready` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 64 | `export_expired` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 65 | `export_generation_failed` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 66 | `plan_changed` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 67 | `usage_approaching_limit` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 68 | `usage_limit_reached` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 69 | `invoice_issued` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 70 | `payment_receipt` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 71 | `payment_failed` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 72 | `subscription_suspended` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 73 | `subscription_restored` | REDESIGNED, NOT FULLY VERIFIED | Safe preview; real test send disabled by feature gate |
| 74 | `support_request_received` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 75 | `support_request_assigned` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 76 | `support_request_updated` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 77 | `support_request_resolved` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 78 | `scheduled_maintenance_announcement` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 79 | `service_incident_opened` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 80 | `service_incident_update` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 81 | `service_incident_resolved` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 82 | `new_organization_submission` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 83 | `new_assisted_onboarding_request` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 84 | `documents_awaiting_review` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 85 | `organization_awaiting_approval` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 86 | `provisioning_failure` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 87 | `mpesa_integration_incident` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 88 | `data_pipeline_failure` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 89 | `reconciliation_worker_failure` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 90 | `email_delivery_failure` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 91 | `platform_security_alert` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |
| 92 | `daily_platform_operations_digest` | REDESIGNED, NOT FULLY VERIFIED | Catalog render/tests pass; browser/client screenshots unavailable |

## Files changed for the email redesign

- `pesaguard_backend_pipeline/communications/email_catalog_design.py` — composition selection and HTML/plain-text renderers.
- `pesaguard_backend_pipeline/communications/email_catalog.py` — catalog renderer integration.
- `pesaguard_backend_pipeline/communications/email_studio.py` — synthetic preview catalog and onboarding samples.
- `pesaguard_backend_pipeline/email_branding.py` — compact branded email shell and default footer links.
- `pesaguard_backend_pipeline/tests/test_email_catalog.py`, `tests/test_communications_intelligence.py`, `tests/test_auth_lifecycle.py` — updated design assertions and regression coverage.

## Remaining limitations

- Email Studio may expose preview and test-send separately; secure credential-bearing events must continue to use their own application flow.
- Six secure flows need dedicated visual screenshots without generating live-looking credentials; this was not possible in the current browser sandbox.
- Desktop/mobile screenshots and email-client compatibility checks remain outstanding.
- Final inbox delivery remains unverified; Resend acceptance is not proof of inbox placement.
