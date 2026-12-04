# Organization onboarding email testing

## Executed

- Catalog/spec/design suite: 58 passing tests.
- Assisted onboarding recipient wiring: 2 passing tests.
- Signed Resend and communications regression suites passed in prior focused runs.

Relevant commands:

```bash
python -m pytest pesaguard_backend_pipeline/tests/test_email_catalog.py pesaguard_backend_pipeline/tests/test_communications_intelligence.py -q
python -m pytest pesaguard_backend_pipeline/tests/test_public_contact.py -k 'assisted_request_catalog_email or access_application_catalog_email' -q
ruff check src/pesaguard/modules/onboarding/assisted_intake.py pesaguard_backend_pipeline/communications/email_catalog.py pesaguard_backend_pipeline/tests/test_public_contact.py
```

Mocked provider tests verify payload, idempotency, rendering, and outbox behavior.
They do not prove real Resend delivery.
