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

## Live event runner

`scripts/verify_resend_live.py --send-live` sends the 21 synthetic event samples to
the configured test inbox. Use `--start-at EVENT_NAME` to resume after a partial run
without replaying earlier messages, and `--end-at EVENT_NAME` to cap a batch
(inclusive). The report distinguishes provider acceptance from final inbox delivery;
check provider delivery events before claiming receipt.

Email Studio queues its test sends through the verified-user catalog path and
transactional outbox. All 78 send-enabled catalog templates are covered through the
outbox worker and centralized email provider in `test_communications_intelligence.py`.
The six credential/invitation templates remain restricted to their secret-safe
existing flows. Eight billing templates remain disabled until billing is implemented.
