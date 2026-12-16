# Testing guide

Run focused onboarding and communications tests from `api.pesaguard`: `pytest pesaguard_backend_pipeline/tests/test_auth_lifecycle.py -k provisioning` and related email catalogue/outbox/webhook tests. Run migration upgrade/downgrade against a disposable database. Deterministically test approved job enqueue, concurrent claims, same-cycle dedup, retry cycle increment, activation precondition failure, rejection suppression, and M-Pesa-not-configured activation. Provider tests must mock Resend; live delivery requires approved test recipients and recorded environment evidence.
