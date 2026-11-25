# Authentication Repair: Test Report

## Executed successfully

### Backend

Command:

```bash
cd api.pesaguard
uv run --python 3.12 --no-project \
  --with-requirements pesaguard_backend_pipeline/requirements-dev.txt \
  pytest -q \
  pesaguard_backend_pipeline/tests/test_auth_lifecycle.py \
  pesaguard_backend_pipeline/tests/test_password_credentials.py \
  pesaguard_backend_pipeline/tests/test_otp.py \
  pesaguard_backend_pipeline/tests/test_password_reset_links.py \
  pesaguard_backend_pipeline/tests/test_email_resend.py \
  pesaguard_backend_pipeline/tests/test_login_hardening.py \
  pesaguard_backend_pipeline/tests/test_base_schema_migrations.py \
  pesaguard_backend_pipeline/tests/test_public_status.py
```

Result: **119 passed**, with one Starlette/httpx deprecation warning. Coverage includes
login and credential compatibility, OTP lifecycle, generic recovery and throttling,
reset-token expiry/reuse/session revocation, provider failure/acceptance, signed
Resend delivery and duplicate handling, and migration round-trip/head validation.

The focused regression for Resend full-payload persistence was observed failing
before the correction (the persisted callback omitted `created_at`) and passed
afterward. The signed route test confirms auth-email delivery updates and stores
the complete callback plus raw-body hash.

### Frontend

```bash
cd app.pesaguard
node node_modules/typescript/bin/tsc -p tsconfig.app.json --noEmit
node --test tests/authContract.test.mjs tests/authFlow.test.mjs tests/authPipeline.test.mjs
```

- TypeScript check — passed.
- Auth contract/flow/pipeline tests — **106 passed**.
- Focused verification UI regressions in `authPages.test.mjs` — **2 passed**.
- A broader frontend authentication run captured **293 passed, 1 failed**. The
  remaining failure is the existing
  `connection and resource status surfaces hide HTTP status codes and request paths`
  assertion in `authPages.test.mjs`, which checks `ApiResourcePage` source for
  `result.status`/`result.path`; it is unrelated to the authentication recovery
  change and was not modified.

## Not executed

- No real Resend request or recipient delivery test.
- No production/staging database migration or account-level end-to-end scenario.
- No browser test against a running deployed API and frontend.

Accordingly, the automated code paths are verified with mocks/local test
databases, but production scenarios A–D are not claimed as completed.

