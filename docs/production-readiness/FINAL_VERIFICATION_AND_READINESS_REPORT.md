# Final Verification & Readiness Report

**Generated:** 2026-11-20

## 1. Overall Status

**NOT READY — BLOCKERS REMAINING**

The codebase has substantial executable coverage and several frontend/backend suites are green, but the complete API suite is not green:

- `1080 passed`
- `76 failed`
- `8 errors`
- `6 skipped`
- `374.09s`

The 76 failures and 8 errors are concentrated in stale fixtures, missing live-service setup, module/fixture aliasing, and incomplete production integration/contract coverage. The focused auth/mailer/Textbee batch passes `72/72`.

## 2. Test Execution Summary

| Suite / App | Command Run | Total | Passed | Failed | Skipped | Status |
|---|---|---:|---:|---:|---:|---|
| PesaGuard API | `pytest -v --tb=short` | 1172 | 1080 | 76 | 6 | **NOT GREEN** |
| API auth/mailer/Textbee focus | Selected auth, OTP, mail, and Textbee pytest suites | 72 | 72 | 0 | 0 | **PASS** |
| API registration hardening | `pytest test_registration_hardening.py` | 4 | 4 | 0 | 0 | **PASS** |
| Vite tenant dashboard | `npm test` | 251 | 251 | 0 | 0 | **PASS** |
| Vite tenant dashboard | `npm run typecheck` | 1 | 1 | 0 | 0 | **PASS** |
| Vite tenant dashboard | `npm run build` | 1 | 1 | 0 | 0 | **PASS** |
| Public Next.js site | `npm test` | 45 | 45 | 0 | 0 | **PASS** |
| Public Next.js site | `npm run typecheck` | 1 | 1 | 0 | 0 | **PASS** |
| Public Next.js site | `npm run build` | 57 routes | 57 | 0 | 0 | **PASS** |
| Next.js dashboard app | `npm test` | 16 | 16 | 0 | 0 | **PASS** |
| Next.js dashboard app | `npm run typecheck` | 1 | 1 | 0 | 0 | **PASS** |
| Next.js dashboard app | `npm run build` | 28 routes | 28 | 0 | 0 | **PASS** |
| Status site | `npm run check` | 161 | 161 | 0 | 0 | **PASS** |
| Status site build | Temporary writable dist | 1 | 1 | 0 | 0 | **PASS** |
| Status backend | `pytest -q` | 18 | 18 | 0 | 0 | **PASS** |
| Documentation site | `npm run check:strict` | 154 pages, 4136 links | 154 | 0 | 0 | **PASS** |
| Documentation site | `npm run build` | 204 files | 204 | 0 | 0 | **PASS** |
| Sync tool | `pytest -q` | 9 | 9 | 0 | 0 | **PASS** |
| Operations service | `pytest -q` | 37 | 37 | 0 | 0 | **PASS** |

`node v22.22.0` and `npm v10.9.4` were installed session-locally from the official Node distribution. No project `.env` file was changed or staged.

## 3. Detailed Root-Cause & Fix Log

| Severity | Area | File / Test | Root Cause | Fix Applied |
|---|---|---|---|---|
| High | Test isolation | `api.pesaguard/pesaguard_backend_pipeline/tests/conftest.py` | Fixed `/tmp/pesaguard-test.sqlite3` state could become readonly or collide across reruns. | Changed setup to a unique temporary SQLite file per pytest process. |
| High | Backup startup | `api.pesaguard/pesaguard_backend_pipeline/backup_postgres.py:45` | Blank `PESAGUARD_BACKUP_RETENTION_DAYS` raised `ValueError` during import. | Added bounded parsing with a safe default of 30 days. |
| Medium | PostgreSQL CLI | `api.pesaguard/pesaguard_backend_pipeline/operations/run_postgres_load_test.py` | CLI imported deprecated `psycopg2` directly; runtime may provide psycopg 3. | Added psycopg 3 primary import with psycopg2 compatibility fallback. |
| Medium | Test collection | `api.pesaguard/pytest.ini` | Operational load script was being collected as a test module. | Added test filename and operations-directory exclusions. |
| High | Auth response | `api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py` | Missing normalized email lookup route. | Added `POST /auth/check-email` with normalized tenant-scoped lookup. |
| Medium | Auth discovery | `api.pesaguard/pesaguard_backend_pipeline/app_4_advanced_features.py` | Missing sign-in options/passkey route mounts requested by frontend. | Added sign-in options and fail-closed passkey options/verification routes. |
| High | Messaging | `api.pesaguard/pesaguard_backend_pipeline/communications/mailer.py` | Welcome sender used the generic PesaGuard name instead of the dedicated welcome sender name. | Configured `PesaGuard Welcome <welcome@pesaguard.co.ke>` and event-specific precedence. |
| High | Textbee webhook | `api.pesaguard/pesaguard_backend_pipeline/security_helpers.py:69` | Missing `Content-Length` could consume raw request bytes before signature verification. | Cache raw bytes and restore the WSGI input/cache before downstream verification. |
| Medium | Textbee tests | `api.pesaguard/pesaguard_backend_pipeline/tests/test_communications_textbee.py` | Fixed timestamps were outside the allowed signature window. | Updated signature fixtures to use the current test timestamp. |
| High | Vite build | `app.pesaguard/vite.config.ts`, `app.pesaguard/package.json` | Root-owned `dist/` and Vite temp directories blocked builds in the shared environment. | Added temporary build/cache/out directories and runner config loading. |
| Medium | Vite build info | `app.pesaguard/tsconfig.app.json` | Build-info cache pointed into root-owned `node_modules/.tmp`. | Redirected build info to a workspace-local temp directory. |
| Medium | Auth UI | `app.pesaguard/src/pages/auth/AuthPages.tsx` | Verification resend success could be represented ambiguously or as duplicate feedback. | Resend now produces one success inline banner and no duplicate toast. |
| Medium | OAuth UI | `app.pesaguard/src/components/auth/SocialLogins.tsx` | Visible Google controls implied a working backend OAuth flow. | Disabled the control and showed an explicit unavailable message; Microsoft UI remains absent. |
| Medium | Public build | `public.pesaguard/next.config.ts` | Public Next build used a root-owned `.next` directory. | Added `NEXT_DIST_DIR` support for a writable temporary build output. |
| Medium | Status build | `status.pesaguard/scripts/build-site.sh` | Status build deleted root-owned `dist/` assets. | Added `PESAGUARD_STATUS_DIST_DIR` output override. |
| Medium | Docs build | `docs.pesaguard.co.ke/scripts/build-site.js` | Docs build deleted root-owned `dist/`. | Added `PESAGUARD_DOCS_DIST_DIR` output override. |
| Medium | Stale app tests | `app.pesaguard/tests/authPages.test.mjs` | Several assertions modeled removed Google OAuth/UI and duplicate mount toast behavior. | Updated assertions to verify disabled OAuth, inline MFA/OTP feedback, and one feedback surface. |
| Medium | Test module imports | `app.pesaguard/tests/authPipeline.test.mjs` | Transpiled API module imports could not resolve the new `./importFile` module. | Added a data-URL shim for `importFile.ts` in the test transpilation harness. |

## 4. Coverage & System Health Matrix

| System / Capability | Status | Evidence / Gap |
|---|---|---|
| Auth registration/login/OTP | **PARTIAL PASS** | Focused API auth suites pass `72/72`; full suite still has auth/resilience fixture failures. |
| Normalized email and verified duplicate handling | **PASS** | Registration hardening suite: `4/4` passed. |
| OTP expiry/cooldown/attempt limits | **PARTIAL PASS** | OTP unit/focused suites pass; full-suite environment/stale fixtures remain. |
| Resend/SMTP serial failover | **PASS — MOCKED** | Combined focused auth/mailer/Textbee suite passes `72/72`; no live provider delivery was executed. |
| Textbee SMS signature/body handling | **PASS — MOCKED** | Combined focused suite passes timestamp/signature and raw-body cases; live gateway health remains external. |
| Session cookies/CORS/refresh race | **PASS** | Dashboard unit suites and refresh/OTP focused regressions pass. |
| Onboarding persistence/resume | **PARTIAL PASS** | Implementation exists; full backend onboarding/workflow tests have setup errors. |
| Webhook replay/idempotency | **NOT FULLY VERIFIED** | Event/consumer/DLQ suites remain failing or require live Redis/Kafka/PostgreSQL. |
| Minor-unit/decimal money | **PARTIAL PASS** | Focused decimal tests exist, but the broad suite is not green. |
| Multi-tenant isolation | **PARTIAL PASS** | Tenant scoping code exists; `76` remaining broad-suite failures include tenant/auth fixtures that must be isolated. |
| Streaming/DLQ/worker | **NOT VERIFIED** | No green full suite; Kafka/Redpanda/PostgreSQL/live broker setup remains external. |
| File ingestion/chunking | **PARTIAL PASS** | Batch/connector suites passed in prior targeted batches; full broad suite remains red. |
| Secret/log redaction | **PASS** | Focused mail/Textbee/auth tests redact OTPs, recipient emails, and provider secrets. |
| Frontend tests/typecheck/build | **PASS** | Vite `251/251`, public `45/45`, dashboard `16/16`, builds completed. |
| Frontend error boundaries | **PASS** | Existing boundaries and 251 Vite assertions pass. |

## 5. Full-Suite Remaining Failure Classification

The complete API rerun produced `76 failed, 1080 passed, 8 errors`.

The remaining failures include:

- Redis/Kafka/Redpanda/PostgreSQL availability and fixture configuration.
- Application environment aliases conflicting in test monkeypatches.
- Module identity/import alias differences for Redis, comms, and observability.
- Stale fixed timestamps in external-webhook fixtures.
- Live production smoke tests that intentionally require a deployed base URL.
- Workflow API database setup errors.
- Broad OpenAPI/route-inventory drift and contract assertions.
- Backup restore fixtures that pass directories instead of target databases.

These are not cleared by disabling tests or skipping failures. They remain release blockers until run against an isolated PostgreSQL/Redis/Kafka environment with authoritative fixtures.

## 6. External Production Cutover Checklist

- [ ] Publish/verify SPF, DKIM, DMARC, CNAME, MX, and return-path records for `pesaguard.co.ke`.
- [ ] Verify Resend sender domain for `otp@`, `welcome@`, `security@`, `onboarding@`, `alerts@`, `billing@`, and `support@`.
- [ ] Configure Resend API key, Google SMTP app password, SMTP TLS `STARTTLS`, `SMTP_USE_TLS=true`, `SMTP_USE_SSL=false`, and reply-to support.
- [ ] Confirm Textbee Android gateway health, SIM balance, callback URL, webhook secret, and replay-window clocks.
- [ ] Run production PostgreSQL migrations and migration rollback rehearsal.
- [ ] Provision Redis and Kafka/Redpanda and run production-readiness gate checks.
- [ ] Verify PostgreSQL uniqueness, tenant indexes, decimal/money migrations, backups, restore, and PITR drill.
- [ ] Configure Sentry DSN, OTLP endpoint, alert thresholds, log redaction, correlation IDs, and queue-age/DLQ monitors.
- [ ] Verify production cookies: `.pesaguard.co.ke`, `HttpOnly`, `Secure`, `SameSite=Lax`.
- [ ] Verify explicit CORS origins and credentialed cross-subdomain requests.
- [ ] Run live DNS/TLS/cert expiry and subdomain routing checks.
- [ ] Execute staging smoke tests and a production-readiness gate.
- [ ] Run load, restore, backpressure, poison-pill, replay, and multi-worker rotation drills.
- [ ] Complete WCAG AA browser and keyboard verification across auth/onboarding/dashboard flows.

## 7. Dependency and Security Verification Addendum

- **Dependency audit:** `pip-audit -r pesaguard_backend_pipeline/requirements.txt` reports
  no known vulnerabilities after upgrading the OpenTelemetry core, exporters and
  instrumentation stack to API/SDK 1.45.2 and instrumentation 0.66b2.
- **Targeted Ruff:** `ruff check --select E9,F821 pesaguard_backend_pipeline` passes.
- **Bandit:** rerun against the API package reports 0 high-severity and 0 medium-severity
  findings; 62 low-severity findings remain, primarily subprocess configuration,
  hardcoded-string false positives, and existing exception-pass paths.
- **Docker:** both the baseline and patched API Docker image builds completed successfully.
- **Security review:** confirmed staging verification/reset token exposure and refresh-token
  replay grace were fixed and covered by focused tests.
- **PostgreSQL:** a disposable PostgreSQL 16 migration run completed to
  `20261127_merge_migration_heads`; onboarding evidence downgrade/reapply passed.
- **Frontend:** Vite, public Next, dashboard Next, status site and documentation checks
  pass in equipped local/container runs.
