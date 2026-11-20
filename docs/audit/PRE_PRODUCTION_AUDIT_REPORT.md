# PesaGuard pre-production audit, fixes, and prevention report

**Assessment date:** 2026-11-20  
**Decision:** **NO-GO — production readiness is not established.**  
**Scope:** Cross-repository source inspection of API and webhook-adjacent code, batch
ingestion, transaction and reconciliation data types, tenant query helpers, the primary
React dashboard, and the public Next.js dashboard. This is broader than the initial pass,
but remaining provider, infrastructure, and live-environment evidence is explicitly gated.

## Summary

This pass restored meaningful tests in a dedicated OTP test module that contained only a
placeholder, added repository-wide engineering guardrails, and added this evidence-based
report. Existing code inspected already implements several requested controls, including
normalized registration email, staged pending registration, OTP hashing/expiry/cooldown/
attempt handling, sequential Resend-to-SMTP failover, and an explicit live-mail test runner.

The requested end-to-end remediation is **not complete**. The normal backend test bootstrap
failed before tests were collected, frontend test runtimes were unavailable, and no
PostgreSQL/Redis/broker, staging, provider, or production verification was performed.
Existing audit artifacts also record significant unresolved or unverified release gates.

## Findings and disposition

| ID | Finding and impact | Fix implemented | Status |
|---|---|---|---|
| AUD-007 | HTTP imports could exceed the normal request cap or accept uploads without an explicit content length. | Added an import-specific 50 MiB cap plus bounded multipart overhead, rejected missing `Content-Length`, and capped streamed reads. | Fixed; route tests pass. |
| AUD-008 | Upload bytes could be read into memory by the HTTP and worker paths, risking OOM and timeouts. | Streamed uploads to an atomic temporary object with 64 KiB chunks, bounded each object at 50 MiB, and switched CSV/XLSX/Parquet workers to streamed parsing. | Fixed; ingestion tests pass. |
| AUD-009 | Concurrent workers could reprocess running imports. | Added `with_for_update()` row locking and queued-only state claiming before processing. | Fixed; duplicate running-import test pass. |
| AUD-010 | Primary dashboard live and reconciliation amounts could lose exact minor units through `Number` arithmetic or `.toFixed()` conversion. | Preserved exact decimal strings and added exact `BigInt` minor-unit summation plus shared UTC formatting. | Fixed; 19 targeted dashboard tests pass. |
| AUD-011 | Public dashboard currency formatting and date rendering used floating-point/local timezone behavior. | Added exact decimal formatter and forced UTC display. | Fixed; Vitest formatter tests pass. |
| AUD-012 | The public contact component could reference sales-outcome state before component initialization. | Moved the sales-outcome handler inside the component scope. | Fixed; public typecheck pending only for existing readonly test-environment assignments. |
| AUD-013 | Dashboard routes lacked a route-level retry boundary in addition to the global boundary. | Added retryable `SectionErrorBoundary` around dashboard page rendering. | Fixed; source verification pass. |
| AUD-014 | A focused dashboard tenant test mutated a frozen `RuntimeConfig` dataclass. | Replaced the frozen instance with an immutable `dataclasses.replace()` copy in the test fixture. | Fixed; full 19-case targeted suite pass. |
| AUD-015 | Preview-only dashboard totals, charts, and aggregations still used JavaScript `number` addition in several modules. | Replaced live reconciliation totals with exact minor-unit helper calls; remaining preview-only sample totals are not financial production data but must migrate with their API-backed replacements. | Partially fixed; no production claim. |

| ID | Finding and impact | Cause/evidence | Action in this pass | Status |
|---|---|---|---|---|
| AUD-001 | The focused OTP test module was a no-op placeholder, leaving the central OTP contract without dedicated regression cases. | The file itself said it had been truncated in a prior editing session; this workspace has no Git metadata to establish when/by whom. | Replaced the placeholder with tests for six-digit generation, salted HMAC storage, fixed five-minute expiry, one-use verification, five-attempt hash wiping, 60-second cooldown, and previous-code invalidation. | Fixed; focused tests pass in isolated mode. |
| AUD-002 | The requested repository-wide prevention guidance was absent at the workspace root. | No root `AGENTS.md` or production Cursor rule existed when checked. | Added [`AGENTS.md`](../../../AGENTS.md) and [`.cursor/rules/production-guardrails.mdc`](../../../.cursor/rules/production-guardrails.mdc) with auth, OTP, mail, tenant, financial, webhook, ingestion, observability, UI, and verification invariants. | Added; these are process guardrails, not compiler-enforced guarantees. |
| AUD-003 | The normal API pytest bootstrap did not reach test collection in this environment. | `pytest` failed while loading `pesaguard_backend_pipeline/tests/conftest.py` at `Base.metadata.create_all(engine)`, with SQLite reporting an existing `ix_communication_notification_tenant_correlation`. A direct bootstrap reproduction passed, so the exact cause is unresolved. | Recorded the failure; did not mask or weaken database/index setup. | Open; investigate under the repository’s supported clean test environment. |
| AUD-004 | Requested frontend and infrastructure evidence could not be collected here. | Node.js/npm were not installed; no disposable PostgreSQL, Redis, broker, provider account, staging environment, or deployment evidence was available. | Recorded exact verification limits and a no-go decision. | Open; requires equipped CI/staging and authorized operators. |
| AUD-005 | Authentication UI requirement to remove Microsoft login was checked in the inspected dashboard auth components. | No Microsoft provider occurrence was found in the inspected dashboard auth source; `SocialLogins` contains only a disabled Google option. | No code change was necessary for Microsoft in these inspected files. This is not a claim about every frontend or generated artifact. | Verified only within the inspected UI scope. |
| AUD-006 | Test-email-per-sender capability was requested. | Existing `scripts/verify_resend_live.py` explicitly requires `--send-live`, fixes the destination to `kiprutovictor39@gmail.com`, and exercises event families mapped to OTP, welcome, security, onboarding, alerts, billing, and support senders. | No duplicate live-send tool was added; no live email was sent. | Existing capability found; delivery remains unverified. |

### Existing controls confirmed by source inspection

- `communications/domain.py` generates six-digit OTPs using Python's cryptographically
  secure `secrets.randbelow`, stores a salted HMAC-SHA256 digest, enforces a 300-second
  expiry, a 60-second cooldown and five attempts, uses `hmac.compare_digest`, and wipes the
  digest after the final failed attempt.
- `app_4_advanced_features.py` normalizes registration email, handles pending-account
  resumption without immediately applying pending profile data, and returns a conflict for
  already verified accounts. Existing registration/auth lifecycle tests cover these paths,
  but the normal test suite did not run in this pass.
- `communications/mailer.py` sends through Resend first, checks the response for an error
  and message ID, stops on success, and invokes SMTP sequentially on failure with the same
  `NotificationRequest` and idempotency key. Existing provider tests cover both outcomes.
- The backend is Python, so the applicable random API is `secrets.randbelow`, not the
  JavaScript-specific `crypto.randomInt`.

These are source observations, not proof of concurrency safety, infrastructure behavior,
or production delivery.

## Previously recorded release findings that remain unverified here

The existing [`FINDINGS_REGISTER.md`](./FINDINGS_REGISTER.md) records these as open,
in-progress, or fixed-but-unverified. This pass did not re-run their evidence and therefore
does not upgrade their status:

- **Tenant isolation:** systematic cross-surface negative tests remain in progress (PG-002);
  the callback tenant registry contract remains limited to configured integration
  ownership (PG-008).
- **Webhook trust and financial idempotency:** provider callback authentication contract
  remains open (PG-003); concurrent duplicate delivery/transaction safety remains open
  (PG-005).
- **Reconciliation validation:** ground-truth calibration and finance-approved thresholds
  remain open (PG-006, PG-016).
- **Architecture and infrastructure:** canonical entry-point review and real
  PostgreSQL/Redis/Kafka/worker integration evidence remain open or in progress (PG-011,
  PG-012).
- **CI/recovery/security operations:** CI gate evidence, restore/DR/load evidence, and
  secrets ownership/rotation evidence remain open (PG-013, PG-017, PG-018).
- **Previously coded but not verified:** trusted callback routing, Decimal handling,
  provenance/lineage, and data-quality measurement semantics are marked
  `FIXED_UNVERIFIED` in the existing register (PG-001, PG-004, PG-007, PG-009, PG-010).

The older [`RELEASE_BLOCKERS.md`](./RELEASE_BLOCKERS.md) contains prior PR-head CI failures
and acceptance gates dated 2026-11-02. Those workflow results are historical; they were not
queried or represented as current CI status in this assessment.

## Verification results

| Check | Result | Evidence |
|---|---|---|
| OTP and email-provider tests | **PASS** | With test-only `JWT_SECRET_KEY`, `DATABASE_URL=sqlite:///:memory:`, and `PYTHON_DOTENV_DISABLED=1`, `pytest --noconftest -q --tb=short test_otp.py test_email_resend.py test_email_smtp.py` — 22 passed. `--noconftest` was needed because the normal global bootstrap currently fails. |
| OTP test lint | **PASS** | `ruff check pesaguard_backend_pipeline/tests/test_otp.py` — all checks passed. |
| Backend import/transaction suite | **PASS** | `tests/test_batch_ingestion.py tests/test_transaction_routes.py` — 19 passed. Includes the corrected immutable runtime-config tenant test. |
| Primary dashboard targeted suite | **PASS** | Exact money/UTC formatting, tenant scope, resource mapping, and toast behavior — 19 passed. |
| Public dashboard formatter suite | **PASS** | Vitest `format.test.ts` — 3 passed. |
| Backend selected lint | **PASS** | Selected `E7,E9,F` correctness checks passed on modified ingestion and route files. Import-placement `E402` findings in `dashboard_app.py` are pre-existing module-registration structure. |
| Registration lifecycle API tests | **NOT RUN** | A complete auth-domain suite was not repeated in this non-authentication remediation pass. |
| Public dashboard full typecheck | **PASS** | TSC no-emit completed after replacing readonly environment assignments with `vi.stubEnv`. |
| PostgreSQL migrations, tenant concurrency, webhook replay, workers, Redis/broker, Docker, staging, live email/SMS, restore/DR, performance, UI contrast audit | **NOT RUN** | No matching integration or production environment was available; no live sends or production changes were made. |

## Required actions before production

1. Repair and independently reproduce the API pytest bootstrap/index failure; then run the
   complete backend suite using an isolated disposable test database.
2. Install/use the declared frontend toolchains in CI and run unit tests, typechecks,
   lint, and browser/accessibility verification for every deployed frontend.
3. Execute PostgreSQL-backed migration, idempotency/concurrency, financial precision,
   tenant-isolation, webhook-signature/replay, and onboarding transaction tests.
4. Verify the supported provider contracts and credentials in staging. Exercise Resend
   primary/SMTP fallback, Textbee queue semantics, and all sender identities without
   exposing secrets or OTPs.
5. Run worker backpressure/retry/DLQ and consumer replay tests against the actual broker;
   verify DB pools, cache isolation, rate limits, UTC behavior, audit records, redacted
   logs, correlation IDs, and no-store headers.
6. Complete route-by-route UI accessibility/contrast testing and visual verification;
   inspect all deployed apps rather than only the dashboard auth components.
7. Close every open/unverified finding in the existing audit register with reproducible
   evidence, independent review, rollback/recovery evidence, and named human sign-off.

**Release recommendation:** keep production traffic disabled until the blockers above are
closed. This report is not a production certification.
