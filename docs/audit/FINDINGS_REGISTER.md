# PesaGuard remediation findings register

**Baseline:** `main@4a9037f7ee805f1a6e7413f5728eb2f7f056f984`  
**Implementation branch:** `fix/comprehensive-production-readiness`

Statuses: `OPEN`, `IN_PROGRESS`, `FIXED_UNVERIFIED`, `VERIFIED`, `BLOCKED`, `ACCEPTED_RISK`.

| ID | Severity | Finding | Planned phase | Initial status |
|---|---|---|---:|---|
| PG-001 | Critical | Shared webhook tenant attribution must come from trusted integration configuration, not a global tenant setting or callback payload. | 1, 3 | FIXED_UNVERIFIED |
| PG-002 | Critical | Tenant boundaries require systematic enforcement and negative tests across all data and processing surfaces. | 1 | IN_PROGRESS |
| PG-003 | Critical | Provider callback authentication contract must be accurate, fail closed where required, and persist evidence consistently. | 1, 3 | OPEN |
| PG-004 | Critical | Money validation must reject non-finite values and avoid binary floating-point conversion across validation and reconciliation scoring. | 2, 4 | FIXED_UNVERIFIED |
| PG-005 | Critical | Idempotency and transaction uniqueness must remain correct under concurrent callbacks and retries. | 2 | OPEN |
| PG-006 | High | Reconciliation fuzzy scores must not be represented as probabilities without calibration and ground-truth evidence. | 4 | OPEN |
| PG-007 | High | Data-quality dimensions not measured by actual rules must not receive a passing score by default. | 5 | FIXED_UNVERIFIED |
| PG-008 | High | Tenant and schema validation must check authoritative registries/contracts, not merely field presence. | 1, 5 | IN_PROGRESS |
| PG-009 | High | Provenance and lineage must be connected to the production ingestion path and verified after persistence. | 5 | FIXED_UNVERIFIED |
| PG-010 | High | Frozen lineage dataclasses contain mutable nested collections and need deep immutability. | 5 | FIXED_UNVERIFIED |
| PG-011 | High | Application entry points and middleware ownership need a canonical architecture decision. | 6 | IN_PROGRESS |
| PG-012 | High | PostgreSQL, Redis, Kafka/Redpanda and worker behavior require real integration evidence. | 7, 8 | OPEN |
| PG-013 | High | CI must not mask missing test targets or integration checks with conditional no-op steps or continue-on-error. | 8 | OPEN |
| PG-014 | Medium | Infrastructure image tags, duplicate configuration and documentation paths need consolidation. | 6, 7 | OPEN |
| PG-015 | Medium | Active product documentation and adapter scope must consistently describe M-Pesa Daraja only. | 6 | OPEN |
| PG-016 | High | Reconciliation certification requires an approved ground-truth dataset and recorded finance sign-off. | 4, 9 | OPEN |
| PG-017 | High | Backup restoration, disaster recovery, stress, spike and soak claims need executable evidence. | 8, 9 | OPEN |
| PG-018 | High | Secrets lifecycle, scanning and rotation procedures require documented ownership and verifiable controls. | 1, 8 | OPEN |\n| PG-019 | High | The existing production certification document contains claims that do not match the inspected main source and needs a revision-specific re-run. | 0, 9 | OPEN |

## Change log

| Date | Change | Evidence |
|---|---|---|
| 2026-11-02 | Created isolated implementation branch from baseline main. | Branch `fix/comprehensive-production-readiness` |
| 2026-11-02 | Hardened DQ amount parsing with finite Decimal validation; added regression tests for NaN, infinities, booleans, malformed and high-precision values. | Commits `8460dab` and `6d37f3f`; tests not yet executed. |
| 2026-11-02 | Added exact active M-Pesa shortcode-to-tenant resolution from the tenant-scoped `PaymentProvider` registry; missing, disabled, invalid and ambiguous mappings fail closed. Removed caller-supplied `X-Tenant-ID` as webhook observability authority. | Commits `da05270`, `3c4e9d2`, `408a924`, `d3eda1b`, `6af2721`; tests added, not yet executed. |
| 2026-11-02 | Replaced reconciliation scorer monetary float conversion with finite positive `Decimal` parsing; invalid amounts provide zero amount evidence and explicit review metadata. Score is explicitly marked as a ranking signal, not a probability. | Commits `764f9eeb`, `174c993e`, `27b8ec7`; tests added, not yet executed. |
| 2026-11-02 | Integrated M-Pesa provenance/DQ evaluation into the same SQLAlchemy transaction as acceptance. Accepted events persist transaction, processed/idempotency rows, provenance, transformation/lineage and outbox intent together; DQ failures commit an idempotent quarantine record only; provenance exceptions roll back acceptance and request retry. | Commits `6d275151`, `4bc6d274`, `40bcc83`, `3c93127`, `5aeacc4`, `7fa0639`, `cc4c6f6`, `b2207bf`, `76a0f1b`, `03ede20`; regression tests added, not yet executed. |

Do not mark a finding VERIFIED based on code inspection alone. Record the exact automated test, integration environment or independent evidence that proves it.

| 2026-11-02 | Added mandatory trusted server-side tenant context to provenance evaluation, reject conflicting payload tenant aliases, and added regression tests. | Commits `482eab2`, `9080938`, `0429119`; tests not yet executed. |

| 2026-11-02 | Changed DQ dimensions without executable rules to `NULL`/`not_measured`, persisted explicit dimension status, added Alembic migration, and narrowed provider DQ allowlist to M-Pesa Daraja only. Added regression coverage. | Commits `b00b13c`, `64e9f50`, `e9c1ca5`, `fc87a0b`, `ca448cb`, `13c621f`, `91f452d`; migration and tests NOT RUN. |

| 2026-11-02 | Identified that the canonical FastAPI container entry point mounted auth and dashboard Flask apps but not the dedicated Daraja webhook gateway. Mounted the gateway under `/webhook`, added an ASGI mount regression test and documented the intended canonical topology. | Commits `89cc326`, `5102879`, `a165f4a`, `fc54045`; tests NOT RUN. |

| 2026-11-02 | Final handoff: CI workflows on PR head `80382fa6482cefd5bf12d17b611282efcacdd67b` failed (PesaGuard CI, Docker, dependency audit, dependency/security scan and Sourcery). Failed jobs were re-run and still failed. Step logs/annotations were not retrievable through the connected GitHub interface, so causes remain undiagnosed. Added `docs/audit/RELEASE_BLOCKERS.md` with explicit acceptance gates and safe local verification sequence. | Latest CI failure evidence; no green CI. |

| PG-020 | High | Data-quality tenant validation must not claim global tenant existence when it only checks a tenant identifier/context. | 1, 5 | FIXED_UNVERIFIED |
| 2026-11-02 | Corrected unsupported schema handling so it is recorded as a failed consistency rule and emitted to DQ metrics as a rejection, rather than a quarantine with a misleading `pass` status. Renamed the tenant DQ rule to `tenant_context_present` to avoid implying a global tenant registry lookup. | Commits `2bf6751`, `0a4a5ba`, `fdff26e`, `80382fa`, `cebb09c`, `e43380f`, `c40b1fb`; tests NOT RUN. |
