# PesaGuard Startup Microservices Blueprint

**Status:** Proposed target; this document does not claim the services below
are implemented, deployed, or production-ready.

## Objective

Build PesaGuard into a dependable, AI-assisted financial operations product
for SACCOs, SMEs, and fintechs: ingest M-Pesa events safely, reconcile them
against authorized business records, surface suspicious patterns quickly, and
help finance teams resolve exceptions with evidence.

AI should make the product more useful, not less accountable. Deterministic
controls remain authoritative for authentication, tenant access, money
representation, idempotency, ledger state, and reconciliation persistence.
AI-generated scores and explanations are advisory; people remain responsible
for consequential fraud, account, and customer actions. PesaGuard does not
initiate payments, refunds, payouts, or fund movement under the current
product scope.

## Proposed ownership and service count

Plan for **seven independently deployable business services** in the target
topology. Add the Go relay as an eighth only when measurement or operations
justify it. The separately operated registry datasource can make the total
nine.

| Runtime | Target count | Owns | Must not own |
|---|---:|---|---|
| Java | 3 | Identity/access and onboarding; canonical transaction and M-Pesa integration APIs; developer platform | Reconciliation decisions, fraud decisions, analytics/data science |
| Python | 3 | Reconciliation; risk/fraud AI; data, batch, and analytics workloads | Identity authority, canonical transaction writes, payment execution |
| Elixir | 1 | Tenant-authorized realtime updates, notification/webhook delivery where validated as one operating boundary | Transaction ledger, identity authority, financial decisions |
| Go | 0 initially; 1 optional | Event relay and other measured infrastructure hot paths | Canonical financial data or business decision logic |

These are capabilities with independently deployable boundaries, not one
service per numbered capability or folder. Merge or split a deployable only
when its data ownership, scaling, release, or fault-isolation needs justify it.
Keep jobs and worker replicas as processes of their owning service unless they
need a separate operational boundary.

Seven is the proposed target topology, not a day-one deployment mandate. The
current Python implementation remains authoritative until each replacement has
contract, data, security, and recovery parity and completes a controlled
cutover. Introduce boundaries in phases; if the team cannot operate a service
with clear ownership, monitoring, and rollback, keep that boundary modular
inside an existing deployment until it can.

## Service map and business responsibilities

### Java — customer and transaction product

1. **`identity-onboarding-service`**
   - Authentication, sessions/MFA, user and organization lifecycle, tenant
     membership, permissions, onboarding/KYB workflow, and trusted tenant
     context.
   - Persist identity and onboarding state in a Java-owned schema/database.
     Resolve external registry evidence as evidence, not automatic approval.
2. **`transaction-integration-service`**
   - Canonical transaction record, state transitions, history/search APIs,
     Daraja account configuration, callback registration, and durable callback
     acceptance.
   - This is the proposed future owner. The existing Python implementation
     remains the transaction authority until an explicit, verified migration
     and cutover; do not run competing Java and Python writers.
   - Verify provider-specific authenticity controls only where the provider
     contract supports them. Validate and scope each event, enforce database
     uniqueness/idempotency, and durably persist receipt plus outbox before
     acknowledging acceptance.
   - Own transaction writes. Python consumes accepted events and returns
     reconciliation/risk results through versioned contracts; it does not
     write this service's tables.
3. **`developer-platform-service`**
   - Developer projects/environments, API-key lifecycle, production-access
     requests, SDK access, usage limits/policy, and developer-facing APIs.
   - Keep API secrets hashed or otherwise protected; never make browser
     clients the authority for tenant or key scope.

The public edge/gateway can initially be routing and WAF infrastructure rather
than another business service. Dashboard and public UI applications remain
clients. Reads across owners use authorized APIs or purpose-built projections,
not shared-table access.

### Python — financial decisions, AI, and data

1. **`reconciliation-service`**
   - Deterministic matching against an authorized ledger interface, exact
     monetary arithmetic, exception classification, evidence, and versioned
     reconciliation outcomes.
   - AI may rank candidate matches for review; a model must not silently
     overwrite rules or persisted decisions.
2. **`risk-intelligence-service`**
   - Fraud/anomaly feature generation, bounded risk scoring, model inference,
     explanations, investigation signals, and evaluation/drift reporting.
   - Emit evidence and confidence with a model/rule version. A score alone
     cannot declare fraud, reject a valid transaction, freeze an account, or
     trigger movement of funds.
3. **`data-platform`** (initially one deployable plus scheduled jobs)
   - Data quality, lineage, batch imports/backfills, analytics, feature
     engineering, reports/exports, and model evaluation datasets.
   - Analytical and AI feature stores are derived/read-only with respect to
     Java's canonical transaction records.

Python is the initial home for AI/ML because the existing backend and analytics
are Python-based. Separate model-training jobs from latency-sensitive request
handling; do not put unbounded model calls on the callback acknowledgement
path.

### Elixir — realtime delivery

1. **`realtime-delivery-service`**
   - WebSocket/Phoenix channels for authorized transaction/reconciliation
     progress, risk alerts, and integration health; optionally notification and
     customer-webhook delivery if one operational owner and data boundary fit.
   - Verify identity through Java's canonical issuer/validation boundary,
     authorize tenant membership before channel joins and every relevant
     subscription, and consume only trusted, versioned events.
   - Do not become a second source of transaction or risk truth.

If webhook delivery develops distinct tenant subscription, audit, retention,
or throughput needs, split it from realtime channels later. Start from the
focused `realtime.pesaguard` use case, not from all ten TELIXO Elixir folders.

### Go — optional infrastructure

1. **`event-relay`** (only after the event path needs an independent relay)
   - Publish durable outbox records to Kafka/Redpanda with bounded retries,
     lease recovery, observability, and at-least-once delivery.
   - Integrate with the chosen producer's outbox using an explicit owner and
     schema. A separate `go_event_outbox` is not automatically a replacement
     for the current Python outbox.

Quota enforcement and infrastructure monitoring may remain gateway/platform
features until measurements show an independent deployment boundary is useful.
Do not move webhook ingress to Go solely to add another language; Java owns the
canonical transaction/integration API in this proposal.

## Suggested polyglot workspace layout

This is a logical workspace layout for the seven-service starting point. Each
service directory is a separate build, test, container, configuration boundary,
and release unit. It does **not** require placing all production source in the
existing Python backend repository; preserve current repository ownership and
use this layout when organizing the target platform workspace.

```text
pesaguard-platform/
  services/
    java/
      identity-onboarding-service/
        src/main/java/...
        src/main/resources/db/migration/
        src/test/java/...
        build.gradle
        Dockerfile
        README.md
      transaction-integration-service/
        src/main/java/...
        src/main/resources/db/migration/
        src/test/java/...
        build.gradle
        Dockerfile
        README.md
      developer-platform-service/
        src/main/java/...
        src/main/resources/db/migration/
        src/test/java/...
        build.gradle
        Dockerfile
        README.md
    python/
      reconciliation-service/
        src/pesaguard_reconciliation/
        migrations/
        tests/unit/
        tests/contract/
        tests/integration/
        pyproject.toml
        Dockerfile
        README.md
      risk-intelligence-service/
        src/pesaguard_risk/
          inference/
          features/
          explanations/
          evaluation/
          governance/
        tests/unit/
        tests/model/
        tests/contract/
        pyproject.toml
        Dockerfile
        README.md
      data-platform/
        src/pesaguard_data/
          ingestion/
          quality/
          analytics/
          exports/
        dbt/
        dags/
        tests/
        pyproject.toml
        Dockerfile
        README.md
    elixir/
      realtime-delivery-service/
        lib/pesaguard_realtime/
          accounts/
          tenants/
          events/
          channels/
          delivery/
          observability/
        config/
        priv/repo/migrations/
        test/
        mix.exs
        mix.lock
        Dockerfile
        README.md
    go/                              # add when justified
      event-relay/
        cmd/event-relay/
        internal/{config,outbox,broker,health,telemetry}/
        migrations/
        tests/integration/
        go.mod
        Dockerfile
        README.md
  contracts/
    openapi/
      identity-v1.yaml
      transactions-v1.yaml
      reconciliation-v1.yaml
    events/
      callback-accepted-v1.schema.json
      transaction-normalized-v1.schema.json
      reconciliation-completed-v1.schema.json
      risk-assessment-created-v1.schema.json
    examples/
    compatibility-tests/
  web/
    tenant-dashboard/
    developer-portal/
    public-site/
  infrastructure/
    local/
    deployment/
    terraform/
    kubernetes/
    observability/
    runbooks/
  docs/
    architecture/
    security/
    privacy/
    ai-governance/
    operations/
```

Each service owns its schema and migrations. Avoid a shared database schema
that permits multiple services to write the same business records. Share
contracts and generated clients where practical, not private persistence
models. A dedicated service can be split into a separate repository later if
independent ownership, permissions, or release workflows benefit.

## AI capabilities that solve specific customer problems

“AI-powered” should mean useful, measured decision support in customer
workflows—not an LLM inserted into every request. Begin with:

1. **Reconciliation assistance:** rank likely ledger matches, identify
   recurring causes of mismatch, and draft an evidence-based exception
   summary. Deterministic matching remains authoritative; ambiguous results
   stay exceptions for human review.
2. **Anomaly and fraud signals:** detect unusual timing, duplicate patterns,
   velocity, amount deviations, and changes from a tenant's validated
   baseline. Return a risk band, reason codes, feature/model version, and
   confidence; do not label a person or transaction “fraud” based only on a
   model.
3. **Finance-team copilot:** answer questions over the caller's authorized
   reconciliation/report data, explain a specific exception, and draft
   investigation steps. Use read-only, allow-listed tools and enforce
   authorization for every data retrieval; never permit arbitrary SQL,
   cross-tenant search, or payment actions.
4. **Data-quality assistance:** detect schema drift, suspiciously stale
   feeds, and inconsistent records; propose corrections but preserve source
   values and provenance.
5. **Onboarding assistance:** extract requested fields from submitted evidence
   and flag missing/inconsistent documents for a reviewer. OCR/model output
   is unverified evidence, not an organization approval.

### AI safety and reliability requirements

- **Human accountability:** use human review for fraud escalation, onboarding
  approval, material reconciliation ambiguity, and customer-impacting actions.
- **Deterministic authority:** authorization, identity, idempotency, balances,
  transaction state, currency arithmetic, and final persisted decisions never
  depend on an LLM response.
- **Tenant privacy:** apply tenant authorization before feature retrieval,
  inference context, prompts, exports, logs, and evaluation datasets. Minimize
  or redact personal/financial data. Do not send customer records to an
  external model provider until data-processing, retention, residency, and
  contractual terms are approved.
- **Traceable outputs:** persist model/version, feature window, reason codes,
  confidence, input provenance, and reviewer override where applicable. Do not
  store hidden chain-of-thought; record concise, supportable explanations.
- **Measured quality:** evaluate false-positive and false-negative rates,
  calibration, per-tenant data sufficiency, drift, latency, and cost against
  labeled or human-reviewed outcomes. Segment evaluation to detect harmful
  performance differences across customer cohorts.
- **Safe fallback:** if an AI provider/model is slow or unavailable, core
  ingestion and deterministic reconciliation continue. Mark AI assessments
  pending/unavailable and retry asynchronously; never fabricate a successful
  score or silently downgrade a mandatory control.
- **Controlled release:** use offline evaluation, shadow mode, a small
  opt-in/canary cohort, explicit rollback, and human approval before a model
  affects customer workflows. Keep model artifacts, prompts, and feature
  definitions versioned.
- **No fabricated facts:** responses must distinguish observed source data,
  computed results, and model-generated suggestions. Cite record IDs and
  evidence available to the authorized user.

## Cross-service contracts and end-to-end flow

```text
Customer / Daraja
  -> Java identity and integration API
  -> durable transaction + idempotency + outbox commit
  -> versioned Kafka/Redpanda event
       -> Python reconciliation and risk/data consumers
       -> Elixir tenant-authorized live delivery
       -> optional Go relay, if independently justified
  -> Java transaction API remains canonical for transaction state
  -> dashboard reads through authorized APIs / explicit read models
```

- Every request/event has an immutable event ID, schema version, correlation
  ID, UTC timestamps, producer identity, and tenant context resolved from a
  trusted source. Money is decimal text or integer minor units with currency.
- State-changing Java writes and their outbox intent commit atomically.
  Consumers are at-least-once and idempotent; no design assumes exactly-once
  delivery across a database and broker.
- Validate events at service boundaries. Use explicit error contracts,
  bounded timeouts, retry budgets, backpressure, durable dead-letter
  disposition, and audited replay.
- The service that owns a record owns its schema, migrations, retention rules,
  and recovery objective. No cross-service writes to another service's tables.
- Keep current behavior behind the existing routes while each replacement is
  tested. Do not dual-write canonical transactions; migrate one owner at a
  time with a rollback path.

## Startup delivery sequence

1. **Establish the product and domain map.** Confirm M-Pesa-only scope,
   transaction authority, tenant boundaries, customer problem, and
   owner/on-call responsibility. Assign measured latency, availability,
   freshness, and recovery targets.
2. **Make contracts and Java transaction ownership executable.** Reconcile
   existing Python APIs, Java developer-platform behavior, database schemas,
   events, migrations, and deployments. Add compatibility and tenant-isolation
   tests before changing routing.
3. **Harden the current core first.** Prove PostgreSQL/RLS, Redis, broker
   delivery, idempotency, backup/restore, dead-letter recovery, and
   deployment-like failure behavior. Tests with SQLite or mocks are not
   production evidence.
4. **Deliver one AI customer outcome.** Start with explainable reconciliation
   assistance or anomaly triage in shadow/advisory mode. Establish labeled
   evaluation, false-positive review, privacy approval, and a non-AI fallback
   before expanding to an LLM copilot.
5. **Add the focused Elixir real-time service.** Complete canonical identity
   validation, tenant membership authorization, the actual event contract,
   reconnect/backpressure behavior, load tests, and rollback before enabling
   customer traffic.
6. **Extract only measured hot paths.** Consider Go relay/quota after
   throughput or isolation tests demonstrate a need and the existing outbox
   has an explicit migration/integration design.
7. **Expand carefully.** Add additional payment rails, automated onboarding,
   and advanced AI only after customer evidence, product re-scoping, and
   separate integration/security reviews.

## Go-live gates

Do not call the platform production-ready based on folder structure, service
startup, green unit tests alone, or AI output. Before routing real customer
traffic, require:

- named service owners, business support/on-call, SLOs, runbooks, and rollback;
- passing unit, contract, PostgreSQL integration, cross-tenant security,
  replay, load, and dependency-outage tests for each changed boundary;
- demonstrated durable acceptance, duplicate suppression, outbox recovery,
  consumer offset/DLQ behavior, and restore drills;
- secret-management, privacy/model-provider approval, audit, retention, and
  AI evaluation records;
- staging evidence with sanitized representative data and a tested cutover /
  rollback procedure.

## Out of scope for this blueprint

- Payment initiation, payout, refunds, settlement execution, or movement of
  funds.
- Creating all capabilities in the 162-row service inventory as separate
  processes.
- Choosing a specific LLM/model vendor before privacy, cost, accuracy, and
  residency evaluation.
- Replacing existing production routes or deleting legacy implementations.

This proposal must be reconciled with the canonical
[product scope](../product/PRODUCT_SCOPE.md), [service inventory](../testing/SERVICE_COVERAGE_MATRIX.md),
and [current architecture](CURRENT_ARCHITECTURE.md) before implementation.
