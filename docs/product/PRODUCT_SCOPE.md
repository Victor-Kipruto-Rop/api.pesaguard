# PesaGuard Product Scope Decision

This document satisfies requirements **SCOPE-1** through **SCOPE-4** from Addendum III.

---

## Current scope (SCOPE-1)

**PesaGuard records and reconciles inbound M-Pesa C2B transaction data. It does not initiate, authorize, or control payments.**

| In scope | Out of scope (pilot) |
|---|---|
| Tenant-scoped C2B callback configuration and transaction ingestion | STK Push, B2C, B2B, or reversal initiation |
| Matching ingested M-Pesa records against a tenant's internal ledger | Daraja Transaction Status queries until the official contract and account permissions are verified |
| Reconciliation exceptions and anomaly detection based on ingested records | Airtel Money, bank transfer / RTGS, cards, PayPal, and other rails |
| Historical evidence and callback replay protection | Multi-rail unified payment inbox |

Existing STK Push and operation correlation records are retained for historical evidence. Their legacy callbacks do not enable execution services or make a provider connection eligible for payment initiation. New customer setup accepts only the credentials needed for C2B ingestion and callback registration.

**Timeline for expansion:** No committed date. Expansion is a **separate phase** triggered only by a concrete pilot requirement and re-scoping exercise — not mid-build scope creep (**SCOPE-4**).

---

## Reasoning

1. The entire ingestion pipeline, webhook validators, and Daraja auth client are M-Pesa-specific today.
2. Pilot positioning targets SACCOs and SMEs whose primary payment pain is M-Pesa reconciliation.
3. Building Airtel Money or bank connectors speculatively would delay pilot value without validated demand.

---

## Customer-facing statement (SCOPE-2)

> PesaGuard currently monitors and reconciles **M-Pesa (Daraja) transactions only**. If your business also accepts Airtel Money, bank transfers, or other payment methods, those transactions are **not** included in reconciliation or alerting until a future release. Contact us if multi-rail support is a hard requirement — that becomes a separate scoping conversation.

PesaGuard records and reconciles transaction data; it does not initiate payments. Daraja callback registration or a successful connection check does not prove that a live callback was delivered or that a transaction was ingested.

This statement appears in:

- Customer onboarding and FAQ content is maintained outside this technical documentation tree.

---

## Future expansion path (SCOPE-3)

If a pilot customer requires multi-payment-method reconciliation, evaluate reusing the existing **`BaseConnector`** pattern as a **`PaymentSourceConnector`** abstraction:

```python
# Conceptual — not implemented until a customer requirement justifies it
class PaymentSourceConnector(ABC):
    @abstractmethod
    def fetch_recent_payments(self, since_minutes: int) -> Iterable[Dict[str, Any]]:
        """Normalized: payment_ref, amount, payer_id, timestamp, rail, status"""
        ...
```

| Existing pattern | Reuse for payment rails |
|---|---|
| `BaseConnector.fetch_recent_records()` | Same normalized-record idea for internal ledger |
| `ConnectorRegistry.from_env()` | Per-tenant, per-rail connector registration |
| Reconciliation job matching logic | Should compare on normalized fields, not M-Pesa-specific keys |

**Do not refactor core reconciliation to this pattern until a paying customer needs a second rail.** Document the evaluation here; implement when scoped.

### Rails under consideration (unordered, uncommitted)

| Rail | Integration path | Effort estimate | Status |
|---|---|---|---|
| Airtel Money | Partner API / file export | Medium–High | Not started |
| Bank transfers | Statement import / open banking | High | Not started |
| Additional M-Pesa products | Evaluate each official Daraja contract and account permission independently | Unestimated | Not in scope without a separately approved product decision |

---

## When a pilot asks for multi-rail support (SCOPE-4)

1. **Do not** silently add connectors during the current build.
2. Schedule a scoping call using Phase 0 discovery questions:
   - *"Besides M-Pesa, do you take payments through Airtel Money, bank transfer, or anything else we'd need to reconcile?"*
3. Produce a separate phase proposal: connectors needed, timeline, pricing, residency impact.
4. Update this document with the agreed expansion plan before development starts.

---

## Validation

Kiswahili scope statements and customer docs should be reviewed by a Kiswahili-speaking user or pilot candidate before being treated as final (*pending real-world input*).

### Integration verification boundary

- Automated tests can verify local configuration, tenant isolation, callback validation, replay behavior, and transaction ingestion logic.
- A Daraja sandbox callback, provider delivery, and production readiness are **not verified** unless they are exercised in the corresponding authorized environment.
- Transaction Status remains blocked until its official request/response/callback contract and the PesaGuard account's permissions are confirmed.
- Connection and service status must distinguish saved credentials, accepted callback registration, and an actually received/processed C2B callback.

---

## Related files

- `pesaguard_backend_pipeline/base_connector.py` — internal ledger connector pattern
- `frontend/locales/en.json` / `sw.json` — dashboard scope banner
- Customer onboarding copy is maintained outside this technical documentation tree.
