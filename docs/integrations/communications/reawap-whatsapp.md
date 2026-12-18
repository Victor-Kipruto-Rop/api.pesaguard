# Reawap WhatsApp transport

This adapter is server-side only. It does not turn on notifications, add a
public route, or create a sender. Use a dedicated number, a number-scoped key,
and a signing secret stored in your secret manager. Never use a primary banking,
customer-support, or authentication number for the first pilot.

Reawap documents a linked-device workflow, not Meta Cloud API template
approvals. Before production, confirm channel-policy fit, privacy and processor
terms, supported use cases, operational ownership, and behavior after a number
disconnects or is restricted. Use WhatsApp for minimal opt-in workspace alerts,
not authentication, customer payment receipts, or sensitive payment data.

## Contracts

- [Send text](https://reawap.com/docs#send-text): POST to
  `https://reawap.com/api/v1/messages` using a number-scoped bearer key.
  The adapter expects a verified E.164 recipient and plain text. HTTP 202 with
  `queued` and a provider ID is **accepted**, not delivered.
- [Idempotent requests](https://reawap.com/docs#idempotency): generate and store one
  non-sensitive send key per alert delivery. Retry ambiguous sends with that
  same key, never a new key. Reawap documents a 24-hour idempotency window;
  automatic retries must stop before expiry. Do not assume an ambiguous failure
  was never sent.
- [Webhooks](https://reawap.com/docs#webhook-signatures): verify the raw bytes and
  a fresh HMAC before parsing; check the configured number. Deduplicate the
  event ID and match the provider message ID to the stored outbound delivery.
  Advance statuses without regressing already delivered/read items. The parser
  can also identify signed inbound STOP and unsubscribe messages; the route
  must persist opt-out before acknowledging. Avoid retaining or logging inbound
  text, API keys, bearer tokens, or raw webhook payloads.
- [Statuses](https://reawap.com/docs#statuses): do not infer receipt from enqueue
  or send. Record verified receipt events separately; policy, email fallback
  and audit are handled by the notifications application layer.

## Before enabling

Confirm one matched send and signed receipt in a separate environment with a
consenting internal number. Verify retries still emit a single notification,
opt-outs suppress future jobs, and the established email channel remains
available. The adapter's fixture tests do not establish production delivery.
