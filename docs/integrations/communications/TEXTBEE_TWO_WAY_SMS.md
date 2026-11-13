# Textbee two-way SMS integration

This integration extends PesaGuard's existing provider-neutral communications outbox. Africa's Talking remains the default unless `PESAGUARD_SMS_PROVIDER=textbee` is explicitly configured.

## Architecture

- Outbound notifications use the existing `communication_notifications` and outbox worker.
- The Textbee adapter submits messages to the Textbee REST API.
- Tenant-owned Android devices are mapped in `communication_sms_devices`.
- Textbee inbound events are authenticated using the timestamped `X-Textbee-Signature` header.
- Incoming messages are persisted as tenant-scoped conversations and message records.
- `HELP`, `STATUS`, `SUPPORT`, `STOP` and `START` have explicit rule-based handling. `SUPPORT` pauses automation; `STOP` records a marketing-SMS opt-out. Essential service and security messages are not suppressed by this marketing preference.
- Human agents can list conversations, read history, reply and resume automation.
- SMS replies never authorize transfers, reversals, settlement or ledger changes.

## Deployment configuration

Set the following on the PesaGuard API service and communications worker in Render:

| Variable | Value |
|---|---|
| `PESAGUARD_SMS_PROVIDER` | `textbee` |
| `TEXTBEE_BASE_URL` | `https://api.textbee.dev/api/v1` |
| `TEXTBEE_API_KEY` | API key from Textbee |
| `TEXTBEE_WEBHOOK_SECRET` | Random secret of at least 20 characters |

The webhook secret is required on the API service. Keep all credentials in Render secrets, never in Git.

Apply the database migration before enabling the feature:

```bash
cd pesaguard_backend_pipeline
alembic upgrade head
```

## Preventing SACCO notification overload

Textbee is a delivery adapter; it does not subscribe to every transaction or broadcast one SMS per ledger entry. Routine successful transactions remain available in PesaGuard's transaction and reconciliation views. The notification event worker applies `NotificationPolicyEngine` before it queues SMS. `transaction.received`, `transaction.pending` and ordinary low-risk `transaction.completed` events do not generate SMS, email or voice fan-out from this SMS worker. A tenant can explicitly opt in to routine transaction SMS using the `notify_routine_transactions` communication policy setting, but this should only be enabled after agreeing the expected message volume and cost. Only messages explicitly admitted to the communications outbox are sent.

For business-event notifications, keep using the existing `NotificationPolicyEngine` to select severity, channels and priority. Routine ingestion, pending and successful transaction events are suppressed by default in the notification event worker; high-value transactions, failures, reversals, suspicious activity and reconciliation exceptions can still trigger targeted alerts. Use the existing incident fingerprinting to aggregate repeated failures into one incident with an occurrence count. Normal transaction activity should be handled through dashboards and reporting.

This integration does not introduce a per-transaction SMS fan-out or a new scheduled digest service. Daily/weekly digests should be generated from aggregate reporting data, not by sending individual transaction records.

The communications worker also runs a daily Textbee message-history sweep (seven-day lookback by default, configurable up to 30 days). It uses cursor pagination to avoid page drift while new messages arrive and deduplicates by Textbee message ID, so messages recovered by polling are not reprocessed if their webhook later arrives.

## PesaGuard communications console

After deploying the API build, open the same-origin console at:

- Production: `https://api.pesaguard.co.ke/communications/`
- Staging: use the staging API's external HTTPS URL followed by `/communications/`.

Connect with a PesaGuard access token that has the appropriate `read:communications`, `send:communications` and `manage:communications` permissions. The token remains in the current browser tab's memory. The console supports manual SMS submission, delivery history, device registration, the two-way inbox, agent replies and resuming automation.

## Textbee Android setup

1. Register the Android phone in the Textbee dashboard.
2. Grant SMS permissions.
3. In the Textbee app, enable **Receive SMS**.
4. Keep the phone powered, online and permitted to run in the background.
5. Confirm the phone appears online in Textbee.

Incoming SMS will not reach PesaGuard until Receive SMS is enabled.

## Configure the webhook

Create the subscription automatically with the setup script (recommended), or create it in Textbee Dashboard > Webhooks:

- Delivery URL: `https://api.pesaguard.co.ke/webhooks/textbee` (use the actual deployed API host for the environment).
- Signing secret: the exact value of `TEXTBEE_WEBHOOK_SECRET`.
- Events: `MESSAGE_RECEIVED`, `MESSAGE_SENT`, `MESSAGE_DELIVERED`, `MESSAGE_FAILED`, `UNKNOWN_STATE`.

For the setup script, provide `TEXTBEE_API_KEY`, `TEXTBEE_WEBHOOK_SECRET` and `TEXTBEE_WEBHOOK_URL` in the environment, then run:

```bash
python scripts/setup_textbee_webhook.py
```

The script lists existing subscriptions first, updates a matching inactive/misconfigured subscription, and creates one only when no matching delivery URL exists. It never prints the API key or signing secret.

Textbee signs the raw request body with a timestamped HMAC-SHA256 signature. PesaGuard verifies `X-Textbee-Signature`, enforces a five-minute timestamp window and deduplicates on the provider idempotency key. Do not use the legacy `X-Signature` header for new subscriptions.

## Map a Textbee device to a PesaGuard tenant

Use an authenticated tenant administrator token with `manage:communications`:

```bash
curl -X POST https://api.pesaguard.co.ke/api/v1/communications/textbee/devices \
  -H "Authorization: Bearer $PESAGUARD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "provider_device_id": "TEXTBEE_DEVICE_ID",
    "inbox_number": "+2547XXXXXXXX",
    "sim_subscription_id": 1
  }'
```

The device ID must belong to the Textbee account whose API key is configured. A device can only be mapped to one PesaGuard tenant. The communications worker selects a device mapped to the authenticated notification tenant; it does not trust an arbitrary cross-tenant device ID.

## Send a test SMS

With `PESAGUARD_SMS_PROVIDER=textbee`, use the existing authenticated SMS endpoint:

```bash
curl -X POST https://api.pesaguard.co.ke/api/v1/communications/sms \
  -H "Authorization: Bearer $PESAGUARD_TOKEN" \
  -H "Idempotency-Key: textbee-smoke-001" \
  -H "Content-Type: application/json" \
  -d '{
    "recipient": "+2547XXXXXXXX",
    "message": "PesaGuard Textbee connectivity test. Reply HELP to test two-way messaging.",
    "idempotency_key": "textbee-smoke-001"
  }'
```

A `202` response means PesaGuard queued the message. It does not prove carrier delivery. Check the notification status and Textbee delivery events.

## Delivery uncertainty and retries

PesaGuard retries Textbee rate-limit responses at most once after backoff. Invalid requests and authentication failures are not retried. If the HTTP request times out or the connection drops after submission, the outcome is ambiguous: PesaGuard dead-letters the attempt rather than automatically sending a possible duplicate. Check Textbee Messaging > History or the batch status before manually resubmitting.

## Webhook retry behavior

The endpoint persists unmatched device events for investigation but returns HTTP 503 so Textbee retries while the device-to-tenant mapping is corrected. If an automated reply cannot be placed in PesaGuard's durable outbox, the inbound transaction is rolled back and the endpoint returns HTTP 500; Textbee can retry instead of silently losing the reply. Malformed sender values are retained for manual review because retrying cannot repair the source payload.

## Test an inbound reply

1. From a second phone, send `HELP` to the SIM number registered with Textbee.
2. Confirm the Textbee dashboard records the received SMS.
3. Confirm the webhook delivery log reports a 2xx response.
4. Read the tenant inbox:

```bash
curl https://api.pesaguard.co.ke/api/v1/communications/inbox \
  -H "Authorization: Bearer $PESAGUARD_TOKEN"
```

5. Open a conversation:

```bash
curl https://api.pesaguard.co.ke/api/v1/communications/inbox/CONVERSATION_ID \
  -H "Authorization: Bearer $PESAGUARD_TOKEN"
```

6. Reply as a human agent:

```bash
curl -X POST https://api.pesaguard.co.ke/api/v1/communications/inbox/CONVERSATION_ID/reply \
  -H "Authorization: Bearer $PESAGUARD_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"message":"Thank you. A PesaGuard support agent is reviewing your request."}'
```

A human reply pauses automated responses. A user with `manage:communications` can resume automation:

```bash
curl -X POST https://api.pesaguard.co.ke/api/v1/communications/inbox/CONVERSATION_ID/resume-automation \
  -H "Authorization: Bearer $PESAGUARD_TOKEN"
```

## Keyword behaviour

| Keyword | Behaviour |
|---|---|
| HELP | Sends the supported command list |
| STATUS | Gives a safe portal/support instruction; does not disclose account data |
| SUPPORT | Creates a support handoff and pauses automation |
| STOP | Records opt-out for non-essential/marketing SMS |
| START | Explicitly opts the sender back in to non-essential SMS; STOP remains available |
| Other text | Stored in the inbox for human handling |

## Tests

Run the targeted tests:

```bash
pytest pesaguard_backend_pipeline/tests/test_communications_textbee.py -q
pytest pesaguard_backend_pipeline/tests/test_communications.py -q
```

Then run the complete communications suite and Alembic migration check in CI. A real end-to-end SMS test still requires an online Android device, a working SIM with SMS capability, a configured Textbee API key/webhook and a consenting test recipient.
