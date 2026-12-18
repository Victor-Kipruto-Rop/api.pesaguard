# Reawap WhatsApp operational alert pilot

Reawap is a QR-linked WhatsApp device gateway, not Meta's official WhatsApp
Cloud API. This is a default-off pilot, not a production availability claim.
Before any live customer rollout, verify WhatsApp platform authorization,
Reawap processing and retention terms, recipient opt-in and organization
security/privacy approval. Never use a personal WhatsApp account for this pilot.

## Settings

- `PESAGUARD_REAWAP_ENABLED=1` enables outbound pilot messages.
- `PESAGUARD_REAWAP_PILOT_TENANT_ID`,
  `PESAGUARD_REAWAP_PILOT_ORGANIZATION_ID`, and
  `PESAGUARD_REAWAP_NUMBER_ID` identify exactly one active workspace and
  dedicated Reawap sender. The default tenant is rejected. The sender ID binds the consent.
- `PESAGUARD_REAWAP_API_KEY` is the number-scoped API key; only the
  communications worker gets it.
- `PESAGUARD_REAWAP_WEBHOOK_SECRET` is a per-webhook signing secret; only
  dashboard API gets it. Register `/api/v1/webhooks/reawap`, selecting
  sent/delivered/read/failed and received events. Leave the receipt verifier
  enabled when pausing outbound sends so recipients can still send STOP.
- `PESAGUARD_REAWAP_PRODUCTION_APPROVED=1` is a separate production gate.
  Leave it unset until privacy and platform policy verification, deployment
  rehearsal, receipt testing and operator sign-off are complete.

Authenticated workspace members manage preferences with
`GET/PATCH /api/v1/auth/account/whatsapp-preferences`. PATCH requires
`whatsapp_opt_in` plus, optionally, a complete boolean `events` map:
`urgent_reconciliation`, `high_risk`, `mpesa_connection`, `daily_digest`.
Consent binds the workspace, verified phone version, and sender. Phone changes,
removal from the workspace, or opting out suppress queued sends. Signed inbound
STOP revokes the sender's consent. Configuration changes cannot silently grant it.

## Sources and delivery

- Critical persisted, streaming reconciliation discrepancies where risk is not
  the cause, to opted-in owners or analysts.
- Enabled high/critical live risk rules, deduplicated per source event per user.
  Labels say “flagged”, not confirmed fraud. Existing in-app notices remain.
- Production C2B connection verification transitions from connected to failed
  and recovery via the existing authenticated callback evidence path. Never
  infer an outage or recovery from traffic volume alone.
- Scheduled daily reconciliation summaries, only with opted-in report creator
  and exactly one organization in the tenant (legacy scheduling is tenant-scoped).
  Daily digest is off by default.

Only fixed text and first-party dashboard links go to WhatsApp. No payer,
amount, receipt, secret, transaction ID or financial account information is
included. There is a ten-per-hour recipient pilot cap. Durable outbox keys are
stable across replays; safe send replay is bounded to 23 hours. Reawap API
acceptance does not establish delivery. Signed callback inbox entries retain
minimal routing evidence only. Unknown submission outcome does not trigger an
email; confirmed failure of a critical alert can queue an idempotent email for
the currently authorized account. M-Pesa and report emails remain unchanged.

Test with a synthetic workspace, dedicated sender, and consented test number.
Verify accepted differs from delivered, duplicated and out-of-order callbacks do
not regress state, STOP prevents new sends, and alerts reveal no transaction
details. Do not enable production from successful fixtures alone.
