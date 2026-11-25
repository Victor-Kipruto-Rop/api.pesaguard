# Authentication Repair: Email Delivery Report

## Existing delivery path

Auth email is sent synchronously through the centralized communications mailer;
the inspected password-reset path does not enqueue a recovery job in the RQ
worker. Resend is primary and SMTP is attempted sequentially only after Resend
fails or is unavailable. The same reset message content is retained through the
fallback path.

Password-reset mail uses the configured security sender
(`RESEND_FROM_SECURITY`, with the existing security sender aliases/fallback) and
the configured PesaGuard support reply-to. The template includes PesaGuard
branding, a one-time reset link, the 15-minute expiry and instructions for
recipients who did not request a reset.

The reset URL is constructed from `PESAGUARD_APP_URL` (defaulting to the
application origin) and validated as an origin; production requires HTTPS. The
token itself is random, stored as a hash, and is not emitted in application logs.

## Delivery state and webhook changes

- Each auth email audit row now distinguishes `accepted`, `failed`, and later
  Resend lifecycle states; it records provider/message ID, correlation ID and
  relevant timestamps.
- The public Resend receiver is `/webhooks/resend` on the API service. The
  canonical FastAPI service mounts the dashboard Flask app at `/`, so the route
  is available on that service when deployed.
- The receiver validates the Svix signature and timestamp against
  `RESEND_WEBHOOK_SECRET`, processes sent/delivered/delayed/open/click/bounce/
  complaint/failure/suppression events, and de-duplicates callbacks.
- The complete parsed event is retained in `CommunicationWebhookEvent`, along
  with a SHA-256 hash of the exact signed request body. Auth-email rows are
  matched by provider message ID when no communications-outbox row exists.
- Out-of-order nonterminal events cannot regress a delivered/opened state;
  bounce, complaint, failure and suppression outcomes remain terminal.

`accepted` means a provider accepted the API request. It does not mean that the
recipient's mailbox received the message. Delivery, bounce and complaint status
is known only after a valid provider callback.

## Configuration and live verification

The checked-in staging blueprint declares `RESEND_API_KEY` and
`RESEND_WEBHOOK_SECRET` as externally supplied secrets and declares the event
sender identities. The production example now documents the webhook secret. The
local process used for these tests had no Resend API key, security sender,
webhook secret, or database URL configured. The actual production settings,
verified sender/domain status, provider permissions and registered webhook
endpoint were not available for inspection.

No live email was sent. Mocked tests verify the request, provider-failure audit,
provider message-ID correlation, signed delivery callback and duplicate handling.
They do not prove Resend acceptance or final recipient delivery.

## Operational follow-up

Before claiming production delivery:

1. Confirm the production Resend key is valid and permitted to send from the
   configured PesaGuard security sender.
2. Confirm `pesaguard.co.ke` and that sender identity are verified in Resend.
3. Register the API endpoint `/webhooks/resend` for relevant email lifecycle
   events and set the matching `RESEND_WEBHOOK_SECRET`.
4. Send only to an approved staging/test mailbox; correlate the request ID,
   persisted `EmailNotification`, Resend message ID and webhook event.
5. Verify provider acceptance, then separately verify the delivery callback.
   Do not treat either the generic public response or provider acceptance as
   proof of inbox delivery.

