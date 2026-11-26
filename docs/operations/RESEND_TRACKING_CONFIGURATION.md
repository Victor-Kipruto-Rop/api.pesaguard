# Resend tracking configuration for authentication email

PesaGuard generates password-reset links on the configured application origin
(`PESAGUARD_APP_URL`, defaulting to `https://app.pesaguard.co.ke`). The
password-reset template validates that the destination is an HTTPS PesaGuard
application URL and places that URL directly in both the HTML and text bodies.

Resend click tracking can rewrite HTML links into redirect URLs. Open tracking
adds a tracking pixel. These are domain-level settings, not settings on the
individual email request. A tracking hostname that resolves to
`api.pesaguard.co.ke` will send tracking requests to the API and can produce
404 responses for tracking paths such as `/CI0/...` and `/CL0/...`.

## Required production configuration

For authentication and other transactional email, disable click tracking and
open tracking on the sending domain in Resend:

1. Open Resend **Domains** and select the verified PesaGuard sending domain.
2. Open its **Configuration** settings.
3. Disable **Click Tracking** and **Open Tracking**.
4. Save the settings, then send a new password-reset email and inspect its
   original HTML/text links. The reset destination must remain
   `https://app.pesaguard.co.ke/reset-password?token=...`.

If tracking is required for other mail categories, configure a dedicated
tracking subdomain such as `links.pesaguard.co.ke` in Resend and publish the
exact CNAME/CAA records returned by Resend. Do not point the tracking
subdomain at the API origin, Nginx, or the dashboard. Verify the DNS target
against the records shown by Resend before enabling tracking.

Do not add a catch-all API route for `/CI0/` or `/CL0/`: these are provider
tracking redirects, not PesaGuard application routes. A catch-all redirect
would risk mishandling one-time password-reset tokens and conceal a DNS or
provider configuration error.

## Verification

- Confirm `PESAGUARD_APP_URL=https://app.pesaguard.co.ke` in the production
  runtime environment.
- Send a fresh password-reset email after changing the Resend domain settings.
- Confirm the message's original HTML and text destinations use the app origin
  and `/reset-password` path.
- If a tracking subdomain is enabled, confirm its DNS records match Resend's
  current domain configuration and do not resolve to the API host.
- Confirm the API access logs no longer receive tracking paths on the API
  virtual host.

## Transactional email action-link contract

The email renderer uses the following application routes. These paths are
registered by the dashboard application; do not replace them with generic
`/workspace` or guessed paths.

| Email purpose | Button destination | Expected user action |
|---|---|---|
| Welcome / continue setup | `/onboarding` | Resume organization and M-Pesa setup |
| Password reset | `/reset-password?token=...` | Set a new password with the single-use token |
| Team invitation | `/accept-invite?token=...` | Review and accept the invitation |
| Organization verified | `/onboarding/status` | Review verification status and continue |
| Organization needs attention | `/onboarding/documents` | Review or replace organization documents |
| Workspace activated | `/dashboard` | Open the active workspace |
| New sign-in / password or credential change | `/login?next=/security` | Authenticate, then review account security |
| Onboarding reminder | `/onboarding` | Continue saved onboarding |
| M-Pesa source alert | `/integrations` | Review the M-Pesa source |
| Reconciliation digest or mismatch | `/reconciliation` | Review reconciliation activity |
| Webhook delivery failure | `/integrations` | Review connected integrations |

The mailer validates dashboard origins and allows only registered destinations.
Invalid or stale producer URLs fall back to the relevant feature landing page,
not to an unrelated generic page. One-time reset and invitation links are
validated separately: HTTPS app origin, exact route, exactly one `token`
query parameter, and a bounded URL-safe token. Do not add tracking parameters
to these one-time links.

Some emails intentionally have no action button: one-time verification codes
are entered in the verification form; access-revocation notices must not offer
a dashboard action to a user whose access was removed; notices without an
implemented self-service destination provide support contact details instead.

## Production acceptance checks

For each email type above, send a test to a controlled mailbox and inspect
both the HTML and plain-text bodies. Confirm the button and fallback text point
to the same destination, then click the button and verify the expected
application screen loads. For password reset and invitation emails, confirm
the token is present exactly once in the destination URL, is not logged, and
is rejected after use or expiry.

Resend tracking is a sending-domain setting, not a per-message API option.
Keep click and open tracking disabled for the transactional sending domain.
If tracking is intentionally required for another category, isolate it on a
dedicated sending/tracking subdomain and use only the exact DNS records
provided by Resend. Do not route tracking records to the API origin.
