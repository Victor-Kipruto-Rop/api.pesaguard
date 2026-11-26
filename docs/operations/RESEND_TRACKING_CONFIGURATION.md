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
