# Google OAuth setup

PesaGuard ships with `PESAGUARD_GOOGLE_SIGN_IN_ENABLED=false`. OAuth
credentials can be omitted. Disabling Google blocks new Google sign-ins and
pending callbacks without deleting accounts or revoking active sessions.
Google-only users should set a password via **Forgot password?** using the
email already associated with their PesaGuard account. Verify password-reset
email delivery with a test inbox before deploying the change.

If Google sign-in is deliberately restored in a future release, reintroduce
the dashboard option, set `PESAGUARD_GOOGLE_SIGN_IN_ENABLED=true` on the API,
and configure the OAuth web application with:

- Authorized JavaScript origin: `https://app.pesaguard.co.ke`
- Authorized redirect URI: `https://api.pesaguard.co.ke/api/v1/auth/google/callback`

Set server-only `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact redirect URI. Never put
the client secret in frontend code or the browser. When enabled, API startup validates the callback URL and rejects incomplete
configuration.

Google tenant values, issuer/audience validation, state, nonce handling, and safe account linking
remain subject to final console credential verification against the live provider.

Google sign-in is intentionally rejected for accounts with an enrolled PesaGuard MFA factor or
mandatory MFA enrollment. Those users must complete the existing password/MFA flow; do not treat
Google provider MFA as a substitute for the configured PesaGuard factor. Enterprise SSO and
tenant-managed OIDC provider configuration are not supported; their API routes are unregistered.
