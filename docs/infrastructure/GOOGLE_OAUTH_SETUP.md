# Google OAuth setup

Configure the OAuth web application in Google Cloud Console with:

- Authorized JavaScript origin: `https://app.pesaguard.co.ke`
- Authorized redirect URI: `https://api.pesaguard.co.ke/api/v1/auth/google/callback`

Set server-only `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact redirect URI. Never put
the client secret in frontend code or the browser. Production startup validates the callback URL
and rejects incomplete configuration.

Google tenant values, issuer/audience validation, state, nonce handling, and safe account linking
remain subject to final console credential verification against the live provider.

Google sign-in is intentionally rejected for accounts with an enrolled PesaGuard MFA factor or
mandatory MFA enrollment. Those users must complete the existing password/MFA flow; do not treat
Google provider MFA as a substitute for the configured PesaGuard factor. Enterprise SSO and
tenant-managed OIDC provider configuration are not supported; their API routes are unregistered.
