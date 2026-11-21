# Google OAuth setup

Configure the OAuth web application in Google Cloud Console with:

- Authorized JavaScript origin: `https://app.pesaguard.co.ke`
- Authorized redirect URI: `https://api.pesaguard.co.ke/api/v1/auth/google/callback`

Set server-only `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and the exact redirect URI. Never put
the client secret in frontend code or the browser. Production startup validates the callback URL
and rejects incomplete configuration.

Google tenant values, issuer/audience validation, state, nonce handling, and safe account linking
remain subject to final console credential verification against the live provider.
