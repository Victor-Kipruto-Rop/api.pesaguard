# KRA PIN Checker Integration

## Supported contract

The integration follows the supplied KRA sandbox documentation:

- Token: `GET https://sbx.kra.go.ke/v1/token/generate?grant_type=client_credentials`
- PIN check: `POST https://sbx.kra.go.ke/checker/v1/pinbypin`
- Token request authentication: HTTP Basic using the configured consumer key and secret.
- PIN request authentication: Bearer token returned by the token endpoint.
- PIN request body: `{"KRAPIN": "<pin_number>"}`
- PIN format: `A` or `P`, followed by nine digits and a final letter or digit.

The provider accepts only the documented sandbox response shapes:

- A PIN is verified only when `ResponseCode` is `23000`, `Message` is `Valid PIN`,
  `Status` is `OK`, `PINDATA.KRAPIN` matches the submitted PIN, `TypeOfTaxpayer` is
  `Individual` or `Non Individual`, `Name` is present, and `StatusOfPIN` is `Active`.
- `ResponseCode` `19005`, `Status` `NOK`, and `Message` `Invalid PIN` are treated as
  an invalid PIN.
- The sandbox's error envelope with `ErrorCode` `19005` and `ErrorMessage` `Invalid PIN`
  is also treated as an invalid PIN. Other error envelopes remain pending review.
- Suspended, cancelled, or stopped PINs cannot pass onboarding.
- Unknown, incomplete, or mismatched responses remain pending review. HTTP success
  alone does not establish validity.

For onboarding, the returned taxpayer name is compared locally to the declared
legal organization name using normalized Levenshtein similarity with an 85%
threshold. The raw taxpayer name is not returned or persisted. An active PIN with a
matching name is reported as verified; an active PIN with a mismatch is retained as
an active-PIN result with `name_match_status: "review_required"` so the verification
worker can route it to human review. If the name cannot be compared, the result
remains pending review. None of these outcomes establishes PIN ownership or
organization registration.

This KRA check is not a BRS/eCitizen registration lookup. The separate
organization-verification business-registry check is currently unavailable because
no registry provider is configured.

## Onboarding API

Authenticated onboarding clients can submit the saved PIN to:

```http
POST /api/v1/auth/onboarding/kra-pin/verify
Authorization: Bearer <PesaGuard access token>
Content-Type: application/json

{"tax_identifier": "P3182956702"}
```

The PIN must already be saved to the authenticated user's onboarding draft. An active PIN with a name match returns `{"status":"verified","name_match_status":"matched",...}`.
An active PIN with a name mismatch returns `status: "verified"` and
`name_match_status: "review_required"`; this means only that KRA confirmed an active PIN,
not that the organization is verified. Ambiguous or uncomparable results return
`pending_review`, and provider outages return HTTP 503. Requests are rate-limited.
The validation result is recorded as a keyed attestation bound to both the normalized
PIN and legal organization name, not as a copy of the KRA response, and expires after one
hour. Changing either saved value clears the result. Onboarding completion is rejected
unless the current saved PIN has an unexpired active-PIN result. Name discrepancies
remain subject to the evidence worker's human-review gate.

Neither the KRA access token nor the provider response, including the returned taxpayer
name, is exposed to the browser or logged by the integration. PIN validation confirms the
PIN status; it is not organization verification or proof of taxpayer ownership.

## Configuration

Keep credentials in the deployment secret store. Do not place them in source code, frontend
configuration, logs, or support messages.

- `PESAGUARD_KRA_ENABLED=0` by default for direct service processes. The local development
  Compose stack defaults this setting to `1` and uses the sandbox only.
- `PESAGUARD_KRA_ENVIRONMENT=sandbox` or `production`
- `PESAGUARD_KRA_BASE_URL=https://sbx.kra.go.ke`
- `PESAGUARD_KRA_CONSUMER_KEY=`
- `PESAGUARD_KRA_CONSUMER_SECRET=`
- `PESAGUARD_KRA_CONNECTION_TIMEOUT_SECONDS=5`
- `PESAGUARD_KRA_READ_TIMEOUT_SECONDS=10`
- `PESAGUARD_KRA_PRODUCTION_APPROVED=0`

The consumer key and secret are sent as HTTP Basic credentials to the token endpoint.
The legacy `PESAGUARD_KRA_CLIENT_ID` and `PESAGUARD_KRA_CLIENT_SECRET` variables remain
supported as fallback names; when both forms are set, the consumer variables take
precedence.

Production also requires an explicitly approved production base URL, credentials, and
deployment approval. The supplied production PIN endpoint contains a double slash in its
path; configure the canonical endpoint with one slash (`/checker/v1/pinbypin`).

## Safety and rollout

- TLS certificate validation is enabled and redirects are not followed.
- PINs are normalized by removing whitespace and converting letters to uppercase.
- Provider responses are parsed against the documented fields and accepted values only.
- Provider outages and authentication failures fail closed.
- Access tokens are not cached or persisted.
- Verification fails closed until both server-side sandbox credentials are installed; an
  enabled flag alone never authorizes a PIN result.
- Sandbox OAuth credentials are configured in the local API container. A live PIN-check
  request timed out waiting for `sbx.kra.go.ke`, so successful OAuth or host-level
  connectivity does not prove the PIN endpoint is reachable from the API container.
- A live PIN check has not been certified. Verify with a PIN explicitly supplied by KRA
  for sandbox testing; do not use a real taxpayer's PIN as a test fixture.
