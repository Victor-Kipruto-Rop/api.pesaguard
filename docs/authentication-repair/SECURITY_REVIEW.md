# Authentication Repair: Security Review

## Controls inspected and preserved

- Email is trimmed and lowercased at authentication/recovery boundaries.
- Login uses tenant-aware account selection, Argon2id credential verification
  with the existing legacy verification path, account status/lockout/risk checks,
  and fail-closed production rate limiting.
- OTP challenges use six cryptographically generated digits, salted HMAC-SHA256
  storage, five-minute expiry, a 60-second resend cooldown, a five-attempt limit,
  purpose/tenant/recipient association, and single-use consumption.
- Password recovery uses a high-entropy random token, persists only its SHA-256
  hash, expires after 15 minutes, and consumes it atomically.
- A successful password reset rotates the Argon2id credential, increments the
  authorization version, and revokes active sessions.
- The public recovery response remains generic for known, unknown, throttled and
  provider-failed requests.
- Passwords, OTP values and reset tokens are not included in the new recovery
  structured log messages. Authentication audit details hash identifiers and
  source IPs rather than storing those raw values.
- Resend callbacks require the configured Svix signature and a recent timestamp;
  callback processing is idempotent and tenant-aware.

## Change-specific review

- Frontend validation rejects malformed 2xx payloads rather than converting
  network or server behavior into success.
- Provider acceptance and final delivery are distinct persisted states.
- Unique provider/message ID indexing prevents ambiguous callback matching.
- Full parsed provider events and the signed raw-body hash are retained for
  investigation; callback payloads can contain recipient data and must remain
  subject to database access controls and retention policy.
- No user, password, OTP, session, tenant-ownership or organization data migration
  was introduced.
- No production authentication control was disabled and no live customer email
  was sent during tests.

## Residual production assurance

This is a code-and-test review, not a production security certification. The
following remain unverified: production secret presence/rotation, database
migration state, Redis availability, actual cookie/CORS deployment behavior,
Resend sender verification, webhook registration/signing secret, and real provider
delivery. Do not rotate `OTP_HMAC_SECRET` without a controlled plan for outstanding
challenges.

