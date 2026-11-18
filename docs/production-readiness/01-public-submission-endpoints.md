# Public website submission API

Status: IMPLEMENTED IN FEATURE BRANCH; AUTOMATED VALIDATION NOT YET VERIFIED
Pull request: https://github.com/Victor-Kipruto-Rop/api.pesaguard/pull/134

## Routes
- `POST /contact` → `contact`
- `POST /sales/enquiries` → `sales_enquiry`
- `POST /sales/demo-requests` → `demo_request`
- `POST /support/tickets` → `support_ticket`

## Persistence and response contract
Submissions are stored in `public_submissions` with a generated public reference, normalized allowlisted payload, canonical payload hash, status and creation timestamp. The database enforces uniqueness on `(submission_type, idempotency_key)`. A replay with the same payload returns the original reference; reusing the key with a different payload returns HTTP 409.

New requests return HTTP 201 and the contract expected by the public website:

```json
{
  "status": "received",
  "reference": "PG-<12-HEX-CHARACTERS>"
}
```

The response indicates durable receipt, not a confirmed meeting or support resolution.

## Security
- The public route exemption is limited to the four exact POST paths.
- Existing global request-size checks, CORS handling, correlation IDs and distributed rate limiting remain active.
- API bearer authentication remains required for other protected API routes.
- Each endpoint requires a valid `Idempotency-Key`.
- Input is normalized and length-checked server-side; only known fields are persisted.
- The website honeypot field is not stored.
- Submission bodies and email addresses are not written to application logs.
- Public submissions are not assigned to a tenant and do not expose a customer ticket lookup API.

## Notifications
Both internal notification and requester acknowledgement intents are enqueued in the existing communications outbox in the same database transaction as the submission. The API requires `PESAGUARD_PUBLIC_SUBMISSIONS_NOTIFY_EMAIL`; if it is absent or the outbox cannot be written, the endpoint returns HTTP 503 rather than falsely claiming receipt.

The worker still requires the existing Resend secrets, including `RESEND_API_KEY` and `RESEND_FROM_EMAIL`. Configure those directly in the relevant Render environment, never in Git or chat.

## Migration
Migration `20261119_public_submissions` creates the submission table and merges the two inspected Alembic heads:
- `20261113_textbee_two_way_sms`
- `20261106_status_resend_events`

Validate the complete migration graph in CI and staging before applying it to production.

## Tests added
- Contact persistence and notification outbox creation.
- Same-key replay.
- Same-key/different-payload conflict.
- Valid sales, demo and support submissions.
- Invalid payloads.
- Missing idempotency key.
- Non-JSON content type.

## Validation status
GitHub Actions created two workflow runs for the PR head, but both terminated with `startup_failure` and had zero jobs. This is not a test pass and does not establish a code failure. The repository checks must be rerun once the Actions runner/workflow startup issue is resolved. Staging migration and full website-to-email integration remain outstanding.
