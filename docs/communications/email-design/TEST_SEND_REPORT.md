# Email redesign test-send report

- **Run:** `redesign-preview-20261204`
- **Completed:** 4 December 2026, approximately 00:23 East Africa Time
- **Recipient:** authorized test recipient `[redacted]`
- **Provider:** Resend

## Result

- **78** synthetic catalog preview emails submitted; **78 accepted** by Resend, **0 failed**.
- Every subject was prefixed with `[TEST]`; HTML and text content carry synthetic preview markers.
- The preview samples contain no real account events, passwords, authentication codes, reset links, or invitation tokens.
- Provider acceptance does not confirm inbox delivery.

## Not sent

- Six secure authentication/invitation flows were excluded because sending them would require credential-like codes or one-time links.
- Eight billing templates were excluded because billing delivery is feature-gated. They remain available as previews only.

This report records provider submission results for the run. It does not claim delivery, inbox placement, or email-client visual verification.
