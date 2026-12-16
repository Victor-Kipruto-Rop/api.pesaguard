# Email actions and release verification

Email links must use the browser-facing origin for their own environment, not an internal Docker address, request host, provider callback URL or user input. Local development and test use loopback; staging uses the corresponding first-party `*.staging.pesaguard.co.ke` site; production uses its production site. For a different local port, configure `PESAGUARD_EMAIL_<SURFACE>_ORIGIN` explicitly. The supported surfaces are App, API, Public, Admin, Docs and Status. Do not declare DNS or hosted delivery verified merely because the URL contract passes.

| Email action | Intended destination and behavior |
| --- | --- |
| Verification, tracking, sign-in and reset codes | Code-only; no passcode in a URL or sign-in button. The user returns to the screen where they requested the code. |
| Password reset | App `/reset-password?token=…`; one-time, same environment, HTTPS in staging/production. The reset page handles missing, expired and used links. |
| Team and assisted invitation | App `/accept-invite?token=…`; the intended email, latest invite, expiry and revocation are enforced before acceptance. Resend can invalidate an older link. A scheduled pending-team reminder is tokenless and opens the App invitation page; the original invite still supplies the invitation proof. |
| Welcome and saved setup | App `/onboarding`; returns to saved progress after sign-in, not an unapproved dashboard. |
| Submission/re-submission, review, correction, withdrawal, decision, provisioning delay | Authenticated App `/applications/<reference>` for the specific application where the event carries its reference. A generic saved/status reminder can use `/onboarding/status`. |
| Document verification | App documents or status according to the outcome. No private document, credential or session data in a link. |
| Successful activation | App `/dashboard`. Before each delivery attempt, the latest independently approved application, active provisioning and owner membership, and the original verified recipient must still match. Cancel an obsolete notification instead of sending “workspace ready.” |
| New sign-in alert | App `/login?next=/active-sessions`. An alternate `/forgot-password` link works without a dashboard session. |
| Other security alerts | App `/login?next=/security` for authorized workspace users. If access is unavailable, use account recovery or the support address. |
| Access revoked and support-only messages | Support address; no CTA claiming the recipient still has workspace access. |
| Public access request and communications | Public tracking, documents or messages routes; post-OTP continuation stays on the requested section for that same reference. Staff review links use the appropriate protected console. |
| M-Pesa, reconciliation, exception and webhook notifications | See [operational destinations](OPERATIONAL_EMAIL_ACTIONS.md). All protected checks happen at the destination. Billing uses the support address, not a nonexistent billing page. |
| Optional lifecycle marketing | Authenticated destination matches the email wording. The signed unsubscribe link stays on the matching API; browser GET asks for confirmation and POST confirms opt-out. |
| Status subscription, preferences, incidents and maintenance | Status shows confirmation, manage preferences, unsubscribe, and stable incident/maintenance sections. Signed browser confirmation and optional unsubscribe remain on that environment; provider one-click unsubscribe uses the matching API. |
| Consent and legal links on a receipt | The exact accepted policy document URL stays intact; it must be approved and reachable. Intentionally don’t replace a versioned policy link with an unapproved staging copy. |

## Testing and release checklist

1. Run the CTA producer tests and applicable UI route/redirect suites. Use only synthetic accounts and local/captured mail. Inspect HTML and plain text separately. Open supported controls in the matching App, Public, Admin or Status build; verify protected routes do not bypass login, workspace review or tenant ownership.
2. Check the exact staged DNS/HTTPS origins and that the current release candidate is on each one. Set the same browser-facing origins for the API and workers; no internal host, production fallback or arbitrary preview host. Verify all required public and legal documents resolve.
3. With a designated staging-only inbox, verify real delivery separately and click newly generated password reset and invite links through to their completion page; test expiry and prior-link behavior with controlled fixtures only. Confirm query/fragment preservation in the inbox clients users actually use, and verify views like application tracking after sign-in and status preference changes after confirmation.
4. Keep production marketing and activation flags in their approved state. No real recipient delivery, link scanner exercise with genuine tokens, or environment changes are implied by a local or source-level test. Previously delivered messages cannot be edited; issue a fresh recovery or invite link when necessary.
