# Operational email actions

Operational email buttons and plain-text links use the same destination. App
targets are fixed, first-party routes resolved by the email CTA origin policy.
They preserve the dashboard's normal sign-in, organization, and permission
checks. An email link does not grant access.

| Notification | Destination |
| --- | --- |
| M-Pesa source credentials, sync, or callback alert | `/data-sources?setup=mpesa` |
| Scheduled reconciliation digest and reconciliation report | `/reconciliation` |
| Reconciliation mismatch, discrepancy alert, or escalated incident | `/exceptions` |
| Webhook delivery failure | `/webhooks` |
| Daily operations summary | `/dashboard` |
| Billing update | `mailto:support@pesaguard.co.ke` (no live billing dashboard is implied) |

The `setup=mpesa` query is a fixed setup selector, not a token, tenant or
provider ID. Legacy scheduled digest payloads containing `/workspace` or a
previous producer URL cannot override the destination. The generic Reports
page in the current App is not backed by a server-scoped resource, so the
reconciliation report links to the active reconciliation summary instead.

Use a loopback App origin in development/test, the matching staging App origin
for staging, and the production App origin for production. A cross-environment
or invalid CTA configuration must fail the affected email without rerouting it,
sending it to a different environment, or changing the underlying job outcome.
Check the relevant App endpoint and permissions in the target environment
before enabling production/staging delivery. Billing support is the existing
public support mailbox; this change does not turn on a billing workflow.

For release verification, test the actions in a local App build with synthetic
authentication, or use a staging App without delivering external messages.
Use mocked SMTP/Resend delivery, assert the same action in the plain text and
HTML, and ensure stale or untrusted producer URLs are never rendered. A public
HTTP 200 for the SPA shell is not proof of an authenticated receiver. No real
payment, customer email, webhook dispatch, or billing action is needed.
