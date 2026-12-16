# Onboarding workflow

Self-service and assisted requests converge on an `OnboardingSubmission` and persisted application decisions. Drafts do not emit submitted events. Authorized review actions create immutable decision/timeline events and customer in-app notifications.

Approval persists `APPROVED`; where organization verification is complete it creates or reuses a queued provisioning job and returns `202`. The scheduled worker claims the row and executes activation. Dashboard access remains gated by verified owner email, organization verification, active tenant, and membership. M-Pesa is optional and stays `NOT_CONFIGURED` if skipped.

Assisted request confirmation remains a separate secure tracking-token flow. Its token is delivered in a URL fragment and its payload is encrypted for retry.
