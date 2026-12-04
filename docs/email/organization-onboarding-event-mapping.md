# Organization onboarding email event mapping

## Committed transitions

- Assisted request: persisted `AssistedOnboardingRequest`.
- Application submitted: persisted submission with submitted status.
- Review started: formal review decision/assignment transition.
- Document uploaded: persisted evidence record.
- Document rejected: persisted document review decision.
- Additional information: persisted information request record.
- Approved/rejected: persisted application decision.
- Provisioning started: durable provisioning job/worker transition.
- Provisioning completed: mandatory provisioning transaction success.
- Provisioning terminal failure: job reaches confirmed retry-exhausted or terminal state.
- Status changed: persisted lifecycle event for a material organization transition.

The generic status template is not emitted for approval, rejection, provisioning
start/completion, or any transition already represented by a dedicated template.
