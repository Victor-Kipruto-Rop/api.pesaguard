# Administrator Provisioning

Standalone administrator-provisioned organization onboarding is not supported.
An administrator invitation may be sent only from an assisted onboarding case.
Organization creation or invitation does not approve or activate the organization.

Provisioning follows application approval and remains a separate, retryable lifecycle.
The provisioning status and retry routes expose its state; activation requires an
approved application and the applicable organization verification gates.

Platform operators can request organization suspension, deactivation, termination,
or reactivation through the tenant lifecycle route. These transitions are audited.
Suspension/deactivation revoke current user sessions while preserving membership
records; termination deactivates memberships. Reactivation requires an active,
verified, onboarding-complete owner and an existing eligible approved/verified submission.
Previously inactive memberships are not reactivated automatically. Restricted
organization states are also enforced by tenant API authorization, not only the UI.
