# Reuse public enquiry records for request management

Use the existing `PublicContactEnquiry` and its message, private-note, activity, and notification records as the write model for general, Sales, and Support requests instead of adding a parallel generic request table. Keep `AssistedOnboardingRequest` separate because its encrypted payload, secure tracking token, and conversion into an onboarding case have distinct lifecycle and privacy invariants; link or aggregate it in future cross-workflow views rather than copying its customer data.
