# Notification observability

The existing Prometheus `/metrics` exporter exposes notification outbox gauges,
reconciliation gauges, dead-letter counts, unknown outcomes, stale leases, oldest
pending age, and manual resolution count. Secure-reminder lifecycle counters use
bounded reminder-type/outcome labels.

Prometheus alert rules exist for notification backlog, old pending records,
stale worker leases, unknown outcomes, dead letters, reconciliation failures,
webhook/signature security events, and webhook evidence gaps. Alert delivery
through Alertmanager remains unverified until staging destinations are exercised.
