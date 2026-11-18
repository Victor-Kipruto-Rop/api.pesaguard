# Kafka and transaction-processing readiness

Status: BLOCKED; PRODUCTION BROKER CONFIGURATION REQUIRES INVESTIGATION

## Verified production evidence
Render application logs from 2026-11-18 show repeated Kafka client errors:
- DNS lookup failed for `redpanda:9092`
- `Probing node bootstrap-0 broker version`

This confirms that the production process is attempting to resolve a hostname that is not resolvable from the current Render service.

## Safety decision
Kafka/Redpanda has not been disabled, and no transaction-processing dependency has been removed.

## Required next steps
1. Inspect the current production Kafka/Redpanda environment variable names and service dependencies without exposing secret values.
2. Identify the actual broker resource and supported private hostname.
3. Verify both producer and consumer connectivity from the services that need them.
4. Verify topic existence, authentication, TLS and consumer group configuration.
5. Exercise transaction event publishing, retry and consumer recovery in staging.
6. Confirm transaction ingestion and reconciliation regression tests before production changes.

Do not substitute a guessed hostname, use a staging broker for production, or make readiness probes ignore a required transaction dependency.
