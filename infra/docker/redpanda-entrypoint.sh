#!/bin/sh
set -eu

# Render injects the service discovery hostname. Advertise it so Kafka clients
# receive a hostname that resolves over the same private network.
ADVERTISED_HOST="${KAFKA_ADVERTISED_HOST:-${RENDER_DISCOVERY_SERVICE:-pesaguard-staging-redpanda}}"

exec redpanda start \
  --overprovisioned \
  --smp=1 \
  --memory=1G \
  --reserve-memory=0M \
  --node-id=0 \
  --check=false \
  --kafka-addr=PLAINTEXT://0.0.0.0:9092 \
  --advertise-kafka-addr="PLAINTEXT://${ADVERTISED_HOST}:9092"
