#!/bin/sh
set -eu

# Ensure Python path includes application root directories
export PYTHONPATH="${PYTHONPATH:-}:/app/src:/app:/app/pesaguard_backend_pipeline"

# Resolve Redis URL from environment or default to local service
REDIS_URL="${REDIS_URL:-redis://redis:6379/0}"

# RQ_QUEUE_NAME selects the producer's default queue. The worker must also drain
# the dedicated notification and import queues, even when that name is set.
# RQ_QUEUES is a space-separated, priority-ordered worker subscription list.
RQ_QUEUES="${RQ_QUEUES:-critical_alerts ${RQ_QUEUE_NAME:-transaction_events} webhooks ${NOTIFICATION_RQ_QUEUE_NAME:-notification_events} ${IMPORT_QUEUE_NAME:-batch_imports} default}"

echo "Starting PesaGuard RQ Worker..."
echo "  - Redis connection configured (URL redacted)"
echo "  - Queues   : ${RQ_QUEUES}"
echo "  - Python Path: ${PYTHONPATH}"

if [ "${COMMUNICATION_WORKER_MODE:-0}" = "1" ]; then
  exec python -m pesaguard_backend_pipeline.communications.worker
fi

python -c 'from environment import runtime_environment, validate_payload_encryption_environment; validate_payload_encryption_environment(required=runtime_environment() in {"production", "staging"})'

# Execute RQ worker with graceful shutdown timeout (e.g., 60 seconds)
exec rq worker \
  --path /app \
  --path /app/pesaguard_backend_pipeline \
  --url "${REDIS_URL}" \
  --with-scheduler \
  --worker-class pesaguard.workers.status_reporting_rq.StatusReportingWorker \
  ${RQ_QUEUES}