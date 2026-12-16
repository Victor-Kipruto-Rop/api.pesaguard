"""Safe, independently consumable status measurements (no tenant data)."""
from datetime import datetime, timezone
import os

from environment import runtime_environment

REQUIRED = frozenset({
    "tenant-dashboard", "authentication-access", "core-api", "database", "redis",
    "api-performance", "daraja", "transaction-ingestion", "transaction-processing",
    "webhooks", "background-processing", "kafka", "reconciliation",
    "workflow-scheduler", "notifications-email",
})
RANK = {"operational": 0, "unknown": 1, "degraded": 2, "outage": 3}


def _now():
    return datetime.now(timezone.utc)


def _state(states):
    return max(states, key=RANK.get)


def _measure(service, state, source, description, observed=None, ttl=120):
    service.update(status=state, verified=state != "unknown", source=source,
                   description=description, observedAt=(observed or _now().isoformat()),
                   validForSeconds=ttl, environment=runtime_environment())


def _database_signals(session_factory):
    from models import UserAccount, UserSession, ProcessedTransaction, TransactionOutbox, MpesaCallbackEndpoint
    from sqlalchemy import select
    results = {}
    for name, columns in (
        ("authentication-access", (UserAccount.id, UserSession.id)),
        ("transaction-ingestion", (ProcessedTransaction.id, TransactionOutbox.id)),
        ("webhooks", (MpesaCallbackEndpoint.id,)),
    ):
        try:
            with session_factory() as session:
                for column in columns:
                    session.execute(select(column).limit(1)).first()
            results[name] = "operational"
        except Exception:
            results[name] = "outage"
    return results


def _rq_signal():
    """Read the registered workers and oldest queued job; no test job is enqueued."""
    try:
        from redis import Redis
        from rq import Queue, Worker
        redis = Redis.from_url(os.environ["REDIS_URL"], socket_connect_timeout=1, socket_timeout=1)
        name = os.getenv("RQ_QUEUE_NAME", "transaction_events").split()
        if "transaction_events" not in name:
            return "unknown"
        queue = Queue("transaction_events", connection=redis)
        workers = Worker.all(queue=queue)
        now = _now()
        for worker in workers:
            stamp = worker.last_heartbeat
            if not stamp:
                continue
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if 0 <= (now - stamp).total_seconds() <= 120:
                jobs = queue.get_jobs(offset=0, length=1)
                if jobs and jobs[0].enqueued_at:
                    stamp = jobs[0].enqueued_at
                    if stamp.tzinfo is None:
                        stamp = stamp.replace(tzinfo=timezone.utc)
                    if (now - stamp).total_seconds() > 120:
                        return "degraded"
                return "operational"
        return "unknown"
    except Exception:
        return "unknown"


def finalize_measurements(payload, session_factory):
    """Apply explicit measurement provenance and compute only the production scope."""
    env = runtime_environment()
    now = _now().isoformat()
    entries = {item["id"]: item for item in payload["services"] if item["id"] in REQUIRED}
    for key in REQUIRED - entries.keys():
        entries[key] = {"id": key, "name": key, "status": "unknown"}
    for key, service in entries.items():
        state = service.get("status", "unknown")
        if state not in RANK:
            state = "unknown"
        if service.get("source") == "authenticated-worker-observation":
            observed = service.get("lastSeenAt")
            _measure(service, state if observed else "unknown", service["source"],
                     "Authenticated worker cycle evidence; not an end-to-end transaction test.", observed)
        elif service.get("observedAt"):
            _measure(service, state, service.get("source", "dependency-probe"),
                     service.get("description", ""), service["observedAt"],
                     service.get("validForSeconds", 120))
        else:
            _measure(service, "unknown" if key not in {"core-api", "database", "redis", "kafka", "daraja"} else state,
                     "dependency-probe", service.get("description", ""), now)
    signals = _database_signals(session_factory)
    dependencies = {k: entries[k]["status"] for k in ("database", "redis", "kafka")}
    # Auth is readiness (actual auth schema + Redis + signing configuration), not a login simulation.
    auth = _state([signals["authentication-access"], dependencies["redis"],
                   "operational" if len(os.getenv("JWT_SECRET_KEY", "")) >= 32 else "unknown"])
    _measure(entries["authentication-access"], auth, "auth-schema-and-session-readiness",
             "Authentication schema, signing configuration and Redis readiness; no synthetic login.")
    # The actual canonical mounted gateway is checked by an external GET to a safe readiness route.
    gateway = entries["webhooks"]
    gateway_probe = next((x for x in payload["services"] if x["id"] == "webhook-readiness"), {})
    gateway_state = gateway_probe.get("status", "unknown")
    _measure(gateway, _state([gateway_state, signals["webhooks"], dependencies["redis"]]),
             "gateway-readiness", "Gateway HTTP readiness and callback schema; no payment submitted.",
             gateway_probe.get("observedAt"))
    _measure(entries["transaction-ingestion"],
             _state([gateway["status"], signals["transaction-ingestion"], dependencies["database"]]),
             "ingestion-schema-and-gateway-readiness",
             "Callback readiness and durable ingestion/outbox schema.", gateway.get("observedAt"))
    rq_state = _rq_signal()
    _measure(entries["background-processing"], rq_state, "rq-worker-and-queue-age",
             "Live RQ transaction queue registry and oldest queued work.")
    _measure(entries["transaction-processing"], _state([rq_state, dependencies["kafka"], dependencies["database"]]),
             "rq-and-event-dependency-readiness", "Transaction queue and event-dependency readiness.")
    states = [item["status"] for item in entries.values()]
    overall = _state(states)
    labels = {"operational": "All monitored services operational", "degraded": "Degraded performance",
              "outage": "Service disruption detected", "unknown": "Monitoring coverage incomplete"}
    payload.update(measurementContract="1.1.0", environment=env, generatedAt=now, lastUpdated=now,
                   verified=True, services=list(entries.values()),
                   note="Independent Status consumes sanitized readiness and worker observations; no payment or login is simulated.",
                   overall={"status": overall, "label": labels[overall],
                            "description": "Status is based on current service measurements; missing evidence is unknown."})
    return payload
