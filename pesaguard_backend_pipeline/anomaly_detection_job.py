"""Bounded tenant-scoped statistical anomaly scan and RQ integration."""

from __future__ import annotations

import hashlib
import logging
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from anomaly_detection_engine import (
    DEFAULT_isolation_max_samples,
    DEFAULT_isolation_n_estimators,
    DEFAULT_isolation_score_threshold,
    DEFAULT_rolling_window_hours,
    DEFAULT_z_score_threshold,
    detect_anomalies_isolation_forest,
    detect_anomalies_rolling_zscore,
    detect_anomalies_volume_spike,
)

logger = logging.getLogger("pesaguard.anomaly_detection_job")

MODEL_VERSION = "statistical-anomaly-v1"
_DEFAULT_BATCH_SIZE = 1000
_MAX_BATCH_SIZE = 5000
_MAX_LOOKBACK_HOURS = 24 * 30
_MAX_ESTIMATORS = 500


def _validated_config(payload: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        raise ValueError("anomaly scan payload must be an object")
    allowed = {
        "batch_size",
        "lookback_hours",
        "n_estimators",
        "max_samples",
        "z_score_threshold",
        "volume_window_hours",
        "volume_threshold_percent",
    }
    unknown = set(payload) - allowed
    if unknown:
        raise ValueError("unsupported anomaly scan settings")

    batch_size = payload.get("batch_size", _DEFAULT_BATCH_SIZE)
    lookback_hours = payload.get("lookback_hours", DEFAULT_rolling_window_hours)
    default_max_samples = (
        min(DEFAULT_isolation_max_samples, batch_size)
        if type(batch_size) is int
        else DEFAULT_isolation_max_samples
    )
    default_volume_window = (
        min(24, lookback_hours // 2)
        if type(lookback_hours) is int and lookback_hours >= 2
        else 24
    )
    config = {
        "batch_size": batch_size,
        "lookback_hours": lookback_hours,
        "n_estimators": payload.get(
            "n_estimators", DEFAULT_isolation_n_estimators
        ),
        "max_samples": payload.get("max_samples", default_max_samples),
        "z_score_threshold": payload.get(
            "z_score_threshold", DEFAULT_z_score_threshold
        ),
        "volume_window_hours": payload.get(
            "volume_window_hours", default_volume_window
        ),
        "volume_threshold_percent": payload.get("volume_threshold_percent", 50.0),
    }
    if type(config["batch_size"]) is not int or not 10 <= config["batch_size"] <= _MAX_BATCH_SIZE:
        raise ValueError(f"batch_size must be between 10 and {_MAX_BATCH_SIZE}")
    if type(config["lookback_hours"]) is not int or not 1 <= config["lookback_hours"] <= _MAX_LOOKBACK_HOURS:
        raise ValueError(f"lookback_hours must be between 1 and {_MAX_LOOKBACK_HOURS}")
    if type(config["n_estimators"]) is not int or not 1 <= config["n_estimators"] <= _MAX_ESTIMATORS:
        raise ValueError(f"n_estimators must be between 1 and {_MAX_ESTIMATORS}")
    if (
        type(config["max_samples"]) is not int
        or not 1 <= config["max_samples"] <= config["batch_size"]
    ):
        raise ValueError("max_samples must be between 1 and batch_size")
    if (
        type(config["volume_window_hours"]) is not int
        or not 1 <= config["volume_window_hours"] <= config["lookback_hours"] // 2
    ):
        raise ValueError("volume_window_hours must fit twice within lookback_hours")
    for key in ("z_score_threshold", "volume_threshold_percent"):
        try:
            value = float(config[key])
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError(f"{key} must be a finite positive number") from exc
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{key} must be a finite positive number")
        config[key] = value
    return config


def _event_identity(tenant_id: str, detector: str, subject: str) -> str:
    value = f"{tenant_id}\0{MODEL_VERSION}\0{detector}\0{subject}"
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _stage_anomaly_event(
    session: Any,
    *,
    tenant_id: str,
    aggregate_id: str,
    detector: str,
    subject: str,
    payload: Dict[str, Any],
    correlation_id: str,
) -> bool:
    from data_protection import protect_payload
    from event_bus import build_event
    from models import TransactionOutbox
    from topics import EVENT_TYPE_TOPICS

    identity = _event_identity(tenant_id, detector, subject)
    event_key = f"statistical-anomaly:{identity}"
    existing = (
        session.query(TransactionOutbox.id)
        .filter_by(tenant_id=tenant_id, event_key=event_key)
        .one_or_none()
    )
    if existing is not None:
        return False

    event = build_event(
        "fraud.anomaly_detected",
        tenant_id,
        aggregate_id,
        {
            **payload,
            "detector": detector,
            "model_version": MODEL_VERSION,
            "advisory": True,
        },
        event_id=f"evt_anomaly_{identity[:32]}",
        correlation_id=correlation_id,
        producer="pesaguard.anomaly_detection_job",
        producer_version="1",
    )
    now = datetime.now(timezone.utc)
    session.add(
        TransactionOutbox(
            id=f"outbox_anomaly_{identity[:32]}",
            tenant_id=tenant_id,
            event_key=event_key,
            topic=EVENT_TYPE_TOPICS[event.event_type],
            payload=protect_payload(event.to_dict()),
            status="pending",
            available_at=now,
            created_at=now,
        )
    )
    return True


def _scan_tenant(
    session: Any,
    tenant_id: str,
    run_id: str,
    config: Dict[str, Any],
) -> Dict[str, Any]:
    from models import Transaction

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=config["lookback_hours"])
    rows = (
        session.query(
            Transaction.id,
            Transaction.tenant_id,
            Transaction.trans_id,
            Transaction.trans_amount,
            Transaction.currency,
            Transaction.trans_time,
        )
        .filter(
            Transaction.tenant_id == tenant_id,
            Transaction.created_at >= cutoff,
            Transaction.status.in_(("VALIDATED", "RECONCILED")),
            Transaction.archived_at.is_(None),
        )
        .order_by(Transaction.created_at.desc(), Transaction.id.desc())
        .limit(config["batch_size"])
        .all()
    )
    rows.reverse()
    transactions = [
        {
            "transaction_id": row.id,
            "TransID": row.trans_id,
            "tenant_id": row.tenant_id,
            "amount": float(row.trans_amount),
            "currency": row.currency,
            "transaction_time": row.trans_time,
        }
        for row in rows
    ]
    if not transactions:
        return {
            "tenant_id": tenant_id,
            "run_id": run_id,
            "analyzed_transactions": 0,
            "outbox_rows_created": 0,
            "duplicate_events": 0,
        }

    created = 0
    candidate_events = 0
    scores = detect_anomalies_isolation_forest(
        transactions,
        tenant_id=tenant_id,
        n_estimators=config["n_estimators"],
        max_samples=config["max_samples"],
        random_state=42,
    )
    for transaction, score in zip(transactions, scores["anomaly_scores"]):
        if score < scores["score_threshold"]:
            continue
        candidate_events += 1
        created += _stage_anomaly_event(
            session,
            tenant_id=tenant_id,
            aggregate_id=transaction["transaction_id"],
            detector="isolation_forest",
            subject=transaction["transaction_id"],
            payload={
                "transaction_id": transaction["transaction_id"],
                "score": round(score, 6),
                "threshold": scores["score_threshold"],
            },
            correlation_id=run_id,
        )

    rolling = detect_anomalies_rolling_zscore(
        transactions,
        window_hours=config["lookback_hours"],
        z_score_threshold=config["z_score_threshold"],
        amount_key="amount",
        tenant_id=tenant_id,
    )
    for transaction, score in zip(transactions, rolling["z_scores"]):
        if abs(score) <= config["z_score_threshold"]:
            continue
        candidate_events += 1
        created += _stage_anomaly_event(
            session,
            tenant_id=tenant_id,
            aggregate_id=transaction["transaction_id"],
            detector="rolling_zscore",
            subject=transaction["transaction_id"],
            payload={
                "transaction_id": transaction["transaction_id"],
                "score": round(score, 6),
                "threshold": config["z_score_threshold"],
            },
            correlation_id=run_id,
        )

    volume = detect_anomalies_volume_spike(
        {tenant_id: transactions},
        [tenant_id],
        window_hours=config["volume_window_hours"],
        threshold_percent=config["volume_threshold_percent"],
    )["volume_anomalies"][tenant_id]
    if volume["is_anomaly"]:
        candidate_events += 1
        created += _stage_anomaly_event(
            session,
            tenant_id=tenant_id,
            aggregate_id=tenant_id,
            detector="volume_change",
            subject=run_id,
            payload={
                "current_volume": volume["current_volume"],
                "baseline_volume": volume["baseline_volume"],
                "change_percent": volume["change_percent"],
                "threshold_percent": config["volume_threshold_percent"],
            },
            correlation_id=run_id,
        )

    session.commit()
    return {
        "tenant_id": tenant_id,
        "run_id": run_id,
        "analyzed_transactions": len(transactions),
        "outbox_rows_created": created,
        "duplicate_events": candidate_events - created,
    }


def run_tenant_anomaly_detection(
    tenant_id: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    run_id: str = "manual",
    session_factory: Any = None,
) -> Dict[str, Any]:
    """Read a bounded tenant history and durably stage advisory anomaly events."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    config = _validated_config(payload)

    owned_engine = None
    if session_factory is None:
        from database_service import create_database_engine
        from environment import required_env
        from sqlalchemy.orm import sessionmaker

        owned_engine = create_database_engine(required_env("DATABASE_URL"))
        session_factory = sessionmaker(bind=owned_engine, expire_on_commit=False)

    try:
        from tenant_context import tenant_scope

        with tenant_scope(tenant_id):
            with session_factory() as session:
                try:
                    result = _scan_tenant(session, tenant_id, run_id, config)
                except Exception:
                    session.rollback()
                    logger.exception(
                        "anomaly_detection.scan_failed tenant_id=%s run_id=%s",
                        tenant_id,
                        run_id,
                    )
                    raise
        if result["outbox_rows_created"]:
            from background_tasks import enqueue_transaction_outbox_drain

            drain = enqueue_transaction_outbox_drain()
            result["outbox_drain_status"] = drain.get("status")
            if drain.get("status") not in {"queued", "deferred"}:
                logger.error(
                    "anomaly_detection.outbox_drain_not_scheduled tenant_id=%s status=%s",
                    tenant_id,
                    drain.get("status"),
                )
        else:
            result["outbox_drain_status"] = "not_needed"
        logger.info(
            "anomaly_detection.scan_completed tenant_id=%s run_id=%s analyzed=%s staged=%s",
            tenant_id,
            run_id,
            result["analyzed_transactions"],
            result["outbox_rows_created"],
        )
        return result
    finally:
        if owned_engine is not None:
            owned_engine.dispose()


def enqueue_tenant_anomaly_detection(
    tenant_id: str,
    run_id: str,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    """Enqueue one stable, retryable RQ job for a trusted scheduler run."""
    if not isinstance(tenant_id, str) or not tenant_id.strip():
        raise ValueError("tenant_id is required")
    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id is required")
    config = _validated_config(payload)
    identity = hashlib.sha256(
        f"{tenant_id}\0{run_id}".encode("utf-8")
    ).hexdigest()
    job_id = f"anomaly-{identity[:40]}"

    try:
        import redis
        import rq

        from background_tasks import REDIS_URL, RQ_QUEUE_NAME, handle_job_failure

        connection = redis.from_url(
            REDIS_URL,
            socket_connect_timeout=5,
            socket_timeout=5,
        )
        queue = rq.Queue(name=RQ_QUEUE_NAME, connection=connection)
        existing = queue.fetch_job(job_id)
        if existing is not None:
            status = existing.get_status(refresh=True)
            status = str(getattr(status, "value", status)).lower()
            if status in {"queued", "started", "deferred", "scheduled", "busy"}:
                return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
            if status == "finished":
                return {"status": "completed", "job_id": job_id, "queue": RQ_QUEUE_NAME}
            existing.delete()
        retry = rq.Retry(max=3, interval=[10, 30, 60])
        queue.enqueue(
            "anomaly_detection_job.run_tenant_anomaly_detection",
            tenant_id,
            config,
            run_id=run_id,
            job_id=job_id,
            job_timeout=300,
            retry=retry,
            on_failure=handle_job_failure,
        )
        return {"status": "queued", "job_id": job_id, "queue": RQ_QUEUE_NAME}
    except Exception as exc:
        logger.exception(
            "anomaly_detection.enqueue_failed tenant_id=%s run_id=%s",
            tenant_id,
            run_id,
        )
        raise RuntimeError("unable to enqueue tenant anomaly detection") from exc
