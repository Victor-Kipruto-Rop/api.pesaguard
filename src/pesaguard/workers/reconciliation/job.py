"""
Reconciliation Job (Production Kafka Consumer Service)

Processes canonical transaction events from `pesaguard.transactions.raw`, executes multi-tenant
reconciliation checks against connector internal records, atomically records idempotency marks
and audit entries in Postgres, and commits consumer offsets safely.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import signal
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Dict, Optional, Set

from pesaguard_backend_pipeline.environment import (
    required_env,
    runtime_environment,
    validate_payload_encryption_environment,
)

try:
    from kafka import KafkaConsumer, KafkaProducer
    HAS_KAFKA = True
except ImportError:
    KafkaConsumer = None  # type: ignore[assignment]
    KafkaProducer = None  # type: ignore[assignment]
    HAS_KAFKA = False

from anomaly_rules import check_for_anomalies
from pesaguard.workers.notifications.event_queue import enqueue_notification_event
from base_connector import (
    ConnectorConfigurationError,
    ConnectorError,
    ConnectorRegistry,
    ConnectorResponseError,
)
from communications.events import discrepancy_notification_event
from pesaguard_backend_pipeline.event_store import EventStore, ProcessResult, provider_account_id
from fraud_risk_engine import assess_transaction, persist_assessment
from lifecycle import transition_reconciliation
from pesaguard_backend_pipeline.logging_utils import bind_observability_context, configure_logging
from metrics import instrument_engine_query_timing
from pesaguard_backend_pipeline.models import (
    Base,  # noqa: F401 - registers application metadata
    Discrepancy,
    DiscrepancyEvent,
    Organization,
    OrganizationMembership,
    ProcessedTransaction,
    ReconciliationMatch,
    ReconciliationOutbox,
    Transaction,
    UserAccount,
    reconciliation_match_source,
)
from pesaguard.modules.risk.models import RiskRuleExecution
from reconciliation_engine import (
    ReconciliationEngine,
    _parse_event_time,
    evaluate_smart_reconciliation_shadow,
)
from tenant_settings import TenantSettingsStore
from pesaguard_backend_pipeline.workflow_models import TenantWorkflowRecord

from pesaguard.infrastructure.database import (
    create_database_engine,
    create_session_factory,
)
from pesaguard_backend_pipeline.action_audit import (
    ActionAuditRecord,
    persist_audit_event,
)

try:
    from .reversal_lifecycle_integration import (
        assess_persisted_reversal,
        is_reversal_event,
    )
except ImportError:  # pragma: no cover - top-level service execution
    from reversal_lifecycle_integration import (
        assess_persisted_reversal,
        is_reversal_event,
    )

configure_logging()
logger = logging.getLogger("pesaguard.reconciliation")
validate_payload_encryption_environment(
    required=runtime_environment() in {"production", "staging"}
)

# Kafka & Service Settings
KAFKA_BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC_RAW = os.getenv("KAFKA_TOPIC_TRANSACTIONS", "pesaguard.transactions.raw")
TOPIC_MATCHED = os.getenv("KAFKA_TOPIC_MATCHED", "pesaguard.reconciliation.completed")
TOPIC_DISCREPANCIES = os.getenv("KAFKA_TOPIC_DISCREPANCIES", "pesaguard.reconciliation.exceptions")
DEFAULT_TENANT_ID = os.getenv("TENANT_ID", "default")
WINDOW_MINUTES = int(os.getenv("RECONCILIATION_WINDOW_MINUTES", "15"))
BATCH_SIZE = max(1, int(os.getenv("PESAGUARD_RECONCILIATION_BATCH_SIZE", "100")))
MAX_TENANT_IN_FLIGHT = max(1, int(os.getenv("PESAGUARD_MAX_TENANT_IN_FLIGHT", "4")))

DB_URL = required_env("DATABASE_URL")

# Database Engine & Event Store Setup
engine = create_database_engine(
    DB_URL,
    pool_size=5,
    max_overflow=10,
    connect_timeout=None,
    sqlite_pool_mode="sqlalchemy_default",
)

instrument_engine_query_timing(engine)
engine_for_audit = engine
AuditSession = create_session_factory(engine)
event_store = EventStore(database_url=DB_URL)
settings_store = TenantSettingsStore()
reconciliation_engine = ReconciliationEngine(window_seconds=WINDOW_MINUTES * 60)

_RUNNING = True


class TenantConcurrencyLimiter:
    """Bound reconciliation work per tenant to protect shared resources."""

    def __init__(self, limit: int):
        self.limit = limit
        self._lock = threading.Lock()
        self._semaphores: Dict[str, threading.BoundedSemaphore] = {}

    @contextmanager
    def acquire(self, tenant_id: str):
        with self._lock:
            semaphore = self._semaphores.setdefault(tenant_id, threading.BoundedSemaphore(self.limit))
        semaphore.acquire()
        try:
            yield
        finally:
            semaphore.release()


tenant_limiter = TenantConcurrencyLimiter(MAX_TENANT_IN_FLIGHT)


def _signal_handler(signum, frame):
    """Graceful shutdown signal listener for containerized deployments."""
    global _RUNNING
    logger.info("Received termination signal (%s). Initiating graceful shutdown...", signum)
    _RUNNING = False


signal.signal(signal.SIGINT, _signal_handler)
signal.signal(signal.SIGTERM, _signal_handler)


def dispatch_discrepancy_alert(evaluation: Dict[str, Any], tenant_id: Optional[str] = None) -> Dict[str, Any]:
    """Queue multi-channel alerts without calling communication providers in reconciliation."""
    if evaluation.get("status") not in {"needs_review", "missing_payment"} and not evaluation.get("anomalies"):
        return {"status": "skipped", "trans_id": evaluation.get("trans_id")}

    tid = tenant_id or evaluation.get("tenant_id") or DEFAULT_TENANT_ID
    return enqueue_notification_event(discrepancy_notification_event(evaluation, str(tid)))


def _persist_transaction_quality_findings(
    session, evaluation: Dict[str, Any], tenant_id: str, trans_id: str,
    provider_id: str, source_transaction: Optional[Transaction],
) -> int:
    """Persist deterministic, tenant-scoped quality review findings in the reconciliation transaction.

    Only finding codes and bounded classification metadata are stored here; raw callback
    payloads, phone numbers, and arbitrary validator messages are deliberately excluded.
    A deterministic ID makes retries idempotent for a source transaction and finding code.
    """
    evidence = evaluation.get("evidence") if isinstance(evaluation.get("evidence"), dict) else {}
    findings = evidence.get("transaction_quality_findings") or evaluation.get("transaction_quality_findings") or []
    if not isinstance(findings, list):
        return 0

    created = 0
    seen_ids = set()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        code_value = finding.get("code") or finding.get("finding_code") or finding.get("reason_code")
        code = str(code_value or "").strip()[:100]
        if not code:
            continue
        legacy_digest = hashlib.sha256(f"{tenant_id}:{provider_id}:{trans_id}:{code}".encode("utf-8")).hexdigest()[:32]
        digest = (
            hashlib.sha256(f"{tenant_id}:{source_transaction.id}:{code}".encode("utf-8")).hexdigest()[:32]
            if source_transaction is not None else legacy_digest
        )
        finding_id = f"dq_{digest}"
        if finding_id in seen_ids or session.get(TenantWorkflowRecord, finding_id) is not None:
            continue
        organization_id = source_transaction.organization_id if source_transaction is not None else None
        if source_transaction is not None:
            legacy = session.get(TenantWorkflowRecord, f"dq_{legacy_digest}")
            if legacy is not None and legacy.organization_id == organization_id:
                alternative = session.query(Transaction.id).filter_by(
                    tenant_id=tenant_id, organization_id=organization_id,
                    provider_account_id=provider_id, trans_id=trans_id,
                ).filter(Transaction.id != source_transaction.id).first()
                if alternative is None:
                    continue
        seen_ids.add(finding_id)
        severity_value = str(finding.get("severity") or "warning").strip().lower()
        severity = severity_value if severity_value in {"low", "medium", "high", "critical"} else "warning"
        review_required = severity in {"high", "critical"}
        session.add(TenantWorkflowRecord(
            id=finding_id,
            tenant_id=tenant_id,
            organization_id=organization_id,
            domain="data_quality_finding",
            status="open",
            title=("Transaction quality: " + code.replace("_", " ").replace("-", " "))[:200],
            description="Persisted automatically by the reconciliation quality gate; review the finding before taking corrective action.",
            payload={
                "source": "reconciliation_engine",
                "finding_origin": "system_generated",
                "review_required": review_required,
                "review_status": "pending" if review_required else "not_required",
                "automated_risk_is_proven_fraud": False,
                "finding_code": code,
                "transaction_id": str(trans_id)[:255],
                "transaction_record_id": source_transaction.id if source_transaction is not None else None,
                "provider_account_id": str(provider_id)[:128],
                "severity": severity,
                "engine_version": str(evidence.get("engine_version") or "unknown")[:64],
            },
            created_by="reconciliation_job",
            updated_by="reconciliation_job",
        ))
        created += 1
    return created


def _persist_atomically(
    event: Dict[str, Any], evaluation: Dict[str, Any], trans_id: str, tenant_id: str,
    reconciliation_run_id: Optional[str] = None,
    transaction_record_id: Optional[str] = None,
) -> ProcessResult:
    """
    Atomically commit the idempotency ledger entry and audit log record
    within a SINGLE database transaction.
    """
    session = AuditSession()
    try:
        provider_id = provider_account_id(event)
        source_query = session.query(Transaction).filter_by(
            tenant_id=tenant_id, provider_account_id=provider_id, trans_id=trans_id,
        )
        if transaction_record_id:
            source_query = source_query.filter_by(id=transaction_record_id)
        elif event.get("organization_id"):
            source_query = source_query.filter_by(organization_id=event["organization_id"])
        source_transaction = source_query.with_for_update().one_or_none()
        if reconciliation_run_id and source_transaction is None:
            raise RuntimeError("Reconciliation run transaction source is missing")
        source_id = source_transaction.id if source_transaction is not None else None
        event_scope = (
            f"{tenant_id}:{reconciliation_run_id}:{source_id}"
            if reconciliation_run_id else f"{tenant_id}:stream:{provider_id}:{trans_id}"
        )
        event_key = hashlib.sha256(event_scope.encode("utf-8")).hexdigest()
        if reconciliation_run_id:
            prior_result = session.query(ReconciliationMatch.id).join(
                Transaction, reconciliation_match_source(),
            ).filter(
                ReconciliationMatch.reconciliation_run_id == reconciliation_run_id,
                Transaction.id == source_id,
            ).with_for_update(of=ReconciliationMatch).one_or_none()
            if prior_result is not None:
                session.rollback()
                return ProcessResult.DUPLICATE
        processed = session.query(ProcessedTransaction).filter(
            ProcessedTransaction.daraja_trans_id == trans_id,
            ProcessedTransaction.tenant_id == tenant_id,
            ProcessedTransaction.provider_account_id == provider_id,
        ).with_for_update().first()
        if processed is None:
            processed = ProcessedTransaction(
                id=f"pt_{hashlib.sha256(event_key.encode()).hexdigest()[:12]}",
                daraja_trans_id=trans_id,
                tenant_id=tenant_id,
                provider_account_id=provider_id,
                status="received",
                received_at=datetime.now(timezone.utc),
            )
            session.add(processed)
        elif processed.reconciliation_status == "completed" and not reconciliation_run_id:
            session.rollback()
            return ProcessResult.DUPLICATE

        if not reconciliation_run_id:
            transition_reconciliation(processed.reconciliation_status or "pending", "processing")
            processed.reconciliation_status = "processing"
            processed.reconciliation_attempts = (processed.reconciliation_attempts or 0) + 1
            processed.reconciliation_started_at = datetime.now(timezone.utc)
            processed.reconciliation_error = None
        result_payload = json.loads(json.dumps(evaluation, ensure_ascii=False, default=str))
        result_payload["organization_id"] = source_transaction.organization_id if source_transaction is not None else None
        _persist_transaction_quality_findings(
            session, evaluation, tenant_id, trans_id, provider_id, source_transaction,
        )

        risk_organization = source_transaction.organization_id if source_transaction is not None else None
        recent_transactions = session.query(Transaction).filter(
            Transaction.tenant_id == tenant_id,
            Transaction.organization_id == risk_organization,
            Transaction.provider_account_id == provider_id,
            Transaction.trans_id != trans_id,
        ).order_by(Transaction.created_at.desc()).limit(100).all()
        risk_history = [
            {
                "TransID": item.trans_id,
                "TransAmount": item.trans_amount,
                "MSISDN": item.msisdn,
                "BusinessShortCode": item.business_short_code,
                "TransTime": item.trans_time,
                "Currency": item.currency,
            }
            for item in recent_transactions
        ]
        active_risk_rules = session.query(TenantWorkflowRecord).filter(
            TenantWorkflowRecord.tenant_id == tenant_id,
            TenantWorkflowRecord.organization_id == risk_organization,
            TenantWorkflowRecord.domain == "risk_rule",
            TenantWorkflowRecord.status == "open",
        ).all()
        rule_configs = [{
            **dict(record.payload or {}),
            "_rule_id": record.id,
            "_rule_version": record.version,
            "_rule_title": record.title,
        } for record in active_risk_rules if isinstance(record.payload, dict)]
        rule_started = time.perf_counter()
        # Passing an empty list is intentional: no active organization rules means
        # no configured detector should run for this tenant's live transactions.
        risk_decision = assess_transaction(event, risk_history, rule_configs=rule_configs)
        rule_duration_ms = max(0, int((time.perf_counter() - rule_started) * 1000))
        execution_time = datetime.now(timezone.utc)
        execution_run_id = "rre_live_" + hashlib.sha256(
            f"{tenant_id}:{risk_organization}:{source_id or trans_id}".encode("utf-8")
        ).hexdigest()[:40]
        config_by_id = {str(config.get("_rule_id")): config for config in rule_configs}
        for evaluated_rule in risk_decision.rule_evaluations:
            rule_config = config_by_id.get(str(evaluated_rule.rule_id), {})
            execution_identity = hashlib.sha256(
                f"{tenant_id}:{risk_organization}:{evaluated_rule.rule_id}:{evaluated_rule.rule_version}:{source_transaction.id if source_transaction else trans_id}".encode("utf-8")
            ).hexdigest()
            execution_id = f"rrex_{execution_identity}"
            if session.get(RiskRuleExecution, execution_id) is not None:
                continue
            session.add(RiskRuleExecution(
                id=execution_id,
                run_id=execution_run_id,
                tenant_id=tenant_id,
                organization_id=risk_organization or "",
                rule_id=str(evaluated_rule.rule_id or ""),
                rule_version=int(evaluated_rule.rule_version or 1),
                rule_code=evaluated_rule.code,
                priority=int(evaluated_rule.priority),
                severity=str(rule_config.get("severity", "LOW")),
                transaction_id=str(source_transaction.id if source_transaction else trans_id),
                execution_type="live",
                simulation_run_id=None,
                result="matched" if evaluated_rule.triggered else "not_matched",
                duration_ms=rule_duration_ms,
                evaluated_at=execution_time,
            ))
            if not evaluated_rule.triggered or rule_config.get("notifications_enabled") is not True or source_transaction is None:
                continue
            try:
                from pesaguard_backend_pipeline.communications.email_catalog import (
                    app_url,
                    queue_catalog_email_for_account,
                )
                organization = session.query(Organization).filter_by(
                    id=source_transaction.organization_id,
                    tenant_id=tenant_id,
                ).first()
                memberships = session.query(OrganizationMembership, UserAccount).join(
                    UserAccount,
                    (UserAccount.id == OrganizationMembership.user_id)
                    & (UserAccount.tenant_id == OrganizationMembership.tenant_id),
                ).filter(
                    OrganizationMembership.tenant_id == tenant_id,
                    OrganizationMembership.organization_id == source_transaction.organization_id,
                    OrganizationMembership.active.is_(True),
                    OrganizationMembership.role.in_(("owner", "analyst")),
                    UserAccount.status == "active",
                ).all()
                for _membership, recipient in memberships:
                    attributes = recipient.attributes if isinstance(recipient.attributes, dict) else {}
                    if attributes.get("email_verified") is not True or not recipient.email:
                        continue
                    event_identity = f"{execution_identity}:{recipient.id}"
                    if str(rule_config.get("severity", "")).upper() in {"HIGH", "CRITICAL"}:
                        from pesaguard_backend_pipeline.communications.whatsapp_alerts import queue_alert
                        from pesaguard_backend_pipeline.communications.email_catalog import (
                            queue_security_in_app_notification,
                        )

                        queued_whatsapp = queue_alert(
                            session, tenant_id=tenant_id, organization_id=source_transaction.organization_id,
                            user_id=recipient.id, event_id=execution_run_id, kind="high_risk",
                        )
                        if queued_whatsapp is not None:
                            queue_security_in_app_notification(
                                session, key="high_priority_risk_alert", tenant_id=tenant_id,
                                user_id=recipient.id, organization_id=source_transaction.organization_id,
                                event_id=event_identity,
                            )
                            continue
                    queue_catalog_email_for_account(
                        session,
                        key="high_priority_risk_alert",
                        tenant_id=tenant_id,
                        account=recipient,
                        event_id=event_identity,
                        action_url=app_url("/app/risk/alerts"),
                        event_timestamp=execution_time,
                        idempotency_key=f"risk-rule:{event_identity}",
                        organization_id=source_transaction.organization_id,
                        template_variables={
                            "organization_name": organization.name if organization else "your organization",
                            "reference_id": execution_identity[:16],
                            "event_timestamp": execution_time,
                            "event_timezone": "UTC",
                        },
                    )
            except Exception as exc:
                # Notification queueing is part of this transaction. Raising aborts
                # the financial event so the worker can retry without losing alerts.
                logger.error("Risk-rule notification queue failed (error_type=%s).", type(exc).__name__)
                raise
        persist_assessment(session, tenant_id, source_id or trans_id, risk_decision)
        result_payload["fraud_risk"] = risk_decision.as_dict()

        phase3_status = evaluation.get("phase3_status")
        is_discrepancy = (
            phase3_status not in {None, "MATCHED", "DUPLICATE"}
            if phase3_status
            else evaluation.get("status") in {"needs_review", "missing_payment"} or bool(evaluation.get("anomalies"))
        )
        if risk_decision.risk_level in {"HIGH", "CRITICAL"}:
            is_discrepancy = True
            result_payload["anomalies"] = list(result_payload.get("anomalies") or []) + list(risk_decision.reason_codes)
            result_payload["severity"] = (
                "critical"
                if risk_decision.risk_level == "CRITICAL" or result_payload.get("severity") == "critical"
                else "warning"
            )
        created_discrepancy = False
        if is_discrepancy:
            if source_transaction is None:
                raise RuntimeError(
                    "A reconciliation discrepancy cannot be saved without its source transaction."
                )
            discrepancy_id = f"{tenant_id}:{source_id}:reconciliation"
            discrepancy = session.query(Discrepancy).filter(
                Discrepancy.tenant_id == tenant_id,
                Discrepancy.source_transaction_id == source_id,
                Discrepancy.id.in_((discrepancy_id, f"{tenant_id}:{trans_id}:reconciliation")),
            ).first()
            if discrepancy is None:
                discrepancy_status = evaluation.get("status")
                if discrepancy_status not in {"needs_review", "reviewed", "resolved", "escalated"}:
                    discrepancy_status = "needs_review"
                discrepancy = Discrepancy(
                    id=discrepancy_id,
                    trans_id=trans_id,
                    tenant_id=tenant_id,
                    source_type="transaction",
                    source_transaction_id=source_transaction.id,
                    anomaly_type=(
                        "fraud_risk"
                        if risk_decision.risk_level in {"HIGH", "CRITICAL"}
                        and phase3_status in {"MATCHED", "DUPLICATE"}
                        else evaluation.get("status", "reconciliation_anomaly")
                    ),
                    status=discrepancy_status,
                    severity=result_payload.get("severity", "warning"),
                    details=json.dumps(result_payload, ensure_ascii=False),
                    detected_at=datetime.now(timezone.utc),
                )
                session.add(discrepancy)
                created_discrepancy = True

        shadow = evaluation.get("smart_analysis") or {}
        shadow_ranking = shadow.get("candidate_ranking") or {}
        shadow_risk = shadow.get("risk") or {}
        audit_details = {
            "trans_id": trans_id,
            "status": evaluation.get("status"),
            "match": evaluation.get("match"),
            "anomalies": evaluation.get("anomalies", []),
            **({
                "smart_analysis": {
                    "mode": shadow.get("mode"),
                    "algorithm_version": shadow.get("algorithm_version"),
                    "available": shadow.get("available", True),
                    "candidate_decision": shadow_ranking.get("decision"),
                    "ambiguous": shadow_ranking.get("ambiguous"),
                    "risk_level": shadow_risk.get("level"),
                    "risk_score": shadow_risk.get("score"),
                    "legacy_decision_unchanged": shadow.get("legacy_decision_unchanged") is True,
                }
            } if shadow else {}),
        }
        trace_context = {}
        try:
            from pesaguard_backend_pipeline.logging_utils import get_observability_context
            trace_context = get_observability_context()
        except Exception:
            logger.debug("Could not read trace identifiers for reconciliation audit", exc_info=True)
        if created_discrepancy:
            if (
                str(evaluation.get("severity", "")).lower() == "critical"
                and risk_decision.risk_level not in {"HIGH", "CRITICAL"}
                and not evaluation.get("reconciliation_run_id")
                and not reconciliation_run_id
            ):
                from pesaguard_backend_pipeline.communications.whatsapp_alerts import queue_reconciliation_alerts

                queue_reconciliation_alerts(
                    session, tenant_id=tenant_id, organization_id=source_transaction.organization_id,
                    event_id=discrepancy.id, kind="urgent_reconciliation",
                )
            evidence = evaluation.get("evidence") or {}
            quality_findings = evidence.get("transaction_quality_findings") or []
            reason_candidates = (
                evidence.get("matching_rules")
                or [finding.get("code") for finding in quality_findings if isinstance(finding, dict) and finding.get("code")]
                or evaluation.get("anomalies")
                or [evaluation.get("status", "reconciliation_exception")]
            )
            reason = str(reason_candidates[0])[:128]
            session.add(DiscrepancyEvent(
                id=f"disc_evt_{event_key[:32]}",
                tenant_id=tenant_id,
                discrepancy_id=discrepancy.id,
                event_key=f"reconciliation:{event_key}:created",
                from_state=None,
                to_state=discrepancy.status,
                actor="reconciliation_job",
                reason=reason,
                correlation_id=trace_context.get("correlation_id") or None,
                details={
                    "source": "reconciliation",
                    "phase3_status": phase3_status,
                    "evidence_keys": sorted(str(key) for key in evidence),
                },
                created_at=datetime.now(timezone.utc),
            ))
        persist_audit_event(session, ActionAuditRecord(
            tenant_id=tenant_id,
            actor="reconciliation_job",
            action="discrepancy_flagged" if is_discrepancy else "matched",
            category="operations",
            outcome="success",
            severity=result_payload.get("severity", "info"),
            resource_type="transaction",
            resource_id=source_id or trans_id,
            idempotency_key=f"reconciliation:{event_key}",
            details=audit_details,
            trace_id=trace_context.get("trace_id") or None,
            correlation_id=trace_context.get("correlation_id") or None,
            request_id=trace_context.get("request_id") or None,
        ))
        evidence = evaluation.get("evidence") or {}
        match_timestamp = evidence.get("match_timestamp")
        if match_timestamp:
            session.add(ReconciliationMatch(
                id=f"recon_match_{event_key[:24]}",
                tenant_id=tenant_id,
                reconciliation_run_id=reconciliation_run_id,
                transaction_id=trans_id,
                transaction_record_id=source_id,
                matched_record=evidence.get("matched_record"),
                matching_rules=evidence.get("matching_rules", []),
                match_score=evidence.get("match_score", 0),
                match_timestamp=datetime.fromisoformat(match_timestamp),
                engine_version=evidence.get("engine_version", "unknown"),
                status=phase3_status or "EXCEPTION",
                processing_latency_ms=evaluation.get("processing_latency_ms", 0),
                created_at=datetime.now(timezone.utc),
            ))
        result_topic = TOPIC_DISCREPANCIES if is_discrepancy else TOPIC_MATCHED
        session.add(ReconciliationOutbox(
            id=f"recon_outbox_{event_key[:12]}",
            tenant_id=tenant_id,
            event_key=event_key,
            topic=result_topic,
            payload=result_payload,
            status="pending",
            created_at=datetime.now(timezone.utc),
            available_at=datetime.now(timezone.utc),
        ))
        if not reconciliation_run_id:
            transition_reconciliation(processed.reconciliation_status, "completed")
            processed.reconciliation_status = "completed"
            processed.reconciliation_completed_at = datetime.now(timezone.utc)
        session.commit()
        return ProcessResult.STORED

    except Exception as exc:
        logger.error(
            "Atomic reconciliation persist failed (trans_id=%s, error_type=%s).",
            trans_id,
            type(exc).__name__,
        )
        session.rollback()
        return ProcessResult.ERROR
    finally:
        session.close()


def _publish_downstream(
    evaluation: Dict[str, Any], trans_id: str, producer: Any, tenant_id: str,
    reconciliation_run_id: Optional[str] = None,
) -> None:
    """Best-effort publish of reconciliation results to downstream Kafka topics."""
    provider_id = provider_account_id(evaluation.get("event", {}))
    event_scope = f"{tenant_id}:{reconciliation_run_id or 'stream'}:{provider_id}:{trans_id}"
    event_key = hashlib.sha256(event_scope.encode("utf-8")).hexdigest()
    session = None
    outbox = None

    try:
        session = AuditSession()
        outbox = session.query(ReconciliationOutbox).filter_by(tenant_id=tenant_id, event_key=event_key).first()
        if outbox is None or outbox.status == "published":
            session.close()
            return
        topic = outbox.topic
        is_discrepancy = topic == TOPIC_DISCREPANCIES
        outbox.status = "processing"
        outbox.attempts = (outbox.attempts or 0) + 1
        session.commit()
        key_bytes = str(trans_id).encode("utf-8")
        val_bytes = json.dumps(outbox.payload, ensure_ascii=False).encode("utf-8")

        try:
            future = producer.send(topic, key=key_bytes, value=val_bytes)
        except TypeError:
            future = producer.send(topic, val_bytes)

        if hasattr(producer, "flush"):
            producer.flush(timeout=5)
        if hasattr(future, "get"):
            future.get(timeout=5)

        if is_discrepancy:
            logger.warning("Discrepancy event published for trans_id=%s to topic=%s", trans_id, topic)
            dispatch_discrepancy_alert({**evaluation, **outbox.payload}, tenant_id=tenant_id)
        else:
            logger.info("Transaction %s cleanly reconciled and published to %s", trans_id, topic)
        outbox.status = "published"
        outbox.published_at = datetime.now(timezone.utc)
        outbox.locked_until = None
        session.commit()
        session.close()

    except Exception as exc:
        try:
            if outbox is None or session is None:
                raise RuntimeError("reconciliation outbox state was not initialized")
            outbox.status = "failed"
            outbox.last_error = "RECONCILIATION_OUTBOX_PUBLISH_FAILED"
            outbox.available_at = datetime.now(timezone.utc)
            outbox.locked_until = None
            session.commit()
            session.close()
        except Exception as persistence_error:
            logger.error(
                "Failed recording reconciliation outbox failure "
                "(trans_id=%s, error_type=%s).",
                trans_id,
                type(persistence_error).__name__,
            )
        logger.error(
            "Reconciliation outbox publish failed (trans_id=%s, topic=%s, error_type=%s).",
            trans_id,
            outbox.topic if outbox is not None else "unknown",
            type(exc).__name__,
        )


def publish_reconciliation_outbox_batch(producer: Any, limit: int = 100) -> Dict[str, int]:
    """Publish leased reconciliation outbox rows and persist retryable outcomes."""
    published = 0
    failed = 0
    for row in event_store.claim_reconciliation_outbox_batch(limit=limit):
        try:
            try:
                future = producer.send(row["topic"], key=row["event_key"].encode("utf-8"),
                                       value=json.dumps(row["payload"], ensure_ascii=False).encode("utf-8"))
            except TypeError:
                future = producer.send(row["topic"], json.dumps(row["payload"], ensure_ascii=False).encode("utf-8"))
            if hasattr(producer, "flush"):
                producer.flush(timeout=5)
            if hasattr(future, "get"):
                future.get(timeout=5)
            event_store.mark_reconciliation_outbox_published(row["id"])
            published += 1
        except Exception as exc:
            event_store.mark_reconciliation_outbox_failed(
                row["id"],
                "RECONCILIATION_OUTBOX_PUBLISH_FAILED",
            )
            failed += 1
            logger.error(
                "Reconciliation outbox publish failed (outbox_id=%s, error_type=%s).",
                row["id"],
                type(exc).__name__,
            )
    return {"published": published, "failed": failed}


def _load_active_matching_policy(tenant_id: str, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Load the single applicable, enabled tenant matching rule; ambiguity fails closed."""
    session = AuditSession()
    try:
        event_currency = str(event.get("currency") or event.get("Currency") or "").strip().upper()
        event_account = str(
            event.get("provider_account_id") or event.get("account_id")
            or event.get("BusinessShortCode") or event.get("business_short_code") or ""
        ).strip()
        records = session.query(TenantWorkflowRecord).filter_by(
            tenant_id=tenant_id, domain="matching_rule", status="open"
        ).order_by(TenantWorkflowRecord.updated_at.desc(), TenantWorkflowRecord.id.asc()).limit(100).all()
        applicable = []
        for record in records:
            payload = record.payload if isinstance(record.payload, dict) else {}
            currency = str(payload.get("currency") or "").strip().upper()
            account = str(payload.get("provider_account_id") or "").strip()
            if currency and currency != event_currency:
                continue
            if account and account != event_account:
                continue
            try:
                tolerance_percent = Decimal(str(payload.get("amount_tolerance", "0.5")))
                window_minutes = int(payload.get("time_window_minutes", WINDOW_MINUTES))
            except (InvalidOperation, TypeError, ValueError):
                return {"error": "invalid_active_matching_rule", "rule_id": record.id}
            if (
                not tolerance_percent.is_finite()
                or tolerance_percent < Decimal("0")
                or tolerance_percent > Decimal("5")
                or window_minutes < 0
                or window_minutes > 1440
            ):
                return {"error": "invalid_active_matching_rule", "rule_id": record.id}
            applicable.append({
                "rule_id": record.id,
                "version": int(record.version),
                "title": record.title,
                "amount_tolerance_percent": tolerance_percent,
                "time_window_minutes": window_minutes,
                "currency": currency or None,
                "provider_account_id": account or None,
            })
        if len(applicable) > 1:
            return {"error": "ambiguous_active_matching_rules", "rule_ids": [item["rule_id"] for item in applicable]}
        return applicable[0] if applicable else None
    except Exception as exc:
        logger.error(
            "Tenant matching-rule configuration unavailable (error_type=%s).",
            type(exc).__name__,
        )
        return {"error": "matching_rule_store_unavailable"}
    finally:
        session.close()


def _process_message(event: Dict[str, Any], consumer: Any, producer: Any, connector_registry: Any) -> bool:
    if event.get("event_type") == "transaction.received" and isinstance(event.get("payload"), dict):
        envelope = event
        event = dict(envelope["payload"])
        event["tenant_id"] = envelope.get("tenant_id")
        event["TransID"] = envelope.get("aggregate_id") or event.get("TransID")
        metadata = envelope.get("metadata")
        if isinstance(metadata, dict) and metadata.get("organization_id"):
            event["organization_id"] = metadata["organization_id"]
        bind_observability_context(
            correlation_id=envelope.get("correlation_id"),
            event_id=envelope.get("event_id"),
        )
    tenant_id = str(event.get("tenant_id") or event.get("TenantID") or DEFAULT_TENANT_ID)
    with tenant_limiter.acquire(tenant_id):
        return _process_message_unbounded(event, consumer, producer, connector_registry)


def _process_message_unbounded(
    event: Dict[str, Any],
    consumer: Any,
    producer: Any,
    connector_registry: Any,
    reconciliation_run_id: Optional[str] = None,
    reconciliation_run_options: Optional[Dict[str, Any]] = None,
    transaction_record_id: Optional[str] = None,
) -> bool:
    """Process a single reconciliation event for a transaction payload."""
    trans_id = str(event.get("TransID") or event.get("trans_id") or "unknown").strip()
    tenant_id = str(event.get("tenant_id") or event.get("TenantID") or DEFAULT_TENANT_ID)

    try:
        seen_trans_ids: Set[str] = set()
        tenant_settings = settings_store.get(tenant_id)
        anomalies = check_for_anomalies(event, seen_trans_ids, tenant_settings)

        run_matching = (
            reconciliation_run_options.get("matching_configuration")
            if isinstance(reconciliation_run_options, dict)
            else None
        )
        if isinstance(reconciliation_run_options, dict):
            import_id = reconciliation_run_options.get("expected_ledger_import_id")
            tolerance_days = run_matching.get("date_tolerance_days") if isinstance(run_matching, dict) else None
            if (
                not isinstance(import_id, str)
                or not import_id.strip()
                or not isinstance(tolerance_days, int)
                or isinstance(tolerance_days, bool)
                or tolerance_days not in {0, 1, 2, 3}
            ):
                raise ValueError("Reconciliation run source configuration is invalid")
            from expected_ledger import ExpectedLedgerConnector

            connector = ExpectedLedgerConnector(
                tenant_id,
                AuditSession,
                import_id=import_id,
                date_tolerance_days=tolerance_days,
            )
            matching_policy = None
            run_window_minutes = (tolerance_days + 1) * 24 * 60
        else:
            connector = connector_registry.get_connector(tenant_id)
            from expected_ledger import ExpectedLedgerConnector

            if isinstance(connector, ExpectedLedgerConnector):
                organization_id = event.get("organization_id")
                if not isinstance(organization_id, str) or not organization_id.strip():
                    connector = None
                else:
                    connector = ExpectedLedgerConnector(
                        tenant_id,
                        AuditSession,
                        organization_id=organization_id.strip(),
                    )
            matching_policy = _load_active_matching_policy(tenant_id, event)
            run_window_minutes = WINDOW_MINUTES
        if matching_policy and matching_policy.get("error"):
            internal_records = []
            phase3_result = {
                "status": "EXCEPTION",
                "evidence": {
                    "matching_rules": [matching_policy["error"]],
                    "matching_rule_configuration": {
                        "status": "unavailable_or_ambiguous",
                        "rule_ids": matching_policy.get("rule_ids") or ([matching_policy["rule_id"]] if matching_policy.get("rule_id") else []),
                    },
                    "automatic_match_blocked": True,
                },
                "processing_latency_ms": 0,
            }
        else:
            tolerance_percent = (
                matching_policy["amount_tolerance_percent"]
                if matching_policy else Decimal("0")
                if isinstance(reconciliation_run_options, dict)
                else Decimal("0.5")
            )
            window_minutes = (
                matching_policy["time_window_minutes"]
                if matching_policy else run_window_minutes
            )
            try:
                if connector is None:
                    raise ConnectorConfigurationError(
                        "No ledger connector is configured for this tenant"
                    )
                if hasattr(connector, "fetch_candidate_records"):
                    raw_amount = event.get("TransAmount") or event.get("amount")
                    try:
                        amount = Decimal(str(raw_amount)) if raw_amount is not None else None
                    except (InvalidOperation, TypeError, ValueError):
                        amount = None
                    tolerance = (
                        amount * tolerance_percent / Decimal("100")
                        if amount is not None else None
                    )
                    internal_records = connector.fetch_candidate_records(
                        since_minutes=window_minutes,
                        amount=amount,
                        phone_number=str(
                            event.get("MSISDN") or event.get("phone_number") or ""
                        ).strip() or None,
                        tolerance=tolerance,
                        limit=500,
                        event_timestamp=_parse_event_time(
                            event.get("TransTime") or event.get("timestamp")
                        ),
                    )
                else:
                    internal_records = connector.fetch_recent_records(
                        since_minutes=window_minutes
                    )
                if (
                    not isinstance(internal_records, (list, tuple))
                    or any(not isinstance(record, dict) for record in internal_records)
                ):
                    raise ConnectorResponseError(
                        "Ledger connector returned an invalid record collection"
                    )
            except ConnectorError as exc:
                reason_code = (
                    "ledger_connector_unavailable"
                    if isinstance(exc, (ConnectorConfigurationError,))
                    else "ledger_connector_invalid_response"
                    if isinstance(exc, ConnectorResponseError)
                    else "ledger_connector_query_failed"
                )
                logger.warning(
                    "Ledger connector unavailable tenant_id=%s reason_code=%s",
                    tenant_id,
                    reason_code,
                )
                internal_records = []
                phase3_result = {
                    "status": "EXCEPTION",
                    "evidence": {
                        "matching_rules": [reason_code],
                        "connector_status": "unavailable",
                        "automatic_match_blocked": True,
                    },
                    "processing_latency_ms": 0,
                }
            else:
                active_engine = (
                    ReconciliationEngine(
                        tolerance_percent=tolerance_percent,
                        window_seconds=window_minutes * 60,
                    )
                    if matching_policy else reconciliation_engine
                )
                phase3_result = active_engine.reconcile(
                    event,
                    internal_records,
                    seen_transaction_ids=seen_trans_ids,
                )

        phase3_evidence = dict(phase3_result.get("evidence") or {})
        if matching_policy and not matching_policy.get("error"):
            phase3_evidence["matching_rule_snapshot"] = {
                "mode": "tenant_rule",
                "rule_id": matching_policy["rule_id"],
                "version": matching_policy["version"],
                "amount_tolerance_percent": str(matching_policy["amount_tolerance_percent"]),
                "time_window_minutes": matching_policy["time_window_minutes"],
                "currency": matching_policy["currency"],
                "provider_account_id": matching_policy["provider_account_id"],
            }
        elif isinstance(reconciliation_run_options, dict):
            phase3_evidence["matching_rule_snapshot"] = {
                "mode": "reconciliation_run",
                "date_tolerance_days": run_matching["date_tolerance_days"],
                "amount_tolerance": "exact",
                "reference_normalization": "trim_case_insensitive",
                "duplicate_handling": "flag",
                "partial_matching": "preserve_unresolved",
                "expected_ledger_import_id": reconciliation_run_options["expected_ledger_import_id"],
            }
        elif matching_policy is None:
            phase3_evidence["matching_rule_snapshot"] = {
                "mode": "default",
                "amount_tolerance_percent": "0.5",
                "time_window_minutes": WINDOW_MINUTES,
            }
        else:
            phase3_evidence["matching_rule_snapshot"] = {
                "mode": "blocked",
                "reason": matching_policy.get("error"),
            }
        if reconciliation_run_id:
            phase3_evidence["reconciliation_run_id"] = str(reconciliation_run_id)[:64]
        phase3_result["evidence"] = phase3_evidence

        # Reversal lifecycle validation is a review-only gate. It reads only
        # tenant/provider-account scoped persisted evidence and never authorizes
        # a refund, ledger mutation, or automatic posting.
        lifecycle_assessment = None
        if is_reversal_event(event):
            lifecycle_session = AuditSession()
            try:
                lifecycle_assessment = assess_persisted_reversal(
                    lifecycle_session,
                    event,
                    tenant_id=tenant_id,
                    transaction_id=trans_id,
                )
            except Exception as exc:
                logger.error(
                    "Reversal lifecycle evidence unavailable "
                    "(tenant_id=%s, trans_id=%s, error_type=%s).",
                    tenant_id,
                    trans_id,
                    type(exc).__name__,
                )
                lifecycle_assessment = {
                    "algorithm_version": "transaction-lifecycle-v1",
                    "status": "REVIEW_REQUIRED",
                    "review_required": True,
                    "can_auto_post": False,
                    "reason_codes": ["reversal_lifecycle_assessment_unavailable"],
                }
            finally:
                lifecycle_session.close()

            if lifecycle_assessment and lifecycle_assessment.get("review_required") is True:
                phase3_result["status"] = "EXCEPTION"
                evidence = dict(phase3_result.get("evidence") or {})
                rules = list(evidence.get("matching_rules") or [])
                evidence["matching_rules"] = list(dict.fromkeys(
                    [*rules, "reversal_lifecycle_review_required"]
                ))
                evidence["reversal_lifecycle"] = lifecycle_assessment
                phase3_result["evidence"] = evidence

        # Optional algorithm intelligence runs in shadow mode only. Its output is
        # persisted with the transaction for evaluation, but never changes phase3_status.
        smart_analysis = None
        try:
            smart_analysis = evaluate_smart_reconciliation_shadow(
                event,
                internal_records,
                tenant_settings=tenant_settings,
                tenant_id=tenant_id,
                anomalies=anomalies,
                duplicate="duplicate_transaction_id" in anomalies,
            )
        except Exception as exc:
            # Shadow analytics are advisory: an unexpected failure must not change
            # or block the established reconciliation result.
            tenant_reconciliation_settings = (
                tenant_settings.get("reconciliation")
                if isinstance(tenant_settings, dict) else None
            )
            if isinstance(tenant_reconciliation_settings, dict) and tenant_reconciliation_settings.get("smart_algorithms_shadow_enabled") is True:
                logger.warning(
                    "Smart reconciliation shadow unavailable tenant_id=%s trans_id=%s error_type=%s",
                    tenant_id, trans_id, type(exc).__name__,
                )
                smart_analysis = {
                    "enabled": True,
                    "mode": "shadow",
                    "available": False,
                    "reason": "shadow_analysis_unavailable",
                    "legacy_decision_unchanged": True,
                }
        if smart_analysis is not None:
            phase3_result["smart_analysis"] = smart_analysis
            ranking = smart_analysis.get("candidate_ranking") or {}
            risk = smart_analysis.get("risk") or {}
            logger.info(
                "Smart reconciliation shadow tenant_id=%s trans_id=%s version=%s decision=%s ambiguous=%s risk_level=%s",
                tenant_id, trans_id, smart_analysis.get("algorithm_version"),
                ranking.get("decision", "UNAVAILABLE"), ranking.get("ambiguous", False),
                risk.get("level", "UNAVAILABLE"),
            )
        phase3_status = phase3_result["status"]
        compatibility = {
            "MATCHED": ("matched", "info"),
            "UNMATCHED": ("missing_payment", "critical"),
            "PARTIAL": ("needs_review", "warning"),
            "MISMATCH": ("needs_review", "warning"),
            "DUPLICATE": ("duplicate_ignored", "info"),
            "PENDING": ("pending", "warning"),
            "EXCEPTION": ("needs_review", "critical"),
            "AMBIGUOUS": ("needs_review", "critical"),
        }
        legacy_status, severity = compatibility[phase3_status]
        evaluation = {
            "trans_id": trans_id,
            "status": legacy_status,
            "severity": severity,
            "phase3_status": phase3_status,
            "match": {"match_type": phase3_status.lower(), "evidence": phase3_result["evidence"]},
            "evidence": phase3_result["evidence"],
            "processing_latency_ms": phase3_result["processing_latency_ms"],
            "anomalies": list(phase3_result["evidence"].get("matching_rules", [])) if phase3_status != "MATCHED" else [],
        }

        if lifecycle_assessment is not None:
            evaluation["reversal_lifecycle"] = lifecycle_assessment

        if smart_analysis is not None:
            # Durable output is attached to the existing transaction/outbox payload.
            # No additional PII (e.g. raw phone numbers) is added to telemetry.
            evaluation["smart_analysis"] = smart_analysis

        evaluation["tenant_id"] = tenant_id
        evaluation["event"] = event
        evaluation["checked_at"] = datetime.now(timezone.utc).isoformat()
        evaluation["anomalies"] = list(set(anomalies + evaluation.get("anomalies", [])))

        logger.info(
            "Reconciled trans_id=%s tenant_id=%s status=%s severity=%s",
            trans_id, tenant_id, evaluation["status"], evaluation["severity"]
        )

        persist_result = _persist_atomically(
            event, evaluation, trans_id, tenant_id,
            reconciliation_run_id=reconciliation_run_id,
            transaction_record_id=transaction_record_id,
        )

        if persist_result == ProcessResult.DUPLICATE:
            logger.info("Duplicate trans_id=%s caught during flush, advancing offset.", trans_id)
            return True

        if persist_result == ProcessResult.ERROR:
            logger.error("Persistence failed for trans_id=%s. Offset NOT committed for retry.", trans_id)
            return False

        if producer is not None:
            _publish_downstream(
                evaluation, trans_id, producer, tenant_id,
                reconciliation_run_id=reconciliation_run_id,
            )
        return True

    except Exception as exc:
        logger.error(
            "Unexpected reconciliation failure (trans_id=%s, error_type=%s).",
            trans_id,
            type(exc).__name__,
        )
        return False


def _commit_message(consumer: Any, message: Any) -> None:
    """Commit exactly this message, including its partition and next offset."""
    if not hasattr(consumer, "commit"):
        return
    try:
        from kafka import TopicPartition
        from kafka.structs import OffsetAndMetadata
        consumer.commit({TopicPartition(message.topic, message.partition): OffsetAndMetadata(message.offset + 1, None)})
    except (ImportError, AttributeError):
        consumer.commit()


def _message_traceparent(message: Any) -> Optional[str]:
    """Extract a W3C traceparent header from a kafka-python message if the producer injected one."""
    headers = getattr(message, "headers", None) or []
    for key, value in headers:
        if str(key).lower() == "traceparent" and value:
            try:
                return value.decode("ascii")
            except Exception:
                continue
    return None


def process_polled_batch(message_batch: Dict[Any, Any], consumer: Any, producer: Any, connector_registry: Any) -> Dict[str, int]:
    """Process a bounded poll while preserving message order within each partition."""
    processed = 0
    failed = 0
    for partition, messages in message_batch.items():
        for message in list(messages)[:BATCH_SIZE]:
            if not _RUNNING:
                break
            traceparent = _message_traceparent(message)
            if traceparent:
                try:
                    from pesaguard_backend_pipeline.otel_tracing import extract_trace_context
                    parsed = extract_trace_context({"traceparent": traceparent})
                    if parsed:
                        bind_observability_context(trace_id=parsed["trace_id"], span_id=parsed["span_id"], traceparent=traceparent)
                except Exception:
                    logger.debug("Could not bind incoming W3C trace context from message headers", exc_info=True)
            if _process_message(message.value, consumer, producer, connector_registry) is not False:
                _commit_message(consumer, message)
                processed += 1
            else:
                failed += 1
                if hasattr(consumer, "seek"):
                    consumer.seek(partition, message.offset)
                break
    return {"processed": processed, "failed": failed}


def run():
    """Main execution loop for the reconciliation Kafka consumer service."""
    from pesaguard.workers.reconciliation.status_evidence import record_batch_outcome
    if not HAS_KAFKA or KafkaConsumer is None or KafkaProducer is None:
        logger.error("Kafka client dependencies unavailable. Reconciliation job exiting.")
        sys.exit(1)

    logger.info("Initializing Reconciliation Job consumer on topic='%s'...", TOPIC_RAW)

    consumer = KafkaConsumer(
        TOPIC_RAW,
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        group_id="pesaguard-reconciliation-v2",
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        max_poll_records=BATCH_SIZE,
    )

    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP_SERVERS,
        value_serializer=lambda v: json.dumps(v, ensure_ascii=False).encode("utf-8"),
        retries=3,
        acks="all",
    )

    connector_registry = ConnectorRegistry.from_env(session_factory=AuditSession)
    logger.info("Reconciliation worker active and listening for M-Pesa callbacks...")
    last_outbox_publish = 0.0

    while _RUNNING:
        now = time.monotonic()
        if now - last_outbox_publish >= 5:
            try:
                publish_reconciliation_outbox_batch(producer, limit=BATCH_SIZE)
            except Exception as exc:
                logger.error(
                    "Reconciliation outbox recovery failed (error_type=%s).",
                    type(exc).__name__,
                )
            last_outbox_publish = now
        if hasattr(consumer, "poll"):
            message_batch = consumer.poll(timeout_ms=1000)
            if not message_batch:
                continue
            try:
                batch_result = process_polled_batch(message_batch, consumer, producer, connector_registry)
            except Exception:
                record_batch_outcome(0, 1)
                raise
            record_batch_outcome(batch_result["processed"], batch_result["failed"])
            if batch_result["failed"]:
                time.sleep(0.25)
        else:
            for message in consumer:
                if not _RUNNING:
                    break
                if _process_message(message.value, consumer, producer, connector_registry) is not False:
                    _commit_message(consumer, message)
                    record_batch_outcome(1, 0)
                else:
                    record_batch_outcome(0, 1)

    logger.info("Cleaning up Kafka consumer resources...")
    try:
        if hasattr(consumer, "close"):
            consumer.close()
        if hasattr(producer, "close"):
            producer.close(timeout=5)
    except Exception as exc:
        logger.debug("Error during consumer shutdown: %s", exc)
    logger.info("Reconciliation Job stopped cleanly.")


if __name__ == "__main__":
    run()
