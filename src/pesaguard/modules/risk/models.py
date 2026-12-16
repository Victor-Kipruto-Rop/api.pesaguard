"""Persistence model for explainable risk decisions."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    JSON,
    Numeric,
    String,
    Integer,
    text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import object_session

from pesaguard.infrastructure.database.base import Base


class FraudRiskAssessment(Base):
    """Explainable fraud decision persisted independently from reconciliation state."""

    __tablename__ = "fraud_risk_assessments"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "transaction_id",
            name="uq_fraud_risk_tenant_transaction",
        ),
        Index(
            "ix_fraud_risk_tenant_level",
            "tenant_id",
            "risk_level",
            "created_at",
        ),
        CheckConstraint(
            "risk_score >= 0 AND risk_score <= 1",
            name="ck_fraud_risk_score_range",
        ),
        CheckConstraint(
            "risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_fraud_risk_level",
        ),
    )

    id = Column(String, primary_key=True, default=lambda: f"fraud_{uuid.uuid4().hex}")
    tenant_id = Column(String, nullable=False)
    transaction_id = Column(String, nullable=False)
    risk_score = Column(Numeric(6, 4), nullable=False)
    risk_level = Column(String(16), nullable=False)
    action = Column(String(16), nullable=False)
    reason_codes = Column(JSON, nullable=False, default=list, server_default="[]")
    model_version = Column(String(64), nullable=False)
    rules_triggered = Column(JSON, nullable=False, default=list, server_default="[]")
    features = Column(JSON, nullable=False, default=dict, server_default="{}")
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class RiskRuleSimulationRun(Base):
    """Immutable, bounded simulation summary over existing M-Pesa transactions."""

    __tablename__ = "risk_rule_simulation_runs"
    __table_args__ = (
        Index("ix_risk_rule_simulation_scope_created", "tenant_id", "organization_id", "rule_id", "created_at"),
        UniqueConstraint("tenant_id", "rule_id", "created_by", "idempotency_key", name="uq_risk_rule_simulation_idempotency"),
        CheckConstraint("status IN ('completed', 'completed_with_errors', 'failed')", name="ck_risk_rule_simulation_status"),
        CheckConstraint("evaluated_count >= 0 AND matched_count >= 0 AND error_count >= 0", name="ck_risk_rule_simulation_counts"),
        CheckConstraint("matched_count <= evaluated_count", name="ck_risk_rule_simulation_matched_count"),
        CheckConstraint("error_count <= evaluated_count", name="ck_risk_rule_simulation_error_count"),
    )

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    rule_id = Column(String(128), nullable=False)
    rule_version = Column(Integer, nullable=False)
    created_by = Column(String(128), nullable=False)
    idempotency_key = Column(String(128), nullable=False)
    status = Column(String(32), nullable=False)
    input_scope = Column(JSON, nullable=False, default=dict, server_default="{}")
    evaluated_count = Column(Integer, nullable=False, default=0, server_default="0")
    matched_count = Column(Integer, nullable=False, default=0, server_default="0")
    error_count = Column(Integer, nullable=False, default=0, server_default="0")
    duration_ms = Column(Integer, nullable=False, default=0, server_default="0")
    started_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))


class RiskRuleExecution(Base):
    """Append-only per-transaction record for live and simulated rule evaluations."""

    __tablename__ = "risk_rule_executions"
    __table_args__ = (
        Index("ix_risk_rule_execution_history", "tenant_id", "organization_id", "rule_id", "evaluated_at"),
        Index("ix_risk_rule_execution_run", "tenant_id", "run_id"),
        Index(
            "uq_risk_rule_live_transaction_version",
            "tenant_id", "organization_id", "rule_id", "rule_version", "transaction_id",
            unique=True,
            sqlite_where=text("execution_type = 'live'"),
            postgresql_where=text("execution_type = 'live'"),
        ),
        Index(
            "uq_risk_rule_simulated_transaction_run",
            "tenant_id", "organization_id", "rule_id", "rule_version", "simulation_run_id", "transaction_id",
            unique=True,
            sqlite_where=text("execution_type = 'simulation'"),
            postgresql_where=text("execution_type = 'simulation'"),
        ),
        CheckConstraint("execution_type IN ('live', 'simulation')", name="ck_risk_rule_execution_type"),
        CheckConstraint("result IN ('matched', 'not_matched', 'error')", name="ck_risk_rule_execution_result"),
        CheckConstraint("rule_version > 0 AND priority BETWEEN 1 AND 100", name="ck_risk_rule_execution_config"),
        CheckConstraint("duration_ms >= 0", name="ck_risk_rule_execution_duration"),
        CheckConstraint("(execution_type = 'live' AND simulation_run_id IS NULL) OR (execution_type = 'simulation' AND simulation_run_id IS NOT NULL)", name="ck_risk_rule_execution_simulation_ref"),
    )

    id = Column(String(64), primary_key=True)
    run_id = Column(String(64), nullable=False)
    tenant_id = Column(String(128), nullable=False)
    organization_id = Column(String(128), nullable=False)
    rule_id = Column(String(128), nullable=False)
    rule_version = Column(Integer, nullable=False)
    rule_code = Column(String(64), nullable=False)
    priority = Column(Integer, nullable=False)
    severity = Column(String(16), nullable=False)
    transaction_id = Column(String(255), nullable=False)
    execution_type = Column(String(16), nullable=False)
    simulation_run_id = Column(String(64), nullable=True)
    result = Column(String(16), nullable=False)
    error_code = Column(String(64), nullable=True)
    duration_ms = Column(Integer, nullable=False, default=0, server_default="0")
    evaluated_at = Column(DateTime(timezone=True), nullable=False)


@event.listens_for(RiskRuleExecution, "before_update")
@event.listens_for(RiskRuleExecution, "before_delete")
def _risk_rule_execution_is_immutable(_mapper, _connection, target) -> None:
    if object_session(target) is not None:
        raise ValueError("Risk-rule execution evidence is append-only")


@event.listens_for(RiskRuleSimulationRun, "before_update")
@event.listens_for(RiskRuleSimulationRun, "before_delete")
def _risk_rule_simulation_is_immutable(_mapper, _connection, target) -> None:
    if object_session(target) is not None:
        raise ValueError("Risk-rule simulation records are append-only")
