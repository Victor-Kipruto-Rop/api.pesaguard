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
    UniqueConstraint,
)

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
