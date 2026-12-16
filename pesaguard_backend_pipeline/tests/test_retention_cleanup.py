import json
import os
from uuid import uuid4
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session

from pesaguard_backend_pipeline import retention_cleanup
from pesaguard_backend_pipeline.action_audit import ActionAuditEntry, AuditLegalHold
from pesaguard_backend_pipeline.models import Base, DeadLetter, TransactionOutbox


@pytest.fixture(params=["sqlite", "postgresql"])
def seeded(monkeypatch, tmp_path, request):
    admin = schema = None
    if request.param == "postgresql":
        port = os.getenv("TEST_RETENTION_POSTGRES_PORT")
        if not port:
            pytest.skip("requires a disposable local PostgreSQL cluster")
        base = URL.create("postgresql", username="pgsynthetic", host="127.0.0.1",
                          port=int(port), database="pesaguard_retention_synthetic")
        admin = create_engine(base)
        schema = f"retention_test_{uuid4().hex}"
        with admin.begin() as connection:
            connection.execute(text(f"CREATE SCHEMA {schema}"))
        url = base.update_query_dict({"options": f"-csearch_path={schema}"}).render_as_string()
    else:
        url = f"sqlite:///{tmp_path / 'synthetic.db'}"
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", "test")
    for alias in ("PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.delenv(alias, raising=False)
    monkeypatch.delenv("PESAGUARD_RETENTION_POLICY_FILE", raising=False)
    monkeypatch.delenv(retention_cleanup.APPLY_FLAG, raising=False)
    for name in ("TRANSACTIONS", "DISCREPANCIES", "DEAD_LETTERS", "AUDIT"):
        monkeypatch.setenv(f"PESAGUARD_RETENTION_DAYS_{name}", "1")
    monkeypatch.setenv("PESAGUARD_RETENTION_BATCH_SIZE", "1")
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    old = datetime.now(timezone.utc) - timedelta(days=3)
    recent = datetime.now(timezone.utc)

    def outbox(id, tenant, status="published", published_at=old):
        return TransactionOutbox(id=id, tenant_id=tenant, event_key=id, topic="synthetic",
                                 status=status, payload={}, created_at=old, published_at=published_at)

    with Session(engine) as session, session.begin():
        session.add_all([
            outbox("a", "tenant-a"), outbox("b", "tenant-a"), outbox("other", "tenant-b"),
            outbox("held", "tenant-hold"), outbox("pending", "tenant-a", "pending", None),
            outbox("recently-published", "tenant-a", published_at=recent),
            ActionAuditEntry(id="audit", tenant_id="tenant-a", actor="system", action="synthetic",
                             details={}, created_at=old),
            DeadLetter(id="replayed", tenant_id="tenant-a", reason="synthetic", processed=True,
                       processed_at=old, replay_status="published", created_at=old),
            DeadLetter(id="unresolved", tenant_id="tenant-a", reason="synthetic", processed=False,
                       replay_status="failed", created_at=old),
            AuditLegalHold(id="hold-resource", tenant_id="tenant-hold", scope_type="transaction",
                           scope_id="possibly-embedded", reason="synthetic", placed_by="system"),
            AuditLegalHold(id="expired", tenant_id="tenant-a", scope_type="tenant",
                           reason="synthetic", placed_by="system", expires_at=old),
        ])
    try:
        yield engine
    finally:
        engine.dispose()
        if admin is not None:
            with admin.begin() as connection:
                connection.execute(text(f"DROP SCHEMA {schema} CASCADE"))
            admin.dispose()


def _approval(tmp_path, plan, *, categories=None, expires=None):
    approval = tmp_path / "approval.json"
    approval.write_text(json.dumps({
        "fingerprint": plan["fingerprint"], "reference": "synthetic-release-evidence",
        "categories": ["transaction_outbox"] if categories is None else categories,
        "expires_at": (expires or datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }), encoding="utf-8")
    return str(approval)


def test_preview_is_default_and_distinguishes_held_and_review_only(seeded):
    result = retention_cleanup.cleanup_retention()
    assert result["mode"] == "preview"
    assert result["categories"]["transaction_outbox"]["eligible_before_run"] == 3
    assert result["categories"]["transaction_outbox"]["held"] == 1
    assert result["categories"]["dead_letters"]["eligible_before_run"] == 1
    assert result["categories"]["audit"]["eligible_before_run"] == 1
    assert result["categories"]["audit"]["apply_supported"] is False
    assert all(row["deleted"] == 0 for row in result["categories"].values())
    with Session(seeded) as session:
        assert session.scalar(select(func.count()).select_from(TransactionOutbox)) == 6


def test_apply_is_scoped_bounded_and_preserves_unapproved_categories(seeded, monkeypatch, tmp_path):
    config = retention_cleanup.cleanup_retention("tenant-a")["plan"]
    path = _approval(tmp_path, config)
    monkeypatch.setenv(retention_cleanup.APPLY_FLAG, "true")
    result = retention_cleanup.cleanup_retention("tenant-a", dry_run=False, approval_file=path)
    assert result["categories"]["transaction_outbox"]["deleted"] == 1
    assert result["categories"]["transaction_outbox"]["eligible_after_run"] == 1
    assert result["categories"]["dead_letters"]["deleted"] == 0
    with Session(seeded) as session:
        assert set(session.scalars(select(TransactionOutbox.id))) == {
            "b", "other", "held", "pending", "recently-published",
        }


def test_active_hold_wins_even_after_approval(seeded, monkeypatch, tmp_path):
    config = retention_cleanup.cleanup_retention("tenant-a")["plan"]
    path = _approval(tmp_path, config)
    with Session(seeded) as session, session.begin():
        session.add(AuditLegalHold(id="late-hold", tenant_id="tenant-a", scope_type="user",
                                  scope_id="synthetic", reason="synthetic", placed_by="system"))
    monkeypatch.setenv(retention_cleanup.APPLY_FLAG, "true")
    result = retention_cleanup.cleanup_retention("tenant-a", dry_run=False, approval_file=path)
    assert result["categories"]["transaction_outbox"]["deleted"] == 0
    assert result["categories"]["transaction_outbox"]["held"] == 2


@pytest.mark.parametrize("condition", ["disabled", "no_tenant", "implicit_env", "no_approval",
                                       "expired", "changed_days", "another_tenant", "audit_apply",
                                       "bad_categories", "negative_window"])
def test_apply_fails_closed_before_database_access(seeded, monkeypatch, tmp_path, condition):
    config = retention_cleanup.cleanup_retention("tenant-a")["plan"]
    tenant = "tenant-a"
    path = _approval(tmp_path, config)
    monkeypatch.setenv(retention_cleanup.APPLY_FLAG, "true")
    if condition == "disabled":
        monkeypatch.delenv(retention_cleanup.APPLY_FLAG)
    elif condition == "implicit_env":
        monkeypatch.delenv("PESAGUARD_ENVIRONMENT")
    elif condition == "no_tenant":
        tenant = None
    elif condition == "no_approval":
        path = None
    elif condition == "expired":
        path = _approval(tmp_path, config, expires=datetime.now(timezone.utc) - timedelta(hours=1))
    elif condition == "changed_days":
        monkeypatch.setenv("PESAGUARD_RETENTION_DAYS_TRANSACTIONS", "2")
    elif condition == "another_tenant":
        tenant = "tenant-b"
    elif condition == "audit_apply":
        path = _approval(tmp_path, config, categories=["audit"])
    elif condition == "bad_categories":
        path = _approval(tmp_path, config, categories=[{"category": "transaction_outbox"}])
    elif condition == "negative_window":
        monkeypatch.setenv("PESAGUARD_RETENTION_DAYS_TRANSACTIONS", "-1")
    monkeypatch.setattr(retention_cleanup, "create_engine", lambda *a, **kw: pytest.fail("opened DB"))
    with pytest.raises(ValueError):
        retention_cleanup.cleanup_retention(tenant, dry_run=False, approval_file=path)


@pytest.mark.parametrize("production", ["production", "prod"])
def test_production_preview_works_but_apply_rejects_valid_approval(seeded, monkeypatch, tmp_path, production):
    monkeypatch.setenv("PESAGUARD_ENVIRONMENT", production)
    monkeypatch.setenv(retention_cleanup.APPLY_FLAG, "true")
    result = retention_cleanup.cleanup_retention("tenant-a")
    assert result["mode"] == "preview"
    assert result["plan"]["environment"] == "production"
    assert result["categories"]["transaction_outbox"]["deleted"] == 0
    path = _approval(tmp_path, result["plan"])
    allowed, reference = retention_cleanup._approval(path, result["plan"], datetime.now(timezone.utc))
    assert allowed == ("transaction_outbox",)
    assert reference == "synthetic-release-evidence"

    # Don't open a database for a rejected apply, even with a valid matching approval.
    monkeypatch.setattr(retention_cleanup, "create_engine", lambda *a, **kw: pytest.fail("opened DB"))
    with pytest.raises(ValueError, match="retention apply is unavailable in production"):
        retention_cleanup.cleanup_retention("tenant-a", dry_run=False, approval_file=path)


@pytest.mark.parametrize(("primary", "legacy", "error", "message"), [
    (None, None, ValueError, "explicit PESAGUARD_ENVIRONMENT"),
    (" ", "test", ValueError, "explicit PESAGUARD_ENVIRONMENT"),
    ("staging", "production", RuntimeError, "Conflicting application environment"),
    ("production", "test", RuntimeError, "Conflicting application environment"),
    ("unrecognized", None, RuntimeError, "Application environment must be"),
])
def test_apply_rejects_unsafe_runtime_before_reading_database_url(monkeypatch, primary, legacy, error, message):
    for name in ("PESAGUARD_ENVIRONMENT", "PESAGUARD_ENV", "ENVIRONMENT", "FLASK_ENV"):
        monkeypatch.delenv(name, raising=False)
    if primary is not None:
        monkeypatch.setenv("PESAGUARD_ENVIRONMENT", primary)
    if legacy is not None:
        monkeypatch.setenv("PESAGUARD_ENV", legacy)
    monkeypatch.setenv(retention_cleanup.APPLY_FLAG, "true")
    monkeypatch.setattr(retention_cleanup, "required_env", lambda *a: pytest.fail("read database URL"))
    with pytest.raises(error, match=message):
        retention_cleanup.cleanup_retention("tenant-a", dry_run=False)
