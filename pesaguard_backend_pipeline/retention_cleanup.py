"""Read-only retention review and explicitly approved, bounded operational cleanup."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import and_, create_engine, delete, func, or_, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

try:
    from .action_audit import ActionAuditEntry, AuditLegalHold
    from .environment import required_env, runtime_environment
    from .models import DeadLetter, Discrepancy, ProcessedTransaction, ReconciliationOutbox, Transaction, TransactionOutbox
    from .retention_policy import load_retention_policy
except ImportError:  # Direct script / container module entry point.
    from action_audit import ActionAuditEntry, AuditLegalHold
    from environment import required_env, runtime_environment
    from models import DeadLetter, Discrepancy, ProcessedTransaction, ReconciliationOutbox, Transaction, TransactionOutbox
    from retention_policy import load_retention_policy

PLAN_VERSION = 1
APPLY_FLAG = "PESAGUARD_RETENTION_APPLY_ENABLED"
APPLY_ENVIRONMENTS = frozenset({"development", "test", "staging"})


@dataclass(frozen=True)
class Target:
    model: type
    age: object
    window: str
    work_complete: object
    can_apply: bool


TARGETS = {
    "transactions": Target(Transaction, Transaction.created_at, "transactions", and_(
        Transaction.lifecycle_stage == "ARCHIVED", Transaction.archived_at.is_not(None),
        Transaction.archive_object_key.is_not(None), Transaction.archive_object_key != "",
    ), False),  # A database marker does not verify the archive object or restore path.
    "processed_transactions": Target(ProcessedTransaction, ProcessedTransaction.received_at,
                                     "transactions", ProcessedTransaction.reconciliation_status == "completed", False),
    "discrepancies": Target(Discrepancy, Discrepancy.resolved_at, "discrepancies", and_(
        Discrepancy.resolved.is_(True), Discrepancy.status == "resolved",
    ), False),  # Linked review history and contractual obligations need separate treatment.
    "dead_letters": Target(DeadLetter, DeadLetter.processed_at, "dead_letters", and_(
        DeadLetter.processed.is_(True), DeadLetter.replay_status == "published",
    ), True),
    "transaction_outbox": Target(TransactionOutbox, TransactionOutbox.published_at, "transactions", and_(
        TransactionOutbox.status == "published", TransactionOutbox.locked_until.is_(None),
    ), True),
    "reconciliation_outbox": Target(ReconciliationOutbox, ReconciliationOutbox.published_at, "discrepancies", and_(
        ReconciliationOutbox.status == "published", ReconciliationOutbox.locked_until.is_(None),
    ), True),
    "audit": Target(ActionAuditEntry, ActionAuditEntry.created_at, "audit", True, False),
}


def _bounded_int(name: str, default: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError:
        raise ValueError(f"{name} must be an integer between 1 and {maximum}") from None
    if not 1 <= value <= maximum:
        raise ValueError(f"{name} must be between 1 and {maximum}")
    return value


def _resolve_environment(*, dry_run: bool) -> str:
    if not dry_run and not os.getenv("PESAGUARD_ENVIRONMENT", "").strip():
        raise ValueError("apply requires an explicit PESAGUARD_ENVIRONMENT")
    environment = runtime_environment()  # Also rejects invalid or conflicting aliases.
    if not dry_run and environment not in APPLY_ENVIRONMENTS:
        raise ValueError("retention apply is unavailable in production; use read-only preview")
    return environment


def _configuration(tenant_id: str | None, url: str, *, environment: str) -> dict:
    policy = load_retention_policy()
    windows = {}
    for name, basis in {
        "transactions": "transactions", "discrepancies": "transactions",
        "dead_letters": "security_logs", "audit": "audit",
    }.items():
        windows[name] = _bounded_int(f"PESAGUARD_RETENTION_DAYS_{name.upper()}",
                                     policy.rule(basis).retention_days, 36_500)
    database = make_url(url)
    # Bind approval to the endpoint, database, role and routing settings, not to passwords.
    identity = (
        database.get_backend_name(), database.host, database.port, database.database, database.username,
        {key: value for key, value in database.query.items()
         if key in {"host", "hostaddr", "port", "service", "options"}},
    )
    payload = {
        "version": PLAN_VERSION, "environment": environment, "tenant_id": tenant_id,
        "database_fingerprint": hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest(),
        "retention_days": windows,
        "max_rows_per_category": _bounded_int("PESAGUARD_RETENTION_BATCH_SIZE", 1000, 10_000),
        "eligible_to_apply": sorted(name for name, target in TARGETS.items() if target.can_apply),
    }
    payload["fingerprint"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    return payload


def _approval(path: str | None, config: dict, now: datetime) -> tuple[tuple[str, ...], str]:
    if os.getenv(APPLY_FLAG) != "true":
        raise ValueError(f"apply is disabled; {APPLY_FLAG} must be explicitly true")
    if not config["tenant_id"]:
        raise ValueError("apply requires one tenant")
    if not path:
        raise ValueError("apply requires an approval file")
    try:
        with Path(path).open(encoding="utf-8") as handle:
            raw = handle.read(8193)
            if len(raw) > 8192:
                raise ValueError
            approval = json.loads(raw)
        if not isinstance(approval, dict) or set(approval) != {"fingerprint", "reference", "expires_at", "categories"}:
            raise ValueError
        expires = datetime.fromisoformat(approval["expires_at"])
        if expires.tzinfo is None or not now < expires <= now + timedelta(days=7):
            raise ValueError
        if approval["fingerprint"] != config["fingerprint"]:
            raise ValueError
        reference = approval["reference"]
        if not isinstance(reference, str) or not 1 <= len(reference.strip()) <= 128:
            raise ValueError
        names = approval["categories"]
        if (not isinstance(names, list) or not names or not all(isinstance(name, str) for name in names)
                or len(set(names)) != len(names) or not set(names) <= set(config["eligible_to_apply"])):
            raise ValueError
    except (OSError, TypeError, ValueError):
        raise ValueError("invalid, expired, or mismatched retention approval") from None
    return tuple(sorted(names)), reference.strip()


def _excluding_holds(target: Target, now: datetime):
    model = target.model
    fields = ["id", "trans_id", "daraja_trans_id", "event_key", "resource_id"]
    columns = [column for field in fields if (column := getattr(model, field, None)) is not None]
    return ~select(AuditLegalHold.id).where(
        AuditLegalHold.tenant_id == model.tenant_id,
        AuditLegalHold.active.is_(True),
        or_(AuditLegalHold.expires_at.is_(None), AuditLegalHold.expires_at > now),
        or_(
            AuditLegalHold.scope_type == "tenant",
            # Unrecognized scope and missing identifiers must not silently bypass a hold.
            AuditLegalHold.scope_type.notin_(["resource", "transaction"]),
            AuditLegalHold.scope_id.is_(None),
            # Operable targets hold copies of payloads and cannot reliably map every
            # embedded reference, so any active hold conservatively blocks them.
            True if target.can_apply
            else or_(*(AuditLegalHold.scope_id == column for column in columns)),
        ),
    ).correlate(model).exists()


def _count(session, model, conditions):
    return session.scalar(select(func.count()).select_from(model).where(*conditions)) or 0


def cleanup_retention(tenant_id: str | None = None, dry_run: bool = True, *,
                      approval_file: str | None = None) -> dict:
    """Preview aggregate counts by default; apply only one approved batch per category."""
    if tenant_id is not None and (not tenant_id.strip() or tenant_id != tenant_id.strip()):
        raise ValueError("tenant must be nonempty and have no outer whitespace")
    environment = _resolve_environment(dry_run=dry_run)
    now = datetime.now(timezone.utc)
    url = required_env("DATABASE_URL")
    config = _configuration(tenant_id, url, environment=environment)
    approved, reference = ((), None) if dry_run else _approval(approval_file, config, now)
    is_postgres = make_url(url).get_backend_name() == "postgresql"
    if not dry_run and environment == "staging" and not is_postgres:
        raise ValueError("staging retention apply requires PostgreSQL")

    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True,
                           connect_args={"connect_timeout": 10} if is_postgres else {})
    try:
        with Session(engine) as session, session.begin():
            if is_postgres:
                if dry_run:
                    session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                else:
                    session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"))
                session.execute(text("SET LOCAL lock_timeout = '3s'"))
                session.execute(text("SET LOCAL statement_timeout = '30s'"))
                if not dry_run:
                    # Serialize cleanup and hold writes while bounded deletes are committed.
                    session.execute(text("LOCK TABLE audit_legal_holds IN SHARE ROW EXCLUSIVE MODE"))
            results = {}
            for name, target in TARGETS.items():
                model = target.model
                scope = [] if tenant_id is None else [model.tenant_id == tenant_id]
                cutoff = now - timedelta(days=config["retention_days"][target.window])
                aged = [*scope, target.age < cutoff]
                candidates = [*aged, target.work_complete]
                eligible = [*candidates, _excluding_holds(target, now)]
                aged_count = _count(session, model, aged)
                candidate_count = _count(session, model, candidates)
                eligible_count = _count(session, model, eligible)
                removed = 0
                if name in approved:
                    picked = (select(model.id).where(*eligible).order_by(target.age, model.id)
                              .limit(config["max_rows_per_category"]))
                    removed = session.execute(delete(model).where(model.id.in_(picked), *eligible)).rowcount
                results[name] = {
                    "cutoff_utc": cutoff.isoformat(), "aged": aged_count, "held": candidate_count - eligible_count,
                    "eligible_before_run": eligible_count, "deleted": removed,
                    "eligible_after_run": _count(session, model, eligible) if removed else eligible_count,
                    "apply_supported": target.can_apply,
                }
        return {"status": "success", "mode": "preview" if dry_run else "apply",
                "checked_at_utc": now.isoformat(), "approval_reference": reference,
                "plan": config, "categories": results}
    finally:
        engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true", help="Preview only (default)")
    modes.add_argument("--apply", action="store_true", help="Run one bounded, explicitly approved tenant batch")
    parser.add_argument("--tenant-id")
    parser.add_argument("--approval-file")
    args = parser.parse_args()
    if args.approval_file and not args.apply:
        parser.error("--approval-file requires --apply")
    try:
        result = cleanup_retention(args.tenant_id, dry_run=not args.apply, approval_file=args.approval_file)
    except (RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
