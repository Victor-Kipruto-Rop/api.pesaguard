"""Operator-only import of reviewed per-payment settlement statement rows."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import io
from pathlib import Path
import re
import uuid

import sqlalchemy as sa

from pesaguard_backend_pipeline.models import DeveloperSettlementEvidence, Transaction
from .routes import IDENTIFIER, active_scope, production_payment

FIELDS = ["transaction_id", "settlement_reference", "amount", "currency", "settled_at"]
MAX_BYTES = 512 * 1024
MAX_ROWS = 1000
AMOUNT = re.compile(r"[0-9]{1,16}(?:\.[0-9]{1,2})?")


def import_evidence(session, content, *, tenant, organization, actor, change_ref, now=None):
    """Validate all rows without committing; caller owns the atomic transaction."""
    if not content or len(content) > MAX_BYTES:
        raise ValueError("Input file must be nonempty and at most 512 KiB.")
    if (tenant.lower() == "default" or any(
        not IDENTIFIER.fullmatch(value) for value in (tenant, organization, actor, change_ref)
    )):
        raise ValueError("Provide exact account IDs, a verified operator ID and approval reference.")
    if not active_scope(session, tenant, organization):
        raise ValueError("Core tenant and organization must be active.")
    reader = csv.DictReader(io.StringIO(content.decode("utf-8-sig"), newline=""), strict=True)
    if reader.fieldnames != FIELDS:
        raise ValueError("Invalid CSV columns.")
    rows, source_rows, references = [], set(), set()
    for record in reader:
        line = reader.line_num
        if len(rows) == MAX_ROWS:
            raise ValueError("Split the file into batches of at most 1,000 rows.")
        if set(record) != set(FIELDS) or not all(record.values()):
            raise ValueError(f"Invalid columns at CSV row {line}.")
        txn, reference, amount, currency, raw_date = (record[key] for key in FIELDS)
        try:
            as_of = datetime.fromisoformat(raw_date)
            if not as_of.tzinfo:
                raise ValueError()
            as_of = as_of.astimezone(timezone.utc)
        except ValueError:
            raise ValueError(f"Invalid timezone-aware settlement timestamp at CSV row {line}.") from None
        if (not IDENTIFIER.fullmatch(txn) or not IDENTIFIER.fullmatch(reference)
                or not AMOUNT.fullmatch(amount) or not re.fullmatch(r"[A-Z]{3}", currency)
                or txn in source_rows or reference in references):
            raise ValueError(f"Invalid or duplicate settlement data at CSV row {line}.")
        source_rows.add(txn)
        references.add(reference)
        rows.append((txn, reference, Decimal(amount), currency, as_of, line))
    if not rows:
        raise ValueError("No settlement rows supplied.")
    current = now or datetime.now(timezone.utc)
    trx = Transaction
    found = {row.id: row for row in session.execute(sa.select(trx.id, trx.currency).where(
        trx.id.in_(source_rows), trx.tenant_id == tenant, trx.organization_id == organization, production_payment(),
    ))}
    digest = hashlib.sha256(content).hexdigest()
    for txn, reference, amount, currency, as_of, line in rows:
        if txn not in found or found[txn].currency != currency or as_of > current:
            raise ValueError(f"No same-currency production payment or invalid settlement date at CSV row {line}.")
        session.add(DeveloperSettlementEvidence(
            id=f"settlement_{uuid.uuid4().hex}", tenant_id=tenant, organization_id=organization,
            transaction_id=txn, settlement_reference=reference, settlement_amount=amount, currency=currency,
            settled_at=as_of, source_sha256=digest, authorized_by=actor, change_ref=change_ref, recorded_at=current,
        ))
    session.flush()  # Check database uniqueness/FKs even under --check.
    return len(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True, help="Exact Core tenant ID")
    parser.add_argument("--organization", required=True, help="Exact Core organization ID")
    parser.add_argument("--authorized-by", required=True, help="Verified Core operator ID")
    parser.add_argument("--change-ref", required=True, help="Approved settlement evidence intake reference")
    parser.add_argument("--environment", choices=["staging", "production"], required=True)
    parser.add_argument("csv_file", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    from pesaguard.core.config.environment import runtime_environment
    if runtime_environment() != args.environment:
        parser.exit(1, "Core environment does not match. Nothing recorded.\n")
    from pesaguard_backend_pipeline.api.dashboard_app import SessionLocal
    try:
        with args.csv_file.open("rb") as handle:
            content = handle.read(MAX_BYTES + 1)
        with SessionLocal(read_only=False) as session:
            count = import_evidence(session, content, tenant=args.tenant, organization=args.organization,
                                    actor=args.authorized_by, change_ref=args.change_ref)
            if args.apply:
                session.commit()
            else:
                session.rollback()
    except (ValueError, OSError, csv.Error, sa.exc.SQLAlchemyError) as exc:
        detail = str(exc) if type(exc) is ValueError else type(exc).__name__
        parser.exit(1, f"Settlement intake stopped: {detail}. Nothing recorded.\n")
    print(f"Settlement rows {'recorded' if args.apply else 'validated; nothing recorded'}: {count}")


if __name__ == "__main__":
    main()
