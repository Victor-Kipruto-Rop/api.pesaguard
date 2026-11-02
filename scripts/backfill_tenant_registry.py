#!/usr/bin/env python3
"""Dry-run-first backfill of legacy tenant IDs into the canonical IAM registry.

This tool never activates tenants. Newly discovered tenants are inserted as
"provisioning" so an operator must review and explicitly activate them.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Set

from sqlalchemy import MetaData, Table, create_engine, inspect, select
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pesaguard_backend_pipeline.models import PlatformIdentity, TenantRecord  # noqa: E402


def discover_tenant_ids(engine) -> Set[str]:
    """Collect non-empty tenant IDs from every application table that has one."""
    metadata = MetaData()
    discovered: Set[str] = set()
    inspector = inspect(engine)
    for table_name in inspector.get_table_names():
        if table_name in {"iam_tenants", "iam_platforms", "alembic_version"}:
            continue
        if "tenant_id" not in {column["name"] for column in inspector.get_columns(table_name)}:
            continue
        table = Table(table_name, metadata, autoload_with=engine)
        statement = select(table.c.tenant_id).distinct().where(
            table.c.tenant_id.is_not(None),
            table.c.tenant_id != "",
        )
        with engine.connect() as connection:
            discovered.update(
                str(value).strip()
                for value in connection.execute(statement).scalars()
                if str(value or "").strip()
            )
    return discovered


def tenant_slug(tenant_id: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", tenant_id.lower()).strip("-") or "legacy-tenant"
    suffix = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:10]
    return f"{base[:110]}-{suffix}"[:128]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-id", required=True, help="Existing active IAM platform ID.")
    parser.add_argument("--apply", action="store_true", help="Persist missing tenants; without this flag the script is dry-run only.")
    parser.add_argument(
        "--allow-production",
        action="store_true",
        help="Required acknowledgement before writing to staging/production databases.",
    )
    args = parser.parse_args()

    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        parser.error("DATABASE_URL must be configured.")
    environment = (
        os.getenv("PESAGUARD_ENVIRONMENT")
        or os.getenv("PESAGUARD_ENV")
        or os.getenv("ENVIRONMENT")
        or "development"
    ).strip().lower()
    if args.apply and environment in {"production", "prod", "staging"} and not args.allow_production:
        parser.error("Refusing to write to staging/production without --allow-production.")

    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        tenant_ids = discover_tenant_ids(engine)
        with Session(engine) as session:
            platform = session.get(PlatformIdentity, args.platform_id)
            if platform is None or platform.status != "active":
                print("ERROR: the specified platform does not exist or is not active.")
                return 2

            existing = {
                row[0]
                for row in session.query(TenantRecord.tenant_id).all()
            }
            missing = sorted(tenant_ids - existing)
            print(f"Discovered tenant IDs: {len(tenant_ids)}")
            print(f"Already registered: {len(existing.intersection(tenant_ids))}")
            print(f"Missing registry entries: {len(missing)}")
            for tenant_id in missing:
                print(f"  {tenant_id} -> provisioning")

            if not args.apply:
                print("DRY RUN ONLY. No records were written. Re-run with --apply after reviewing the tenant list.")
                return 0

            for tenant_id in missing:
                session.add(TenantRecord(
                    tenant_id=tenant_id,
                    platform_id=platform.id,
                    name=f"Legacy tenant {tenant_id[:80]}",
                    slug=tenant_slug(tenant_id),
                    residency_region="ke-central",
                    status="provisioning",
                    attributes={
                        "source": "legacy_registry_backfill",
                        "requires_manual_activation": True,
                    },
                ))
            session.commit()
            print(f"Inserted {len(missing)} tenant records in provisioning state.")
            print("No tenant was activated. Review ownership, platform assignment and status before activation.")
            return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
