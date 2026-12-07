from __future__ import annotations

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from alembic.migration import MigrationContext
from alembic.operations import Operations


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "20261277_account_identity_lifecycle_states.py"
)


def test_identity_lifecycle_migration_preserves_blocked_account_states():
    spec = importlib.util.spec_from_file_location(
        "account_identity_lifecycle_migration",
        MIGRATION_PATH,
    )
    migration = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(migration)

    engine = sa.create_engine("sqlite://")
    metadata = sa.MetaData()
    sa.Table(
        "user_accounts",
        metadata,
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("status", sa.String, nullable=False),
    )
    identities = sa.Table(
        "iam_user_identities",
        metadata,
        sa.Column("user_id", sa.String, primary_key=True),
        sa.Column("tenant_id", sa.String, nullable=False),
        sa.Column("status", sa.String, nullable=False),
        sa.CheckConstraint(
            "status IN ('INVITED', 'PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', "
            "'LOCKED', 'DEACTIVATED', 'DELETED')",
            name="ck_iam_user_identity_status",
        ),
    )
    metadata.create_all(engine)

    with engine.begin() as connection:
        connection.execute(sa.text(
            "INSERT INTO user_accounts (id, tenant_id, status) VALUES "
            "('disabled-user', 'tenant-a', 'disabled'), "
            "('deletion-user', 'tenant-a', 'deletion_pending')"
        ))
        connection.execute(identities.insert(), [
            {"user_id": "disabled-user", "tenant_id": "tenant-a", "status": "ACTIVE"},
            {"user_id": "deletion-user", "tenant_id": "tenant-a", "status": "ACTIVE"},
        ])
        with Operations.context(MigrationContext.configure(connection)):
            migration.upgrade()

        assert connection.execute(
            sa.select(identities.c.user_id, identities.c.status).order_by(identities.c.user_id)
        ).all() == [
            ("deletion-user", "DELETION_PENDING"),
            ("disabled-user", "DISABLED"),
        ]

        with Operations.context(MigrationContext.configure(connection)):
            migration.downgrade()
        assert connection.execute(sa.select(identities.c.status).order_by(identities.c.user_id)).all() == [
            ("SUSPENDED",),
            ("SUSPENDED",),
        ]

