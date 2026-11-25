"""Protect discrepancy lifecycle history from mutation."""

from alembic import op
import sqlalchemy as sa

revision = "20261226_discrepancy_event_immutability"
down_revision = "20261225_expected_ledger_imports"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    tables = set(sa.inspect(bind).get_table_names())
    if "discrepancy_events" not in tables:
        raise RuntimeError("discrepancy_events is required before its immutability migration")

    op.execute(sa.text("""
        CREATE OR REPLACE FUNCTION reject_discrepancy_event_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'discrepancy event history is append-only';
        END;
        $$
    """))
    op.execute(sa.text("""
        CREATE TRIGGER discrepancy_events_append_only
        BEFORE UPDATE OR DELETE ON discrepancy_events
        FOR EACH ROW EXECUTE FUNCTION reject_discrepancy_event_mutation()
    """))
    op.execute(sa.text("""
        CREATE TRIGGER discrepancy_events_no_truncate
        BEFORE TRUNCATE ON discrepancy_events
        FOR EACH STATEMENT EXECUTE FUNCTION reject_discrepancy_event_mutation()
    """))
    op.execute(sa.text(
        "REVOKE UPDATE, DELETE, TRUNCATE ON discrepancy_events FROM PUBLIC"
    ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    if "discrepancy_events" not in set(sa.inspect(bind).get_table_names()):
        return
    op.execute(sa.text(
        "DROP TRIGGER IF EXISTS discrepancy_events_no_truncate ON discrepancy_events"
    ))
    op.execute(sa.text(
        "DROP TRIGGER IF EXISTS discrepancy_events_append_only ON discrepancy_events"
    ))
    op.execute(sa.text("DROP FUNCTION IF EXISTS reject_discrepancy_event_mutation()"))
