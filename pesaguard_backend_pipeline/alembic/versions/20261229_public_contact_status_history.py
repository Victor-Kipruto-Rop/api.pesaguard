"""Add immutable public request status history."""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision = "20261229_public_contact_status_history"
down_revision = "20261228_public_request_tracking_sessions"
branch_labels = None
depends_on = None

REQUEST_STATUSES = (
    "new",
    "open",
    "under_review",
    "assigned",
    "in_progress",
    "waiting_for_customer",
    "escalated",
    "resolved",
    "closed",
    "reopened",
    "rejected",
    "cancelled",
)


def _status_check() -> str:
    values = ", ".join(f"'{status}'" for status in REQUEST_STATUSES)
    return f"status IN ({values})"


def _replace_status_check(bind: sa.Connection, condition: str) -> None:
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.drop_constraint("ck_public_contact_status", type_="check")
            batch.create_check_constraint("ck_public_contact_status", condition)
        return
    op.drop_constraint(
        "ck_public_contact_status",
        "public_contact_enquiries",
        type_="check",
    )
    op.create_check_constraint(
        "ck_public_contact_status",
        "public_contact_enquiries",
        condition,
    )


def _install_immutability(bind: sa.Connection) -> None:
    if bind.dialect.name == "postgresql":
        op.execute(sa.text("""
            CREATE OR REPLACE FUNCTION reject_public_contact_status_history_mutation()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'public contact status history is append-only';
            END;
            $$
        """))
        op.execute(sa.text("""
            CREATE TRIGGER public_contact_status_history_append_only
            BEFORE UPDATE OR DELETE ON public_contact_status_history
            FOR EACH ROW EXECUTE FUNCTION reject_public_contact_status_history_mutation()
        """))
        op.execute(sa.text("""
            CREATE TRIGGER public_contact_status_history_no_truncate
            BEFORE TRUNCATE ON public_contact_status_history
            FOR EACH STATEMENT EXECUTE FUNCTION reject_public_contact_status_history_mutation()
        """))
        op.execute(sa.text(
            "REVOKE UPDATE, DELETE, TRUNCATE ON public_contact_status_history FROM PUBLIC"
        ))
    elif bind.dialect.name == "sqlite":
        op.execute(sa.text("""
            CREATE TRIGGER public_contact_status_history_no_update
            BEFORE UPDATE ON public_contact_status_history
            BEGIN
                SELECT RAISE(ABORT, 'public contact status history is append-only');
            END
        """))
        op.execute(sa.text("""
            CREATE TRIGGER public_contact_status_history_no_delete
            BEFORE DELETE ON public_contact_status_history
            BEGIN
                SELECT RAISE(ABORT, 'public contact status history is append-only');
            END
        """))


def _remove_immutability(bind: sa.Connection) -> None:
    if bind.dialect.name == "postgresql":
        op.execute(sa.text(
            "DROP TRIGGER IF EXISTS public_contact_status_history_no_truncate "
            "ON public_contact_status_history"
        ))
        op.execute(sa.text(
            "DROP TRIGGER IF EXISTS public_contact_status_history_append_only "
            "ON public_contact_status_history"
        ))
        op.execute(sa.text(
            "DROP FUNCTION IF EXISTS reject_public_contact_status_history_mutation()"
        ))
    elif bind.dialect.name == "sqlite":
        op.execute(sa.text(
            "DROP TRIGGER IF EXISTS public_contact_status_history_no_update"
        ))
        op.execute(sa.text(
            "DROP TRIGGER IF EXISTS public_contact_status_history_no_delete"
        ))


def upgrade() -> None:
    bind = op.get_bind()
    _replace_status_check(bind, _status_check())
    op.create_table(
        "public_contact_status_history",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "enquiry_id",
            sa.String(36),
            nullable=False,
        ),
        sa.Column("from_status", sa.String(32)),
        sa.Column("to_status", sa.String(32), nullable=False),
        sa.Column("actor_type", sa.String(20), nullable=False),
        sa.Column("actor_id", sa.String(128)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "actor_type IN ('customer', 'administrator', 'system')",
            name="ck_public_contact_status_history_actor_type",
        ),
        sa.CheckConstraint(
            "to_status IN ('new', 'open', 'under_review', 'assigned', "
            "'in_progress', 'waiting_for_customer', 'escalated', 'resolved', "
            "'closed', 'reopened', 'rejected', 'cancelled')",
            name="ck_public_contact_status_history_to_status",
        ),
        sa.ForeignKeyConstraint(
            ["enquiry_id"],
            ["public_contact_enquiries.id"],
            name="fk_public_contact_status_history_enquiry",
        ),
    )
    op.create_index(
        "ix_public_contact_status_history_enquiry_created",
        "public_contact_status_history",
        ["enquiry_id", "created_at"],
    )
    _install_immutability(bind)


def downgrade() -> None:
    bind = op.get_bind()
    history_count = bind.execute(
        sa.text("SELECT COUNT(*) FROM public_contact_status_history")
    ).scalar_one()
    if history_count:
        raise RuntimeError(
            "Cannot downgrade while immutable public request status history exists."
        )
    unsupported_count = bind.execute(
        sa.text("""
            SELECT COUNT(*) FROM public_contact_enquiries
            WHERE status IN ('under_review', 'escalated', 'reopened', 'rejected', 'cancelled')
        """)
    ).scalar_one()
    if unsupported_count:
        raise RuntimeError(
            "Cannot downgrade while requests use statuses introduced by this migration."
        )
    _remove_immutability(bind)
    op.drop_index(
        "ix_public_contact_status_history_enquiry_created",
        table_name="public_contact_status_history",
    )
    op.drop_table("public_contact_status_history")
    _replace_status_check(
        bind,
        "status IN ('new', 'open', 'assigned', 'in_progress', "
        "'waiting_for_customer', 'resolved', 'closed')",
    )
