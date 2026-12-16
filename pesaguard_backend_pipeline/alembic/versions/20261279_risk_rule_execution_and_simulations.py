"""Persist live risk-rule evaluations and safe simulation evidence."""

from alembic import op
import sqlalchemy as sa


revision = "20261279_risk_rule_execution_and_simulations"
down_revision = "20261278_add_risk_rules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_rule_simulation_runs",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("input_scope", sa.JSON(), nullable=False, server_default=sa.text("'{}'")),
        sa.Column("evaluated_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("matched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('completed', 'completed_with_errors', 'failed')", name="ck_risk_rule_simulation_status"),
        sa.CheckConstraint("evaluated_count >= 0 AND matched_count >= 0 AND error_count >= 0", name="ck_risk_rule_simulation_counts"),
        sa.CheckConstraint("matched_count <= evaluated_count", name="ck_risk_rule_simulation_matched_count"),
        sa.CheckConstraint("error_count <= evaluated_count", name="ck_risk_rule_simulation_error_count"),
        sa.UniqueConstraint("tenant_id", "rule_id", "created_by", "idempotency_key", name="uq_risk_rule_simulation_idempotency"),
    )
    op.create_index(
        "ix_risk_rule_simulation_scope_created",
        "risk_rule_simulation_runs",
        ["tenant_id", "organization_id", "rule_id", "created_at"],
    )

    op.create_table(
        "risk_rule_executions",
        sa.Column("id", sa.String(length=64), primary_key=True),
        sa.Column("run_id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("organization_id", sa.String(length=128), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("rule_version", sa.Integer(), nullable=False),
        sa.Column("rule_code", sa.String(length=64), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("transaction_id", sa.String(length=255), nullable=False),
        sa.Column("execution_type", sa.String(length=16), nullable=False),
        sa.Column("simulation_run_id", sa.String(length=64), nullable=True),
        sa.Column("result", sa.String(length=16), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("execution_type IN ('live', 'simulation')", name="ck_risk_rule_execution_type"),
        sa.CheckConstraint("result IN ('matched', 'not_matched', 'error')", name="ck_risk_rule_execution_result"),
        sa.CheckConstraint("rule_version > 0 AND priority BETWEEN 1 AND 100", name="ck_risk_rule_execution_config"),
        sa.CheckConstraint("duration_ms >= 0", name="ck_risk_rule_execution_duration"),
        sa.CheckConstraint("(execution_type = 'live' AND simulation_run_id IS NULL) OR (execution_type = 'simulation' AND simulation_run_id IS NOT NULL)", name="ck_risk_rule_execution_simulation_ref"),
    )
    op.create_index("ix_risk_rule_execution_history", "risk_rule_executions", ["tenant_id", "organization_id", "rule_id", "evaluated_at"])
    op.create_index("ix_risk_rule_execution_run", "risk_rule_executions", ["tenant_id", "run_id"])
    op.create_index(
        "uq_risk_rule_live_transaction_version",
        "risk_rule_executions",
        ["tenant_id", "organization_id", "rule_id", "rule_version", "transaction_id"],
        unique=True,
        postgresql_where=sa.text("execution_type = 'live'"),
        sqlite_where=sa.text("execution_type = 'live'"),
    )
    op.create_index(
        "uq_risk_rule_simulated_transaction_run",
        "risk_rule_executions",
        ["tenant_id", "organization_id", "rule_id", "rule_version", "simulation_run_id", "transaction_id"],
        unique=True,
        postgresql_where=sa.text("execution_type = 'simulation'"),
        sqlite_where=sa.text("execution_type = 'simulation'"),
    )

    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table_name, function_name, trigger_name in (
            ("risk_rule_executions", "reject_risk_rule_execution_mutation", "trg_risk_rule_execution_append_only"),
            ("risk_rule_simulation_runs", "reject_risk_rule_simulation_mutation", "trg_risk_rule_simulation_append_only"),
        ):
            op.execute(sa.text(f"""
                CREATE FUNCTION {function_name}() RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'risk-rule evidence is append-only';
                END;
                $$ LANGUAGE plpgsql
            """))
            op.execute(sa.text(f"CREATE TRIGGER {trigger_name} BEFORE UPDATE OR DELETE ON {table_name} FOR EACH ROW EXECUTE FUNCTION {function_name}()"))
            op.execute(sa.text(f"REVOKE UPDATE, DELETE, TRUNCATE ON {table_name} FROM PUBLIC"))
    elif bind.dialect.name == "sqlite":
        for table_name, trigger_name in (
            ("risk_rule_executions", "trg_risk_rule_execution_append_only"),
            ("risk_rule_simulation_runs", "trg_risk_rule_simulation_append_only"),
        ):
            for operation in ("UPDATE", "DELETE"):
                op.execute(sa.text(
                    f"CREATE TRIGGER {trigger_name}_{operation.lower()} BEFORE {operation} ON {table_name} "
                    "BEGIN SELECT RAISE(ABORT, 'risk-rule evidence is append-only'); END"
                ))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.execute(sa.text("SELECT 1 FROM risk_rule_executions LIMIT 1")).first() or bind.execute(sa.text("SELECT 1 FROM risk_rule_simulation_runs LIMIT 1")).first():
        raise RuntimeError("Risk-rule execution evidence exists; export and preserve it before attempting a downgrade.")
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_risk_rule_execution_append_only ON risk_rule_executions")
        op.execute("DROP TRIGGER IF EXISTS trg_risk_rule_simulation_append_only ON risk_rule_simulation_runs")
        op.execute("DROP FUNCTION IF EXISTS reject_risk_rule_execution_mutation()")
        op.execute("DROP FUNCTION IF EXISTS reject_risk_rule_simulation_mutation()")
    elif bind.dialect.name == "sqlite":
        for trigger_name in (
            "trg_risk_rule_execution_append_only_update",
            "trg_risk_rule_execution_append_only_delete",
            "trg_risk_rule_simulation_append_only_update",
            "trg_risk_rule_simulation_append_only_delete",
        ):
            op.execute(sa.text(f"DROP TRIGGER IF EXISTS {trigger_name}"))
    op.drop_index("uq_risk_rule_simulated_transaction_run", table_name="risk_rule_executions")
    op.drop_index("uq_risk_rule_live_transaction_version", table_name="risk_rule_executions")
    op.drop_index("ix_risk_rule_execution_run", table_name="risk_rule_executions")
    op.drop_index("ix_risk_rule_execution_history", table_name="risk_rule_executions")
    op.drop_table("risk_rule_executions")
    op.drop_index("ix_risk_rule_simulation_scope_created", table_name="risk_rule_simulation_runs")
    op.drop_table("risk_rule_simulation_runs")
