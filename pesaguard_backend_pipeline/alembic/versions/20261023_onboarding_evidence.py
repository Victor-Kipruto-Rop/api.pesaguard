"""Create encrypted tenant-scoped onboarding evidence storage."""

from __future__ import annotations

import os

from alembic import op
import sqlalchemy as sa


revision = "20261023_onboarding_evidence"
down_revision = "20261022_communications_worker_runtime_grants"
branch_labels = None
depends_on = None


_TABLE = "onboarding_evidence_documents"


def _application_role() -> str:
    bind = op.get_bind()
    role_name = os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip()
    if not role_name:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE is required to grant access to onboarding evidence"
        )
    role = bind.execute(
        sa.text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = :role_name"),
        {"role_name": role_name},
    ).one_or_none()
    if role is None or role[0] or role[1]:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must be a non-superuser, non-BYPASSRLS role"
        )
    inherits_elevated_role = bind.execute(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM pg_roles AS elevated "
            "WHERE (elevated.rolsuper OR elevated.rolbypassrls) "
            "AND pg_has_role(:role_name, elevated.oid, 'MEMBER'))"
        ),
        {"role_name": role_name},
    ).scalar_one()
    if inherits_elevated_role:
        raise RuntimeError(
            "PESAGUARD_APPLICATION_DB_ROLE must not inherit superuser or BYPASSRLS privileges"
        )
    return bind.dialect.identifier_preparer.quote(role_name)


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        _TABLE,
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("document_type", sa.String(length=64), nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("content_type", sa.String(length=32), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("encrypted_content", sa.Text(), nullable=False),
        sa.Column("uploaded_by", sa.String(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_onboarding_evidence_tenant_nonempty",
        ),
        sa.CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 5242880",
            name="ck_onboarding_evidence_size",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["user_accounts.id"],
            name="fk_onboarding_evidence_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "user_id",
            "document_type",
            name="uq_onboarding_evidence_user_type",
        ),
        sa.UniqueConstraint("id", "tenant_id", name="uq_onboarding_evidence_id_tenant"),
    )
    op.create_index(
        "ix_onboarding_evidence_user",
        _TABLE,
        ["tenant_id", "user_id"],
    )
    jobs_table = "onboarding_verification_jobs"
    op.create_table(
        jobs_table,
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("user_id", sa.String(), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="queued"),
        sa.Column("integrity_status", sa.String(length=24), nullable=False, server_default="pending"),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'processing', 'review_required', 'verified', 'rejected', 'failed')",
            name="ck_onboarding_verification_job_status",
        ),
        sa.CheckConstraint(
            "integrity_status IN ('pending', 'passed', 'review_required')",
            name="ck_onboarding_verification_job_integrity_status",
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_onboarding_verification_job_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["user_accounts.id"],
            name="fk_onboarding_verification_job_user",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_onboarding_verification_job_id_tenant"),
        sa.UniqueConstraint(
            "tenant_id",
            "user_id",
            "manifest_sha256",
            name="uq_onboarding_verification_manifest",
        ),
    )
    op.create_index(
        "ix_onboarding_verification_jobs_tenant_status",
        jobs_table,
        ["tenant_id", "status"],
    )
    reviews_table = "onboarding_verification_reviews"
    op.create_table(
        reviews_table,
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(), nullable=False),
        sa.Column("job_id", sa.String(length=64), nullable=False),
        sa.Column("reviewer_user_id", sa.String(), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("resulting_status", sa.String(length=16), nullable=False),
        sa.Column("idempotency_key", sa.String(length=255), nullable=False),
        sa.Column("request_sha256", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint(
            "decision IN ('approve', 'reject')",
            name="ck_onboarding_verification_review_decision",
        ),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL AND tenant_id <> ''",
            name="ck_onboarding_verification_review_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["job_id", "tenant_id"],
            ["onboarding_verification_jobs.id", "onboarding_verification_jobs.tenant_id"],
            name="fk_onboarding_verification_review_job_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "job_id",
            "idempotency_key",
            name="uq_onboarding_verification_review_idempotency",
        ),
    )
    op.create_index(
        "ix_onboarding_verification_reviews_tenant_created",
        reviews_table,
        ["tenant_id", "created_at"],
    )
    if bind.dialect.name != "postgresql":
        return

    role = _application_role()
    table = bind.dialect.identifier_preparer.quote(_TABLE)
    jobs_table = bind.dialect.identifier_preparer.quote(jobs_table)
    reviews_table = bind.dialect.identifier_preparer.quote(reviews_table)
    tenant_predicate = "tenant_id = NULLIF(current_setting('app.tenant_id', true), '')"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pesaguard_tenant_isolation ON {table} "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(
        f"CREATE POLICY pesaguard_tenant_guard ON {table} AS RESTRICTIVE "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(f"ALTER TABLE {jobs_table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {jobs_table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pesaguard_tenant_isolation ON {jobs_table} "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(
        f"CREATE POLICY pesaguard_tenant_guard ON {jobs_table} AS RESTRICTIVE "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(f"ALTER TABLE {reviews_table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {reviews_table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY pesaguard_tenant_isolation ON {reviews_table} "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    op.execute(
        f"CREATE POLICY pesaguard_tenant_guard ON {reviews_table} AS RESTRICTIVE "
        f"USING ({tenant_predicate}) WITH CHECK ({tenant_predicate})"
    )
    is_application_role_owner = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip(), "table_name": _TABLE},
    ).scalar_one()
    if is_application_role_owner:
        raise RuntimeError("The application runtime role must not own onboarding evidence storage")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {table} TO {role}")
    jobs_owner = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {"role_name": os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip(), "table_name": "onboarding_verification_jobs"},
    ).scalar_one()
    if jobs_owner:
        raise RuntimeError("The application runtime role must not own onboarding verification jobs")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {jobs_table} TO {role}")
    reviews_owner = bind.execute(
        sa.text(
            "SELECT c.relowner = r.oid "
            "FROM pg_class AS c "
            "JOIN pg_namespace AS n ON n.oid = c.relnamespace "
            "JOIN pg_roles AS r ON r.rolname = :role_name "
            "WHERE n.nspname = 'public' AND c.relname = :table_name"
        ),
        {
            "role_name": os.getenv("PESAGUARD_APPLICATION_DB_ROLE", "").strip(),
            "table_name": "onboarding_verification_reviews",
        },
    ).scalar_one()
    if reviews_owner:
        raise RuntimeError("The application runtime role must not own onboarding verification reviews")
    op.execute(f"GRANT SELECT, INSERT ON TABLE {reviews_table} TO {role}")


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        role = _application_role()
        table = bind.dialect.identifier_preparer.quote(_TABLE)
        op.execute(f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {table} FROM {role}")
        jobs_table = bind.dialect.identifier_preparer.quote("onboarding_verification_jobs")
        op.execute(f"REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLE {jobs_table} FROM {role}")
        reviews_table = bind.dialect.identifier_preparer.quote("onboarding_verification_reviews")
        op.execute(f"REVOKE SELECT, INSERT ON TABLE {reviews_table} FROM {role}")
    op.drop_index(
        "ix_onboarding_verification_reviews_tenant_created",
        table_name="onboarding_verification_reviews",
    )
    op.drop_table("onboarding_verification_reviews")
    op.drop_index("ix_onboarding_verification_jobs_tenant_status", table_name="onboarding_verification_jobs")
    op.drop_table("onboarding_verification_jobs")
    op.drop_index("ix_onboarding_evidence_user", table_name=_TABLE)
    op.drop_table(_TABLE)
