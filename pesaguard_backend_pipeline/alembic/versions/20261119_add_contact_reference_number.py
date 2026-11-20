"""Add persistent human-readable public contact references."""

import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "20261119_contact_ref"
down_revision = "20261118_add_public_contact_enquiries"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "public_contact_enquiries",
        sa.Column("reference_number", sa.String(length=32), nullable=True),
    )
    table = sa.table(
        "public_contact_enquiries",
        sa.column("id", sa.String(length=36)),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("reference_number", sa.String(length=32)),
    )
    connection = op.get_bind()
    existing_references: set[str] = set()
    rows = connection.execute(sa.select(table.c.id, table.c.created_at)).all()
    for row in rows:
        year = row.created_at.year if row.created_at else datetime.now(UTC).year
        try:
            uuid_hex = uuid.UUID(str(row.id)).hex.upper()
        except (ValueError, AttributeError):
            uuid_hex = uuid.uuid4().hex.upper()
        length = 12
        reference = f"PG-{year}-{uuid_hex[:length]}"
        while reference in existing_references:
            length += 2
            reference = f"PG-{year}-{uuid_hex[:length]}"
        existing_references.add(reference)
        connection.execute(
            table.update()
            .where(table.c.id == row.id)
            .values(reference_number=reference)
        )

    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        with op.batch_alter_table("public_contact_enquiries", recreate="always") as batch:
            batch.alter_column(
                "reference_number",
                existing_type=sa.String(length=32),
                nullable=False,
            )
            batch.create_unique_constraint(
                "uq_public_contact_reference_number",
                ["reference_number"],
            )
    else:
        op.alter_column(
            "public_contact_enquiries",
            "reference_number",
            existing_type=sa.String(length=32),
            nullable=False,
        )
        op.create_unique_constraint(
            "uq_public_contact_reference_number",
            "public_contact_enquiries",
            ["reference_number"],
        )


def downgrade() -> None:
    op.drop_constraint(
        "uq_public_contact_reference_number",
        "public_contact_enquiries",
        type_="unique",
    )
    op.drop_column("public_contact_enquiries", "reference_number")
