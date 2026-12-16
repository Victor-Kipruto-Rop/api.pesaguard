"""Harden Google identity keys, canonical email uniqueness, and PKCE state."""

from alembic import op
import sqlalchemy as sa


revision = "20261253_harden_google_auth_identity"
down_revision = "20261252_communication_manual_resolutions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    op.add_column("user_accounts", sa.Column("google_issuer", sa.String(length=255), nullable=True))
    op.add_column("user_accounts", sa.Column("canonical_email", sa.String(length=320), nullable=True))
    bind.execute(sa.text(
        "UPDATE user_accounts SET canonical_email = lower(trim(email)) "
        "WHERE email IS NOT NULL AND trim(email) <> ''"
    ))
    bind.execute(sa.text(
        "UPDATE user_accounts SET google_issuer = 'https://accounts.google.com' "
        "WHERE google_sub IS NOT NULL"
    ))
    # Later revisions use tenant-scoped identity. Enforce that policy from
    # the first canonical-email migration so valid cross-tenant accounts
    # can reach those revisions without changes to account data.
    duplicate = bind.execute(sa.text(
        "SELECT count(*) FROM (SELECT tenant_id, canonical_email FROM user_accounts "
        "WHERE canonical_email IS NOT NULL "
        "GROUP BY tenant_id, canonical_email HAVING count(*) > 1) conflicts"
    )).scalar_one()
    if duplicate:
        raise RuntimeError(
            "Google-auth migration stopped: duplicate canonical account emails within a tenant must be "
            "reviewed and resolved before applying the unique index. No account records were changed."
        )
    op.create_index(
        "uq_user_accounts_tenant_canonical_email",
        "user_accounts",
        ["tenant_id", "canonical_email"],
        unique=True,
    )
    op.create_index(
        "uq_user_accounts_google_issuer_sub",
        "user_accounts",
        ["google_issuer", "google_sub"],
        unique=True,
    )

    # OAuth state expires in minutes; old pre-PKCE states cannot be resumed safely.
    op.execute("DELETE FROM google_oauth_states")
    op.add_column(
        "google_oauth_states",
        sa.Column("pkce_verifier", sa.Text(), nullable=False, server_default=""),
    )
    op.add_column(
        "google_oauth_states",
        sa.Column("intent", sa.String(length=16), nullable=False, server_default="login"),
    )
    op.add_column("google_oauth_states", sa.Column("link_user_id", sa.String(), nullable=True))
    op.add_column("google_oauth_states", sa.Column("link_tenant_id", sa.String(), nullable=True))


def downgrade() -> None:
    op.drop_column("google_oauth_states", "link_tenant_id")
    op.drop_column("google_oauth_states", "link_user_id")
    op.drop_column("google_oauth_states", "intent")
    op.drop_column("google_oauth_states", "pkce_verifier")
    op.drop_index("uq_user_accounts_google_issuer_sub", table_name="user_accounts")
    # Support downgrades from installations that applied the original 53.
    op.drop_index("uq_user_accounts_canonical_email", table_name="user_accounts", if_exists=True)
    op.drop_index("uq_user_accounts_tenant_canonical_email", table_name="user_accounts", if_exists=True)
    op.drop_column("user_accounts", "canonical_email")
    op.drop_column("user_accounts", "google_issuer")
