import importlib.util
from pathlib import Path


def test_auth_runtime_grants_are_limited_to_signup_and_signin_needs():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261021_auth_runtime_grants.py"
    )
    spec = importlib.util.spec_from_file_location("auth_runtime_grants_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration.down_revision == (
        "20261020_kra_verification_records",
        "20261002_create_oidc_providers",
    )
    assert migration._AUTH_RUNTIME_PRIVILEGES == {
        "iam_tenants": ("SELECT", "INSERT"),
        "user_accounts": ("SELECT", "INSERT", "UPDATE"),
        "iam_user_identities": ("SELECT", "INSERT", "UPDATE"),
        "iam_password_credentials": ("SELECT", "INSERT", "UPDATE"),
        "iam_password_history": ("SELECT", "INSERT"),
        "passwordless_challenges": ("SELECT", "INSERT", "UPDATE"),
        "action_audit_entries": ("INSERT",),
        "email_notifications": ("INSERT",),
        "mfa_policies": ("SELECT",),
        "oidc_providers": ("SELECT",),
    }


def test_password_reset_runtime_migration_limits_access_to_required_operations():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261022_password_reset_state_runtime_grants.py"
    )
    assert migration_path.is_file()
    spec = importlib.util.spec_from_file_location("password_reset_runtime_grants_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration._PASSWORD_RESET_TABLE == "iam_password_reset_states"
    assert migration._PASSWORD_RESET_PRIVILEGES == ("SELECT", "INSERT", "UPDATE")
    assert migration._UNEXPECTED_PRIVILEGES == ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
    assert "current_setting('app.tenant_id'" in migration._EXPECTED_TENANT_POLICY


def test_mfa_challenge_runtime_migration_grants_only_signin_operations():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261025_auth_mfa_challenge_runtime_grants.py"
    )
    assert migration_path.is_file()
    spec = importlib.util.spec_from_file_location("mfa_challenge_runtime_grants_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration._MFA_CHALLENGE_TABLE == "mfa_challenges"
    assert migration._MFA_CHALLENGE_PRIVILEGES == ("SELECT", "INSERT", "UPDATE")
    assert migration._UNEXPECTED_PRIVILEGES == ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
    assert "current_setting('app.tenant_id'" in migration._EXPECTED_TENANT_POLICY


def test_iam_role_runtime_grants_are_read_only():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261021_iam_role_runtime_read_grants.py"
    )
    spec = importlib.util.spec_from_file_location("iam_role_runtime_grants_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration._IAM_ROLE_READ_COLUMNS == {
        "iam_permissions": ("id", "name"),
        "iam_role_permissions": ("role_id", "permission_id"),
        "iam_roles": ("id", "tenant_id", "status"),
        "iam_role_bindings": (
            "tenant_id",
            "subject_type",
            "subject_id",
            "role_id",
            "status",
            "scope_type",
            "scope_id",
        ),
    }
    assert migration._TENANT_TABLES == {
        "iam_roles",
        "iam_role_bindings",
        "iam_role_permissions",
    }
    assert "iam_role_permissions.role_id" in migration._ROLE_PERMISSION_TENANT_POLICY
    assert "role.tenant_id" in migration._ROLE_PERMISSION_TENANT_POLICY
    assert "current_setting('app.tenant_id'" in migration._ROLE_PERMISSION_TENANT_POLICY
    assert migration._normalized_policy_expression(
        "true OR tenant_id = current_setting('app.tenant_id', true)"
    ) != migration._normalized_policy_expression(migration._EXPECTED_TENANT_POLICY)


def test_password_policy_runtime_grants_are_column_limited():
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "20261021_password_policy_runtime_read_grants.py"
    )
    spec = importlib.util.spec_from_file_location("password_policy_runtime_grants_migration", migration_path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    assert migration._PASSWORD_POLICY_READ_COLUMNS == (
        "scope_type",
        "scope_id",
        "enabled",
        "max_age_days",
        "privileged_max_age_days",
        "notify_before_days",
        "force_change",
    )
